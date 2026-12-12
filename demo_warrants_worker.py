# Copyright 2026 Bad Monkey, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""The warrants worker of the cross-language warranted-group test (WarrantsCrossLanguageTest in
agentspaces-spoilers; srad/authorization.md AZ-G-07, AZ-J-08): a PYTHON member of a Java-founded
warranted group. It joins through one seed and stays until told to exit or its deadline passes.

    python3 demo_warrants_worker.py <host> <port> <group> <founder> <seed-hex> <mode> <hint|-> [max-seconds]

Modes:
- ``honest``: ``enable_warrants`` with the grant hint (``-`` for none); it judges its own writes and,
  as a replica, every entry it receives.
- ``spoiler``: advertises ``wire.authz=1`` and its grants as an honest member does, then drops its own
  judge, as a patched peer would: it writes whatever it is told.
- ``nohint``: joins without ``enable_warrants``, so it does not advertise ``wire.authz=1``.

One command per line on standard input:
- ``write <space> <type> <text>``: writes ``{"text": <text>}``; answers ``wrote`` with the id, or
  ``refused`` with the local refusal (nothing was sent);
- ``expect <space> <allowed-id> <space> <forbidden-id>``: waits until this replica holds the allowed
  entry and has refused at least one entry in the forbidden one's space, then answers ``expect`` with
  what it holds and its refusal counts;
- ``writebig <space> <type> <bytes> <prefix>``: writes ``{"text": <prefix> + "y" * bytes}``, a payload
  large enough to travel as a block; answers ``wrote`` with the id and the ``payloadRef``;
- ``held <space> [<id>,<id>...]``: waits until this replica holds every id named (none: at once), then
  answers ``held`` with the ids of the space it holds, whether or not any agent may read them, and a
  fingerprint of each state (read secrecy, SPEC §7.5a, D29);
- ``read <space> <agent> <type>``: reads every entry of the type as the named agent of this peer and
  answers ``read`` with the count, or the refusal (D29h), and the space's ``read`` refusal counts;
- ``attempt <space> <cid|-> <id>,<id>...|-``: tries to draw the space from the seed as a member
  without read would: a text pull, a hashed opening, a fetch by ids and a ``BLOCK_WANT``; answers
  ``attempted`` with the kinds sent;
- ``withheld [<kind>,<kind>...]``: waits until this peer has withheld at least one request of each
  kind named (none: at once), then answers ``withheld`` with its counts by kind and by stream;
- ``exit``.

One JSON line per event on standard output: ``ready``, ``book``, ``wrote``, ``refused``, ``expect``,
``held``, ``read``, ``attempted``, ``withheld``, ``error``, ``done``.
"""

import hashlib
import json
import queue
import sys
import threading
import time

from agentspaces import cbor, wire
from agentspaces import warrants as w
from agentspaces.identity import Identity, space_id_local
from agentspaces.peer import Peer
from agentspaces.space import Space, Template

SPACES = (w.SPACE, "ledger", "results", "chat")
AGENT = "python"


def emit(event: str, **fields) -> None:
    print(json.dumps({"event": event, "lang": "python", **fields}, sort_keys=True), flush=True)


def held_ids(peer: Peer, space: str) -> dict:
    """The entries of a space this replica holds, raw (whatever any agent may read), each with a fingerprint
    of its state."""
    sid = space_id_local(f"{peer.group}/{space}")
    out = {}
    for entry_id, dto in list(peer.states.items()):
        if (dto.get("record") or {}).get("spaceId") == sid:
            text = json.dumps(dto, sort_keys=True, default=lambda v: v.hex() if isinstance(v, bytes) else str(v))
            out[entry_id] = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return out


def attempt(peer: Peer, space: str, cid: str, ids: list) -> list:
    """Asks the seed for a stream as a member without read would (D29): each kind on its own body."""
    stream = "space:" + space
    peer._send("DIGEST", wire.digest_body({stream: b""}))
    # every field of the record before the one sent, as the record writes them: ``digests`` is never omitted
    peer._send("DIGEST", cbor.dumps({"digests": None,
                                     "hashes": cbor.canonical_map({stream: hashlib.sha256(b"guess").digest()})}))
    kinds = ["pull", "digest"]
    if ids:
        peer._send("DIGEST", cbor.dumps({"digests": None, "ids": cbor.canonical_map({stream: ids}), "budget": 65_536}))
        kinds.append("fetch")
    if cid != "-":
        peer.want_block(cid)
        kinds.append("payload")
    return kinds


def commands(lines: "queue.Queue[str | None]") -> None:
    for line in sys.stdin:
        lines.put(line.strip())
    lines.put(None)  # end of input: exit


def main() -> int:
    host, port, group, founder, seed, mode, hint = sys.argv[1:8]
    max_seconds = float(sys.argv[8]) if len(sys.argv) > 8 else 120.0
    identity = Identity.from_seed(bytes.fromhex(seed))
    peer = Peer(identity, group, founder=founder)
    binding = None
    if mode in ("honest", "spoiler"):
        binding = peer.enable_warrants(grant=None if hint == "-" else hint)
        for space in SPACES:
            binding.learn(space)
    peer.connect(host, int(port))
    if mode == "spoiler":
        peer.warrants = None  # the patched peer: it advertised wire.authz=1, and judges nothing of its own
    emit("ready", peer=identity.peer_id, agent=identity.agent(AGENT), mode=mode)

    lines: "queue.Queue[str | None]" = queue.Queue()
    threading.Thread(target=commands, args=(lines,), daemon=True).start()
    deadline = time.monotonic() + max_seconds
    book_told = False
    waiting = None  # (space, allowed id, forbidden space, forbidden id, until)
    holding = None  # (space, ids, until)
    counting = None  # (kinds, until)
    try:
        while time.monotonic() < deadline:
            for space in SPACES:
                peer.pull_space(space)
            if binding is not None and not book_told and binding.book() is not None:
                book_told = True
                emit("book", version=binding.book().version, roles=sorted(binding.roles(identity.agent(AGENT))))
            if waiting is not None:
                space, allowed, other, forbidden, until = waiting
                refused = binding.index.refusals.counts() if binding is not None and binding.index else {}
                refused_there = {k: v for k, v in refused.items() if k.startswith(other + "|")}
                if (allowed in peer.states and refused_there) or time.monotonic() > until:
                    emit("expect", allowed=allowed, allowedHeld=allowed in peer.states, forbidden=forbidden,
                         forbiddenHeld=forbidden in peer.states, refusals=refused_there)
                    waiting = None
            if holding is not None:
                space, ids, until = holding
                held = held_ids(peer, space)
                if all(i in held for i in ids) or time.monotonic() > until:
                    emit("held", space=space, ids=sorted(held), fingerprints=held)
                    holding = None
            if counting is not None:
                kinds, until = counting
                withheld = peer.withheld()
                if all(withheld.get(k, 0) > 0 for k in kinds) or time.monotonic() > until:
                    emit("withheld", withheld=withheld, byStream=peer.withheld_by_stream())
                    counting = None
            try:
                line = lines.get(timeout=0.25)
            except queue.Empty:
                continue
            if line is None or line == "exit":
                break
            words = line.split(" ", 3)
            try:
                if words[0] == "write":
                    space, type_name, text = words[1], words[2], words[3]
                    try:
                        entry_id = peer.write_entry(space, type_name, {"text": text}, agent_name=AGENT)
                        emit("wrote", space=space, type=type_name, id=entry_id)
                    except w.SpaceAdmissionError as refusal:
                        emit("refused", space=space, type=type_name, message=str(refusal))
                elif words[0] == "writebig":
                    space, type_name, rest = words[1], words[2], words[3].split(" ", 1)
                    entry_id = peer.write_entry(space, type_name, {"text": rest[1] + "y" * int(rest[0])},
                                                agent_name=AGENT)
                    ref = (peer.states.get(entry_id, {}).get("record") or {}).get("payloadRef")
                    emit("wrote", space=space, type=type_name, id=entry_id, payloadRef=ref)
                elif words[0] == "held":
                    ids = [i for i in words[2].split(",") if i] if len(words) > 2 else []
                    holding = (words[1], ids, time.monotonic() + 30.0)
                elif words[0] == "read":
                    space, agent, type_name = words[1], words[2], words[3]
                    try:
                        count = len(Space(peer, space, agent_name=agent).read_all(Template(type_name), 1000))
                        fields = {"refused": False, "count": count}
                    except w.SpaceAdmissionError as refusal:
                        fields = {"refused": True, "count": 0, "message": str(refusal)}
                    counts = binding.index.refusals.counts() if binding is not None and binding.index else {}
                    emit("read", space=space, agent=identity.agent(agent),
                         readRefusals=sum(v for k, v in counts.items() if k.startswith(space + "|read|")), **fields)
                elif words[0] == "attempt":
                    space, cid, ids = words[1], words[2], [i for i in words[3].split(",") if i and i != "-"]
                    emit("attempted", space=space, kinds=attempt(peer, space, cid, ids))
                elif words[0] == "withheld":
                    kinds = [k for k in words[1].split(",") if k] if len(words) > 1 else []
                    counting = (kinds, time.monotonic() + 30.0)
                elif words[0] == "expect":
                    space, allowed, rest = words[1], words[2], words[3].split(" ")
                    waiting = (space, allowed, rest[0], rest[1], time.monotonic() + 30.0)
                else:
                    emit("error", message="unknown command: " + line)
            except Exception as error:  # report, keep serving
                emit("error", message=f"{type(error).__name__}: {error}")
    finally:
        peer.close()
    emit("done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
