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

"""Read secrecy for ``closed`` spaces (SPEC §7.5a *Read secrecy*, §5.3 *Gated streams*; srad/authorization.md D29,
D29a to D29j), the scenarios of Java's ``ReadSecrecyTest`` on in-process Python peers.

The peers here run on a link network: each pair of peers holds a link, and every link is a seed link from both
ends, so each peer answers the other's DIGEST as a dial-only peer answers its seed, pushes its rumors on every
link it serves, and opens its pulls toward each link's member. A real Python peer has one such link (its seed);
the serving question, the paths it filters and the drop box are the same code. Frames are delivered at once, a
round is each peer pulling the spaces it follows, and no test waits on time."""

import pytest

from agentspaces import cbor, revocation, warrants as w, wire
from agentspaces.identity import Identity, derive_id
from agentspaces.peer import Peer
from agentspaces.space import Space, Template

Serving = w.Serving

T0 = 1_767_225_600_000  # 2026-01-01T00:00:00Z
HOUR = 3_600_000
GROUP = derive_id(b"read-secrecy-python-test")
TASK = "ai.badmonkey.agentspaces.space.warrants.ReadSecrecyTest$TaskEntry#v1"
ORDER = "ai.badmonkey.agentspaces.space.warrants.WarrantedSpaceTest$Order#v1"
LEDGER_STREAM = b"space:ledger"


def _id(seed: str) -> Identity:
    import hashlib
    return Identity.from_seed(hashlib.sha256(seed.encode()).digest())


FOUNDER, READER, MEMBER, WRITER = (_id(s) for s in ("secrecy-f", "secrecy-reader", "secrecy-member",
                                                     "secrecy-writer"))


class Clock:
    def __init__(self, millis):
        self.millis = millis

    def __call__(self):
        return self.millis / 1000


class LinkNet:
    """Peers by id, a link between every pair. ``taps`` sees every frame into a peer; ``dropping`` names a peer
    whose frames are lost (a push lost on the way)."""

    def __init__(self):
        self.peers: dict[str, "LinkPeer"] = {}
        self.frames: list[tuple[str, str, str, bytes]] = []  # (from, to, kind, body)
        self.dropping: set[str] = set()

    def deliver(self, sender: "LinkPeer", kind: str, body: bytes, to: str | None, only: str | None = None):
        if sender.identity.peer_id in self.dropping:
            return
        env = wire.envelope(sender.group, kind, sender.identity.peer_id,
                            wire.hlc_now(sender.identity.peer_id, sender._now_ms()), body, to)
        target_ids = [to] if to else [only] if only else [p for p in self.peers if p != sender.identity.peer_id]
        for target_id in target_ids:
            target = self.peers.get(target_id)
            if target is None or not target._accepts(env):
                continue
            self.frames.append((sender.identity.peer_id, target_id, kind, body))
            # every link is a seed link from both ends: the receiver answers the sender as its seed
            target.seed_peer = sender.identity.peer_id
            target._handle(dict(env))

    def into(self, peer: "LinkPeer", needle: bytes) -> int:
        """The frames into a peer whose body holds ``needle``."""
        return sum(1 for _, to, _, body in self.frames if to == peer.identity.peer_id and needle in body)


class LinkPeer(Peer):
    """A peer of a ``LinkNet``: its links reach every other peer; an unaddressed frame goes on each, a frame for
    one link (``_send_link``) on that link alone, an addressed frame to its peer."""

    def __init__(self, net: LinkNet, identity: Identity, clock, founder: str):
        super().__init__(identity, GROUP, clock=clock, founder=founder)
        self.net = net
        self._running = True
        self._socket = object()
        net.peers[identity.peer_id] = self

    def _send(self, kind, body, to=None):
        self.net.deliver(self, kind, body, to)

    def _link_members(self):
        return [p for p in self.net.peers if p != self.identity.peer_id]

    def _send_link(self, kind, body, member):
        self.net.deliver(self, kind, body, None, only=member)


def _book(f: LinkPeer):
    return f.warrants.write_book(
        spaces={"jobs": "guarded", "lobby": "open", "ledger": "closed", "vault": "closed"},
        roles={"reporter": ("Reads the ledger", ["read ledger"]),
               "orders": ("Drops orders into the ledger", ["write ledger own"]),
               "vault-writer": ("Drops into the vault", ["write vault own"]),
               "taker": ("Takes from the ledger", ["take ledger any"])})


def _fleet(warranted=True):
    """The founder, a reader, a plain member and a drop box, with the book and both grants everywhere."""
    net, clock = LinkNet(), Clock(T0)
    peers = [LinkPeer(net, i, clock, FOUNDER.peer_id) for i in (FOUNDER, READER, MEMBER, WRITER)]
    if warranted:
        for p in peers:
            p.enable_warrants()
    for p in peers:
        p.introduce()
    f, r, n, wr = peers
    if warranted:
        _book(f)
        f.warrants.grant(w.peer_subject(r.identity.peer_id), ["reporter"])
        f.warrants.grant(w.peer_subject(wr.identity.peer_id), ["orders"])
        for p in peers:
            assert p.warrants.book() is not None
            assert p.warrants.index.grant(w.peer_subject(r.identity.peer_id), T0) is not None
            assert p.warrants.index.grant(w.peer_subject(wr.identity.peer_id), T0) is not None
    return net, clock, peers


def _rounds(peers, n=3):
    """``n`` anti-entropy rounds: each peer pulls every space it follows."""
    for _ in range(n):
        for p in peers:
            for space in sorted(p._followed_spaces()):
                p.pull_space(space)


def _count(peer, space) -> int:
    """The entries a peer's replica holds, whether or not its agent may read them (D29h judges reads per agent)."""
    from agentspaces.identity import space_id_local
    sid = space_id_local(f"{GROUP}/{space}")
    return sum(1 for dto in peer.states.values() if (dto.get("record") or {}).get("spaceId") == sid)


def _write(peer, space, value, type_name=TASK):
    return peer.write_entry(space, type_name, value, lease_millis=HOUR)


def test_a_reader_gets_a_closed_space_and_a_non_reader_gets_nothing_by_any_path():
    net, _, (f, r, n, wr) = _fleet()
    for p in (f, r):
        p.pull_space("ledger")
    n.pull_space("jobs")
    n.pull_space("lobby")
    n.pull_space("ledger")  # an honest member that does not read leaves the stream out of its own pull
    for i in range(5):
        _write(f, "ledger", {"topic": f"secret-{i}", "n": i})
    _write(f, "jobs", {"topic": "job", "n": 1})
    _write(f, "lobby", {"topic": "hello", "n": 1})
    _rounds([f, r, n, wr])
    assert _count(r, "ledger") == 5, "the reader gets every entry"
    assert _count(n, "jobs") == 1 and _count(n, "lobby") == 1, "guarded and open spaces reach the member as before"
    assert _count(n, "ledger") == 0, "PREVENTED: the plain member holds none of the closed space"
    assert net.into(r, LEDGER_STREAM) > 0, "the tap sees the stream on the reader's links"
    assert net.into(n, LEDGER_STREAM) == 0, "no frame into the plain member names the closed stream, by any path"
    assert f.serving_to("ledger", n.identity.peer_id) == Serving.NONE
    assert n.serving_to("ledger", f.identity.peer_id) == Serving.NONE, "left out both ways"
    assert f.serving_to("ledger", r.identity.peer_id) == Serving.FULL
    assert f.pushes_skipped > 0, "the holder left the member out of every push"
    assert sum(f.withheld().values()) == 0, "an honest member never asks for what it may not read"
    assert list(f.withheld()) == list(w.WITHHELD_KINDS)
    # a member that bypasses its own gate and asks anyway draws nothing, and is counted
    f._on_digest(n.identity.peer_id, wire.digest_body({"space:ledger": b""}), False)
    assert _count(n, "ledger") == 0 and net.into(n, LEDGER_STREAM) == 0
    assert f.withheld()["pull"] == 1 and f.withheld_by_stream() == {"space:ledger": 1}
    assert not f._answer_displaced(n.identity.peer_id, {"space:ledger": b""})
    assert f.withheld()["displaced"] == 1


def test_a_reader_that_loses_read_stops_receiving_at_once_and_keeps_what_it_held():
    net, clock, (f, r, n, wr) = _fleet()
    ledger_r = Space(r, "ledger")
    f.pull_space("ledger")
    for i in range(3):
        _write(f, "ledger", {"topic": f"before-{i}", "n": i})
    _rounds([f, r])
    assert _count(r, "ledger") == 3
    f.warrants.revoke(w.peer_subject(r.identity.peer_id))
    assert not f.warrants.index.peer_reads(r.identity.peer_id, "ledger", clock.millis), "counted at the holder"
    for i in range(3):
        _write(f, "ledger", {"topic": f"after-{i}", "n": i})
    _rounds([f, r, n, wr])
    assert _count(r, "ledger") == 3, "T15: what it read stays; nothing written after the revocation arrives"
    with pytest.raises(w.SpaceAdmissionError, match="is not admitted to read on space 'ledger'"):
        ledger_r.read_all(Template(TASK), 100)  # D29h: its agent, without read now, reads none of it
    assert f.serving_to("ledger", r.identity.peer_id) == Serving.NONE


def test_a_grant_that_arrives_starts_the_flow_within_one_round():
    _, clock, (f, r, n, wr) = _fleet()
    f.pull_space("ledger")
    n.pull_space("ledger")  # followed, served nothing yet
    for i in range(4):
        _write(f, "ledger", {"topic": f"held-{i}", "n": i})
    _rounds([f, r, n, wr])
    assert _count(n, "ledger") == 0
    f.warrants.grant(w.peer_subject(n.identity.peer_id), ["reporter"])
    assert n.warrants.index.peer_reads(n.identity.peer_id, "ledger", clock.millis)
    assert f.warrants.index.peer_reads(n.identity.peer_id, "ledger", clock.millis)
    assert _count(n, "ledger") == 4, "the grant starts the flow at once: the newly served member's targeted round"


def test_a_take_only_peer_is_served_and_takes_while_a_write_only_peer_stays_a_drop_box():
    _, clock, (f, r, n, wr) = _fleet()
    n.pull_space("ledger")
    f.warrants.grant(w.peer_subject(n.identity.peer_id), ["taker"])
    assert f.warrants.index.peer_reads(n.identity.peer_id, "ledger", clock.millis)
    assert n.warrants.index.peer_reads(n.identity.peer_id, "ledger", clock.millis)
    for i in range(3):
        _write(f, "ledger", {"topic": f"job-{i}", "n": i})
    _rounds([f, n])
    assert _count(n, "ledger") == 3, "D29g: take implies serving"
    assert f.serving_to("ledger", n.identity.peer_id) == Serving.FULL
    assert len(Space(n, "ledger").read_all(Template(TASK), 10)) == 3, "D29g per agent: it sees what it may take"
    taken = n.take_entry("ledger", TASK, lease_millis=HOUR, settle_seconds=0.0, timeout_seconds=1.0)
    assert taken is not None, "and takes it"
    assert wr.drop_box("ledger"), "a write-only peer is still a drop box"
    assert f.serving_to("ledger", wr.identity.peer_id) == Serving.COLLECT


def test_a_drop_box_writers_entries_land_at_readers_and_it_gets_nothing_back():
    net, _, (f, r, n, wr) = _fleet()
    for p in (f, r):
        p.pull_space("ledger")
    _write(f, "ledger", {"topic": "secret", "n": 1})
    assert _count(r, "ledger") == 1
    ledger_w = Space(wr, "ledger")
    assert ledger_w.drop_box()
    assert f.serving_to("ledger", wr.identity.peer_id) == Serving.COLLECT
    assert wr.serving_to("ledger", f.identity.peer_id) == Serving.DELIVER
    assert wr.serving_to("ledger", n.identity.peer_id) == Serving.NONE
    # the first order rides the eager push; the second's push is lost, so only the readers' pulls bring it
    _write(wr, "ledger", {"id": "o-1"}, ORDER)
    net.dropping.add(wr.identity.peer_id)
    _write(wr, "ledger", {"id": "o-2"}, ORDER)
    net.dropping.clear()
    assert len(Space(f, "ledger").read_all(Template(ORDER), 10)) == 1
    _rounds([f, r, n, wr], 1)
    for reader in (f, r):
        assert len(Space(reader, "ledger").read_all(Template(ORDER), 10)) == 2, "both orders land at both readers"
    assert ledger_w.drop_box_answers > 0, "the lost order came by a reader's pull"
    _rounds([f, r, n, wr])
    assert ledger_w.known_entries() == 2, "PREVENTED: the drop box holds its own two orders and no reader's entry"
    assert net.into(wr, b"secret") == 0, "no frame into the drop box carries another's entry"
    assert _count(n, "ledger") == 0
    # acknowledged, the drop box offers nothing more: quiet rounds move no delta either way
    answers = ledger_w.drop_box_answers
    _rounds([f, r, n, wr], 5)
    assert ledger_w.drop_box_answers == answers, "nobody re-offers the stream every round"
    assert sum(f.withheld().values()) == 0 and sum(wr.withheld().values()) == 0


def test_a_drop_box_learns_only_that_its_entry_arrived_not_what_became_of_it():
    _, _, (f, r, n, wr) = _fleet()
    f.pull_space("ledger")
    ledger_w = Space(wr, "ledger")
    _write(wr, "ledger", {"id": "o-1"}, ORDER)
    assert len(Space(f, "ledger").read_all(Template(ORDER), 10)) == 1
    _rounds([f, wr], 2)  # acknowledged
    before = f.acknowledgements_for("ledger", wr.identity.peer_id)
    answers = ledger_w.drop_box_answers
    taken = f.take_entry("ledger", ORDER, lease_millis=HOUR, settle_seconds=0.0, timeout_seconds=1.0)
    assert taken is not None
    f.complete_entry("ledger", taken)
    _rounds([f, r, n, wr], 4)
    assert Space(f, "ledger").read_all(Template(ORDER), 10) == [], "the reader completed it"
    assert f.acknowledgements_for("ledger", wr.identity.peer_id) == before, \
        "D29i: the acknowledgement names the state the writer wrote, before and after the take"
    assert before.startswith(b"e:")
    assert ledger_w.drop_box_answers == answers, "the writer sends nothing again: quiet"
    assert ledger_w.known_entries() == 1, "the writer's own copy is untouched"
    assert not wr.states[taken].get("completed")
    assert ledger_w.read_all(Template(ORDER), 10) == [{"id": "o-1"}], \
        "D44: the writer reads its own entry as it wrote it, though the reader took and completed it"


def test_a_write_only_agent_reads_back_exactly_its_own_entries():
    _, clock, (f, r, n, wr) = _fleet()
    f.pull_space("ledger")
    analyst, clerk = n.identity.agent("analyst"), n.identity.agent("clerk")
    f.warrants.grant(w.agent_subject(analyst), ["reporter"])
    f.warrants.grant(w.agent_subject(clerk), ["orders"])
    assert n.warrants.index.peer_reads(n.identity.peer_id, "ledger", clock.millis)
    reader = Space(n, "ledger", agent_name="analyst")
    writer = Space(n, "ledger", agent_name="clerk")
    with pytest.raises(w.SpaceAdmissionError):
        writer.read_all(Template(ORDER), 10)  # D29h: no read and nothing of its own: refused
    heard = []
    writer.notify(Template(ORDER), heard.append)
    _write(f, "ledger", {"id": "the-founders"}, ORDER)
    mine = n.write_entry("ledger", ORDER, {"id": "the-clerks"}, agent_name="clerk", lease_millis=HOUR)
    assert _count(n, "ledger") == 2 and _count(f, "ledger") == 2
    assert len(reader.read_all(Template(ORDER), 10)) == 2, "the reader reads both"
    assert writer.read_all(Template(ORDER), 10) == [{"id": "the-clerks"}], \
        "D44: the writer reads exactly its own entry"
    assert len(heard) == 1, "it hears its own entry only"
    taken = f.take_entry("ledger", ORDER, lease_millis=HOUR, settle_seconds=0.0, timeout_seconds=1.0,
                         matches=lambda value, tags: value.get("id") == "the-clerks")
    assert taken == mine
    _rounds([f, n], 1)
    assert n._claim_of(mine) is not None, "the take reaches the peer"
    assert [e.value for e in reader.entries(Template(ORDER), 10, include_taken=False)] == [{"id": "the-founders"}]
    assert [(e.value, e.taken) for e in writer.entries(Template(ORDER), 10)] == [({"id": "the-clerks"}, True)], \
        "D44: the writer sees its entry as its replica holds it, taken here, and nothing of another's"


def test_a_peer_without_read_or_write_cannot_attach_a_closed_space_and_a_writer_attaches_a_drop_box():
    _, clock, (f, r, n, wr) = _fleet()
    with pytest.raises(w.SpaceAdmissionError, match="cannot attach the closed space 'vault'") as refused:
        Space(n, "vault")
    assert "AZ-E-04" in str(refused.value)
    assert n.warrants.index.refusals.count("vault", "read", "no-read") > 0
    f.warrants.grant(w.peer_subject(n.identity.peer_id), ["vault-writer"])
    assert n.warrants.index.peer_writes(n.identity.peer_id, "vault", clock.millis)
    vault = Space(n, "vault")
    assert vault.drop_box(), "a writer without read attaches a drop box"
    # guarded and open spaces attach for everyone, as before
    assert n.warrants.refuses_attach("jobs") is None and n.warrants.refuses_attach("lobby") is None
    Space(n, "jobs")
    Space(n, "lobby")


def test_a_block_a_closed_space_references_is_served_only_to_its_readers():
    net, _, (f, r, n, wr) = _fleet()
    big = "x" * (wire.INLINE_PAYLOAD_LIMIT + 1024)
    entry = _write(f, "ledger", {"topic": big, "n": 1})
    cid = f.states[entry]["record"]["payloadRef"]
    assert cid and cid in f.blocks
    ledger_r = Space(r, "ledger")
    assert ledger_r.read_all(Template(TASK), 10) == [], "a read never blocks: it starts the block's fetch"
    assert len(ledger_r.read_all(Template(TASK), 10)) == 1, "the reader fetches the block"
    assert cid in r.blocks
    n._block_asked[cid] = 0.0  # as if it asked: a spoiler that bypasses its own gate
    n.send_addressed("BLOCK_WANT", wire.block_want_body(cid), f.identity.peer_id)
    assert cid not in n.blocks, "PREVENTED"
    assert f.withheld()["payload"] == 1, "the want is withheld and counted"
    assert f.serves_payload(r.identity.peer_id, cid)
    assert not f.serves_payload(n.identity.peer_id, cid)
    assert f.serves_payload(n.identity.peer_id, "zUnreferenced"), "a payload no space references is served as before"


def test_a_frame_of_a_gated_stream_crosses_no_relay_without_read():
    net, _, (f, r, n, wr) = _fleet()
    f.pull_space("ledger")
    _write(f, "ledger", {"topic": "secret", "n": 1})
    f._seed = object()  # a dial-only link: every member but the seed is reached through it
    f.seed_peer = n.identity.peer_id
    body = cbor.dumps({"deltas": cbor.canonical_map({"space:ledger": b"\x00"})})
    sent = len(net.frames)
    f.send_addressed("PULL_RESP", body, r.identity.peer_id)
    assert len(net.frames) == sent, "not sent through the member without read"
    assert f.unroutable_by_stream() == {"space:ledger": 1}
    assert f.withheld()["relay"] == 1
    f.seed_peer = r.identity.peer_id
    f.send_addressed("PULL_RESP", cbor.dumps({"deltas": cbor.canonical_map({"space:jobs": b"\x00"})}),
                     n.identity.peer_id)
    assert len(net.frames) == sent + 1, "a stream that is not gated passes as before"


def test_on_one_peer_an_agent_with_read_reads_and_one_without_is_refused_and_hears_nothing():
    _, clock, (f, r, n, wr) = _fleet()
    f.pull_space("ledger")
    analyst, helper = n.identity.agent("analyst"), n.identity.agent("helper")
    f.warrants.grant(w.agent_subject(analyst), ["reporter"])
    assert n.warrants.index.peer_reads(n.identity.peer_id, "ledger", clock.millis), \
        "D29a: an agent's read makes its peer a reader"
    assert f.warrants.index.peer_reads(n.identity.peer_id, "ledger", clock.millis)
    a = Space(n, "ledger", agent_name="analyst")
    b = Space(n, "ledger", agent_name="helper")
    heard_a, heard_b = [], []
    a.notify(Template(TASK), heard_a.append)
    b.notify(Template(TASK), heard_b.append)
    _write(f, "ledger", {"topic": "for-the-analyst", "n": 1})
    assert _count(n, "ledger") == 1
    assert [v["topic"] for v in a.read_all(Template(TASK), 10)] == ["for-the-analyst"]
    before = n.warrants.index.refusals.count("ledger", "read", "no-grant")
    with pytest.raises(w.SpaceAdmissionError, match="is not admitted to read on space 'ledger'") as refused:
        b.read_all(Template(TASK), 10)
    assert "read ledger any needs" in str(refused.value)
    with pytest.raises(w.SpaceAdmissionError):
        b.read(Template(TASK))
    assert n.warrants.index.refusals.count("ledger", "read", "no-grant") == before + 2, \
        "each refusal is counted, as a write's is"
    assert len(heard_a) == 1, "notifications reach the reader"
    assert heard_b == [], "and only the reader"
    assert n.find(TASK) == [], "the peer's own agent reads none of it either"
    assert helper != analyst
    # guarded and open spaces read as before for every agent
    _write(f, "jobs", {"topic": "job", "n": 1})
    assert Space(n, "jobs", agent_name="helper").read(Template(TASK)) is not None


def test_a_legacy_group_and_a_space_that_is_not_closed_are_gated_nowhere():
    net, _, (f, r, n, wr) = _fleet(warranted=False)
    for p in (f, r, n, wr):
        assert p.serving_to("ledger", n.identity.peer_id) == Serving.FULL
        assert not p.drop_box("ledger") and not p._gated("ledger")
    Space(n, "ledger")  # attaches as ever
    sent = len(net.frames)
    n.pull_space("ledger")
    expected = wire.digest_body({"space:ledger": b"", **{s: b"" for s in revocation.STREAMS}})
    pulls = [body for frm, _, kind, body in net.frames[sent:] if kind == "DIGEST"]
    assert pulls and all(body == expected for body in pulls), "the same DIGEST, byte for byte"
    entry = _write(f, "ledger", {"topic": "anyone", "n": 1})
    assert all(entry in p.states for p in (r, n, wr))
    assert f.pushes_skipped == 0 and sum(f.withheld().values()) == 0 and f.unroutable_by_stream() == {}
    # in a warranted group a guarded space's pull is the legacy DIGEST too
    net2, _, (f2, r2, n2, w2) = _fleet()
    assert not n2._gated("jobs")
    sent = len(net2.frames)
    n2.pull_space("jobs")
    expected = wire.digest_body({"space:jobs": b"", **{s: b"" for s in revocation.STREAMS}})
    assert [b for _, _, k, b in net2.frames[sent:] if k == "DIGEST"] == [expected] * 3
