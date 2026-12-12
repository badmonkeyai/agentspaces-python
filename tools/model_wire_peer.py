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

"""The Python ``model-wire-peer`` (srad/model-wire-clients.md §4, MW-08): the peer the
cross-language test ``ModelWireAcrossLanguagesTest`` drives against Java.

    python tools/model_wire_peer.py <seed host:port> <founding>

It joins the founding text's group through the seed (spaces ``model-requests`` and
``conversations``), serves the model ``python-thinker``, and prints one JSON object per line:
``{"ready":true,"peer":"<peer id>","lang":"python"}`` once joined, then one answer per command
read from stdin, one JSON object per line:

    {"cmd":"chat","model":M,"text":T}              -> {"chat":{"text","reasoning":[{"text","provider","kind","data"}],"usage":[p,c,t],"servedBy"}}
    {"cmd":"stream","model":M,"text":T}            -> {"stream":{"text","deltas":n,"reasoning":[...]}}
    {"cmd":"turn","session":S,"model":M,"text":T}  -> {"turn":{"text","seqs":[...]}}
    {"cmd":"read","session":S}                     -> {"read":{"messages":[{"role","text","reasoning":[{"provider","data"}]}]}}
    {"cmd":"quit"}                                 -> the process exits

A failure answers ``{"error":"<message>"}``. ``python-thinker`` answers ``"python answers: <the
last user line>"`` with one reasoning part (``"python weighed it"``, payload ``{"provider":
"python", "kind": "signature", "data": "sig-python"}``), usage (3, 5, 8) and finish ``STOP``;
streamed, in two chunks, the second the last. It takes only requests that name it: a request
naming no model is left to the fleet's other servers."""

import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from agentspaces.identity import Identity, group_id_from_founding  # noqa: E402
from agentspaces.model_server import ModelServer  # noqa: E402
from agentspaces.models import Models  # noqa: E402
from agentspaces.peer import Peer  # noqa: E402
from agentspaces.sessions import Sessions  # noqa: E402

LANG = "python"


class Thinker:
    """The contract's model: the same answer whole or in two deltas."""

    def __init__(self, lang: str = LANG):
        self.lang = lang

    def _reasoning(self) -> dict:
        return {"kind": "reasoning", "text": f"{self.lang} weighed it",
                "payload": {"provider": self.lang, "kind": "signature", "data": f"sig-{self.lang}"}}

    @staticmethod
    def _last_user_text(messages) -> str:
        return next((m.get("text") or "" for m in reversed(messages) if m.get("role") == "user"), "")

    def __call__(self, messages, options, tools):
        return {"text": f"{self.lang} answers: {self._last_user_text(messages)}", "parts": [self._reasoning()],
                "usage": (3, 5, 8), "finish_reason": "STOP"}

    def stream(self, messages, options, tools):
        yield f"{self.lang} answers: "
        yield {"text": self._last_user_text(messages), "parts": [self._reasoning()], "usage": (3, 5, 8),
               "finish_reason": "STOP"}


def _reasoning(reply: dict) -> list:
    return [{"text": p.get("text", ""), **{k: (p.get("payload") or {}).get(k) for k in ("provider", "kind", "data")}}
            for p in reply.get("reasoning") or []]


def _usage(reply: dict) -> list:
    usage = reply.get("usage") or {}
    return [usage.get("prompt"), usage.get("completion"), usage.get("total")]


class ModelWirePeer:
    """The commands over a joined peer, serving ``<lang>-thinker``."""

    def __init__(self, peer, lang: str = LANG, timeout="60s"):
        self.lang = lang
        self.models = Models(peer, timeout=timeout)
        self.sessions = Sessions(peer, agent=f"{lang}-peer", models=self.models)
        self.server = ModelServer(peer, {f"{lang}-thinker": Thinker(lang)}, default_model=None).start()

    def handle(self, command: dict) -> dict:
        cmd = command.get("cmd")
        if cmd == "chat":
            reply = self.models.chat(command["model"], [command["text"]])
            return {"chat": {"text": reply["text"], "reasoning": _reasoning(reply), "usage": _usage(reply),
                             "servedBy": reply.get("served_by")}}
        if cmd == "stream":
            with self.models.stream(command["model"], [command["text"]]) as stream:
                deltas = sum(1 for delta in stream if delta.kind == "text")
                reply = stream.result()
            return {"stream": {"text": reply["text"], "deltas": deltas, "reasoning": _reasoning(reply)}}
        if cmd == "turn":
            reply = self.sessions.turn(command["session"], command["model"], [command["text"]])
            return {"turn": {"text": reply["text"], "seqs": reply["seqs"]}}
        if cmd == "read":
            return {"read": {"messages": [
                {"role": m.get("role"), "text": m.get("text", ""),
                 "reasoning": [{"provider": (p.get("payload") or {}).get("provider"),
                                "data": (p.get("payload") or {}).get("data")} for p in m.get("reasoning") or []]}
                for m in self.sessions.messages(command["session"])]}}
        raise ValueError(f"unknown command: {cmd!r}")

    def answer(self, line: str) -> dict | None:
        """The answer to one stdin line; None for a blank line."""
        if not line.strip():
            return None
        try:
            command = json.loads(line)
            if not isinstance(command, dict):
                raise ValueError("a command is a JSON object")
            return self.handle(command)
        except KeyError as e:
            return {"error": f"missing field {e}"}
        except Exception as e:
            return {"error": str(e) or type(e).__name__}

    def close(self) -> None:
        self.server.stop()


def say(value: dict) -> None:
    print(json.dumps(value, separators=(",", ":")), flush=True)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) < 2:
        print("usage: python tools/model_wire_peer.py <seed host:port> <founding>", file=sys.stderr)
        return 2
    seed, founding = argv[0], argv[1]
    peer = Peer(Identity.generate(), group_id_from_founding(founding.encode("utf-8")))
    deadline = time.monotonic() + 60
    while True:  # the seed may still be starting
        try:
            peer.connect(seed)
            break
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(1.0)
    served = ModelWirePeer(peer)
    for space in ("model-requests", "conversations"):
        peer.pull_space(space)
    time.sleep(0.1)  # settle
    say({"ready": True, "peer": peer.identity.peer_id, "lang": LANG})
    try:
        for line in sys.stdin:
            if line.strip() and _is_quit(line):
                break
            answer = served.answer(line)
            if answer is not None:
                say(answer)
    finally:
        served.close()
        peer.close()
    return 0


def _is_quit(line: str) -> bool:
    try:
        return json.loads(line).get("cmd") == "quit"
    except (ValueError, AttributeError):
        return False


if __name__ == "__main__":
    sys.exit(main())
