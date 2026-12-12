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
"""The interop peer ``tools/model_wire_peer.py`` (srad/model-wire-clients.md §4, MW-08) on the
in-memory fleet: its model answers as the contract says, whole and in two chunks, and every
command answers one JSON object of the contract's shape. Two of its peers stand in for two
languages, so each calls the other's model. The cross-language run itself is
``ModelWireAcrossLanguagesTest`` in the polyglot example."""

import importlib.util
import json
import pathlib
import subprocess
import sys

from fleet import fleet

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "tools" / "model_wire_peer.py"
_spec = importlib.util.spec_from_file_location("model_wire_peer", SCRIPT)
model_wire_peer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(model_wire_peer)

GROUP = "zPythonModelWirePeer"


def test_the_peer_answers_every_command_in_the_contracts_shape():
    python_peer, other_peer = fleet(GROUP, 2)
    python = model_wire_peer.ModelWirePeer(python_peer, timeout="10s")
    other = model_wire_peer.ModelWirePeer(other_peer, lang="other", timeout="10s")
    try:
        chat = python.answer(json.dumps({"cmd": "chat", "model": "other-thinker", "text": "Which way?"}))
        assert chat == {"chat": {"text": "other answers: Which way?",
                                 "reasoning": [{"text": "other weighed it", "provider": "other", "kind": "signature",
                                                "data": "sig-other"}],
                                 "usage": [3, 5, 8], "servedBy": other_peer.identity.peer_id}}
        stream = other.answer(json.dumps({"cmd": "stream", "model": "python-thinker", "text": "Stream it"}))
        assert stream == {"stream": {"text": "python answers: Stream it", "deltas": 2,
                                     "reasoning": [{"text": "python weighed it", "provider": "python",
                                                    "kind": "signature", "data": "sig-python"}]}}
        turn = python.answer(json.dumps({"cmd": "turn", "session": "s1", "model": "other-thinker", "text": "first"}))
        assert turn == {"turn": {"text": "other answers: first", "seqs": [1, 2]}}
        turn = other.answer(json.dumps({"cmd": "turn", "session": "s1", "model": "python-thinker", "text": "next"}))
        assert turn == {"turn": {"text": "python answers: next", "seqs": [3, 4]}}
        read = python.answer(json.dumps({"cmd": "read", "session": "s1"}))
        assert read == {"read": {"messages": [
            {"role": "user", "text": "first", "reasoning": []},
            {"role": "assistant", "text": "other answers: first",
             "reasoning": [{"provider": "other", "data": "sig-other"}]},
            {"role": "user", "text": "next", "reasoning": []},
            {"role": "assistant", "text": "python answers: next",
             "reasoning": [{"provider": "python", "data": "sig-python"}]}]}}
        assert python.answer("   ") is None
        assert python.answer(json.dumps({"cmd": "dance"})) == {"error": "unknown command: 'dance'"}
        assert "error" in python.answer("not json")
        assert python.answer(json.dumps({"cmd": "chat", "text": "x"})) == {"error": "missing field 'model'"}
    finally:
        python.close()
        other.close()


def test_the_peers_model_streams_in_two_chunks_and_ignores_requests_naming_no_model():
    thinker = model_wire_peer.Thinker()
    messages = [{"role": "user", "text": "earlier"}, {"role": "assistant", "text": "x"},
                {"role": "user", "text": "latest"}]
    whole = thinker(messages, {}, [])
    assert whole["text"] == "python answers: latest" and whole["usage"] == (3, 5, 8)
    first, second = list(thinker.stream(messages, {}, []))
    assert first == "python answers: " and second["text"] == "latest" and second["finish_reason"] == "STOP"
    peer, = fleet(GROUP, 1)
    served = model_wire_peer.ModelWirePeer(peer)
    try:
        assert served.server.default_model is None
        assert served.server.template.matches({"model": "python-thinker"})
        assert not served.server.template.matches({"model": ""})
    finally:
        served.close()


def test_the_script_names_its_arguments():
    done = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True, timeout=60)
    assert done.returncode == 2 and "<seed host:port> <founding>" in done.stderr
