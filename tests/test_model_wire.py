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
"""The model-wire records (srad/model-wire-clients.md MW-01, MW-02, MW-07): every vector of
``agentspaces-model-wire``'s ``wire-golden.properties`` decodes to its typed record and encodes
back to the same bytes; the records normalise as their Java constructors do and read leniently;
messages map to and from the wire keeping every part.

The vectors are read from the workspace beside this checkout; without them the golden test skips,
and fails instead under ``AGENTSPACES_INTEROP_REQUIRED=1``."""

import os
import pathlib

import pytest

from agentspaces import cbor
from agentspaces.model_wire import (RECORDS, ModelChunk, ModelRequest, SessionEventRecord, WireMessage, WireOptions,
                                    WirePart, instant_nanos, instant_text)
from agentspaces.models import from_wire, reply_of, thinking, to_wire
from agentspaces.space import from_payload, schema_of, to_payload

GOLDEN = (pathlib.Path(__file__).resolve().parents[2] / "agentspaces-model-wire" / "src" / "main" / "resources"
          / "wire-golden.properties")


def _vectors() -> dict:
    if not GOLDEN.exists():
        if os.environ.get("AGENTSPACES_INTEROP_REQUIRED") == "1":
            pytest.fail(f"{GOLDEN} is missing and AGENTSPACES_INTEROP_REQUIRED=1")
        pytest.skip("agentspaces-model-wire/src/main/resources/wire-golden.properties is not beside this checkout")
    vectors = {}
    for line in GOLDEN.read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            name, hex_bytes = line.split("=", 1)
            vectors[name.strip()] = bytes.fromhex(hex_bytes.strip())
    return vectors


def test_every_golden_vector_decodes_to_its_record_and_encodes_back_to_the_same_bytes():
    vectors = _vectors()
    assert len(vectors) == 11
    for name, expected in vectors.items():
        cls = RECORDS[name.split("_")[0]]
        record = from_payload(cls, cbor.loads(expected))
        assert isinstance(record, cls)
        assert cbor.dumps(to_payload(record)) == expected, name


def test_the_golden_records_decode_to_typed_nested_records():
    vectors = _vectors()
    request = from_payload(ModelRequest, cbor.loads(vectors["ModelRequest"]))
    assert request.requestId == "req-1" and request.stream is True and request.requester == "analyst"
    assistant = request.messages[1]
    assert isinstance(assistant, WireMessage) and isinstance(assistant.parts[0], WirePart)
    assert assistant.parts[0].payload.data == "sig-abc" and assistant.toolCalls[0].name == "fleet_pricer"
    assert request.messages[0].media[0].data == b"\x01\x02\x03"
    assert isinstance(request.options, WireOptions) and request.options.temperature == 0.2
    event = from_payload(SessionEventRecord, cbor.loads(vectors["SessionEventRecord_message"]))
    assert event.timestamp == "2026-12-04T10:15:31.500Z" and event.message.role == "assistant"


def test_schema_names_are_the_java_binary_names():
    assert schema_of(ModelRequest) == "ai.badmonkey.agentspaces.springai.model.wire.ModelRequest#v1"
    assert len(RECORDS) == 21
    for name, cls in RECORDS.items():
        assert schema_of(cls) == f"ai.badmonkey.agentspaces.springai.model.wire.{name}#v1"


def test_records_normalise_as_java_does_and_read_leniently():
    chunk = from_payload(ModelChunk, {"requestId": "r", "seq": 2, "unknown": "dropped"})
    assert chunk.deltas == [] and chunk.attempt == 0 and chunk.last is False and chunk.usage is None
    part = WirePart(None, None, None, attributes={"b": 1, "a": "x"})
    assert (part.kind, part.text, part.summary, part.origin, part.originKind) == ("unknown", "", "", "", "")
    assert list(part.attributes) == ["a", "b"] and part.attributes["b"] == "1"
    options = WireOptions("m", temperature=1, maxTokens=7)
    assert isinstance(options.temperature, float) and options.extra == {}
    request = ModelRequest("r", None)
    assert request.model == "" and request.messages == [] and request.tools == []
    # a map field is written in canonical key order, whatever order it was given in
    assert list(WireMessage("user", "x", metadata={"zz": "1", "a": "2"}).metadata) == ["a", "zz"]


def test_instants_print_as_java_prints_them():
    assert instant_text(1_764_843_330_000_000_000) == "2025-12-04T10:15:30Z"
    assert instant_text(1_764_843_330_500_000_000) == "2025-12-04T10:15:30.500Z"
    assert instant_text(1_764_843_330_123_456_000) == "2025-12-04T10:15:30.123456Z"
    assert instant_text(1_764_843_330_123_456_789) == "2025-12-04T10:15:30.123456789Z"
    assert instant_nanos("2025-12-04T10:15:30.5Z") == 1_764_843_330_500_000_000
    assert instant_nanos("not an instant") is None


def test_a_reply_handed_back_as_a_message_keeps_every_part_and_its_payload():
    vectors = _vectors()
    response = from_payload(RECORDS["ModelResponse"], cbor.loads(vectors["ModelResponse"]))
    reply = reply_of(response.generations, response.usage, response.model, response.servedBy)
    assert reply["finish_reason"] == "TOOL_CALLS" and reply["usage"] == {"prompt": 12, "completion": 34, "total": 46}
    assert reply["reasoning"][0]["payload"] == {"provider": "anthropic", "kind": "signature", "data": "sig-abc"}
    assert thinking(reply) == "price the order first"
    # MW-07: the reply as the next turn's assistant message is the message the server wrote
    assert to_wire(reply) == response.generations[0].output
    tool = {"role": "tool", "id": "call-1", "name": "fleet_pricer", "text": '{"total":28.5}'}
    assert from_wire(to_wire(tool))["text"] == '{"total":28.5}'
    assert to_wire("hello") == WireMessage("user", "hello")
    with pytest.raises(TypeError):
        to_wire(42)
