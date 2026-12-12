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
"""The session log from Python (srad/model-wire-clients.md MW-06, MW-07) on the in-memory fleet:
the SessionLock protocol (create, take, append with the next seq and one version per append,
complete with the new head), appends from two peers in one order, the active view after a
compaction boundary, delete, a busy lock, the snapshot fallback, and ``turn`` on a scripted model."""

import threading

import pytest
from fleet import fleet, until

from agentspaces import sessions as sessions_module
from agentspaces.model_server import ModelServer
from agentspaces.model_wire import (ConversationSnapshot, SessionEventRecord, SessionLock, SessionRecord,
                                    WireMessage, instant_nanos, instant_text)
from agentspaces.models import Models, to_wire
from agentspaces.sessions import Sessions
from agentspaces.space import Space, Template

GROUP = "zPythonSessions"
SIGNED = {"kind": "reasoning", "text": "weighed",
          "payload": {"provider": "scripted", "kind": "signature", "data": "sig-s"}}


def _space(peer):
    return Space(peer, "conversations", agent_name="probe")


def test_appends_follow_the_lock_protocol_and_read_back_in_order():
    peer, = fleet(GROUP, 1)
    log = Sessions(peer, agent="analyst", ttl="2h")
    reply = {"role": "assistant", "text": "Take the ICE", "parts": [SIGNED]}
    assert log.append("trip-1", ["Which way to Basel?", reply]) == [1, 2]
    assert log.append("trip-1", [{"role": "system", "text": "be brief"}]) == [3]
    assert log.append("trip-1", []) == []
    probe = _space(peer)
    record, = probe.read_all(Template(SessionRecord), 10)
    assert record.sessionId == "trip-1" and record.metadata == {"agentName": '"analyst"'}
    lived = (instant_nanos(record.expiresAt) - instant_nanos(record.createdAt)) / 1e9
    assert lived == pytest.approx(7200, abs=1)
    lock, = probe.read_all(Template(SessionLock), 10)
    assert (lock.sessionId, lock.seq, lock.version) == ("trip-1", 3, 2)
    events = log.events("trip-1")
    assert [(e.seq, e.version, e.type, e.messageType) for e in events] == [
        (1, 1, "MESSAGE", "USER"), (2, 1, "MESSAGE", "ASSISTANT"), (3, 2, "MESSAGE", "SYSTEM")]
    assert events[1].text == "Take the ICE" and instant_nanos(events[1].timestamp) is not None
    # MW-07: the reasoning comes back with its payload
    messages = log.messages("trip-1")
    assert messages[0] == {"role": "user", "text": "Which way to Basel?"}
    assert messages[1]["reasoning"] == [SIGNED] and messages[2]["role"] == "system"
    assert log.exists("trip-1") and not log.exists("trip-2")


def test_two_peers_append_to_one_session_in_one_order():
    one, two = fleet(GROUP, 2)
    first, second = Sessions(one), Sessions(two)
    first.append("shared", ["from one"])
    seqs = {}

    def append(name, log, n):
        seqs[name] = log.append("shared", [f"{name} {i}" for i in range(n)])
    threads = [threading.Thread(target=append, args=("one", first, 2)),
               threading.Thread(target=append, args=("two", second, 3))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert sorted(seqs["one"] + seqs["two"]) == [2, 3, 4, 5, 6]
    assert seqs["one"] in ([2, 3], [5, 6]) and seqs["two"] in ([2, 3, 4], [4, 5, 6])
    assert until(5, lambda: [e.seq for e in second.events("shared")] == [1, 2, 3, 4, 5, 6])
    assert sorted({e.version for e in first.events("shared")}) == [1, 2, 3]
    assert [m["text"] for m in second.messages("shared")][0] == "from one"
    lock, = _space(two).read_all(Template(SessionLock), 10)
    assert (lock.seq, lock.version) == (6, 3)


def _event(event_id, seq, kind="MESSAGE", text="", payload=None):
    message = WireMessage("user", text) if kind == "MESSAGE" else None
    return SessionEventRecord(event_id, "compacted", seq, seq, instant_text(), kind,
                              "USER" if message else "", text, message, payload or {}, {}, False)


def test_the_active_view_starts_after_the_newest_compaction_with_the_events_it_keeps():
    peer, = fleet(GROUP, 1)
    log = Sessions(peer)
    log.append("compacted", ["seed"])  # the record and the lock, as a Java compactor would find them
    writer = _space(peer)
    for event in (_event("e1", 2, text="pinned"), _event("e2", 3, text="dropped"),
                  _event("e3", 4, text="preserved"), _event("s1", 5, text="the summary"),
                  _event("c1", 6, "COMPACTION", payload={"pinnedEventIds": '["e1"]', "summaryEventIds": "[]",
                                                         "preservedEventIds": '["e3","missing"]'}),
                  _event("e4", 7, text="after the first"),
                  _event("c2", 8, "COMPACTION", payload={"pinnedEventIds": '["e1"]', "summaryEventIds": '["s1"]',
                                                         "preservedEventIds": '["e4","e1"]'}),
                  _event("e5", 9, text="latest")):
        writer.write(event, lease="1h")
    assert [m["text"] for m in log.messages("compacted")] == ["pinned", "the summary", "after the first", "latest"]
    # a boundary whose ids are not JSON keeps nothing before it
    writer.write(_event("c3", 10, "COMPACTION", payload={"pinnedEventIds": "not json"}), lease="1h")
    writer.write(_event("e6", 11, text="newest"), lease="1h")
    assert [m["text"] for m in log.messages("compacted")] == ["newest"]
    assert [e.seq for e in log.events("compacted")] == list(range(1, 12))


def test_delete_removes_the_session_and_its_log_under_the_lock():
    one, two = fleet(GROUP, 2)
    log = Sessions(one)
    log.append("gone", ["a", "b"])
    Sessions(two).append("gone", ["from two"])  # an event another peer wrote is taken, not cancelled
    assert until(5, lambda: len(log.events("gone")) == 3)
    log.delete("gone")
    probe = _space(one)
    assert until(5, lambda: not probe.read_all(Template(SessionEventRecord), 10))
    assert not probe.read_all(Template(SessionRecord), 10) and not probe.read_all(Template(SessionLock), 10)
    assert not log.exists("gone") and log.messages("gone") == [] and log.events("gone") == []
    log.delete("never-written")  # nothing to do
    # a new session under the same id starts over
    assert log.append("gone", ["again"]) == [1]


def test_an_append_fails_when_the_lock_stays_busy(monkeypatch):
    peer, other = fleet(GROUP, 2)
    log = Sessions(peer)
    log.append("busy", ["hello"])
    holder = Space(other, "conversations", agent_name="holder")
    assert until(5, lambda: holder.read_all(Template(SessionLock), 10))
    held = holder.take(Template(SessionLock), lease="1m", timeout="5s")
    assert held is not None
    monkeypatch.setattr(sessions_module, "LOCK_WAIT", "1s")
    with pytest.raises(RuntimeError, match="session busy is busy"):
        log.append("busy", ["blocked"])
    held.complete(held.value, lease="1h")
    assert log.append("busy", ["after"]) == [2]


def test_a_session_from_before_the_log_reads_its_snapshot():
    peer, = fleet(GROUP, 1)
    _space(peer).write(ConversationSnapshot("old", 2, [to_wire("from the snapshot")]), lease="1h")
    assert Sessions(peer).messages("old") == [{"role": "user", "text": "from the snapshot"}]


def test_a_turn_sends_the_history_and_appends_the_turn_and_the_reply():
    server_peer, client_peer = fleet(GROUP, 2)
    seen = []

    def model(messages, options, tools):
        seen.append(messages)
        return {"text": f"answer {len(messages)}", "parts": [SIGNED], "usage": (1, 1, 2)}
    with ModelServer(server_peer, {"thinker": model}):
        log = Sessions(client_peer, models=Models(client_peer, timeout="10s"))
        first = log.turn("t", "thinker", ["one"])
        assert first["text"] == "answer 1" and first["seqs"] == [1, 2]
        second = log.turn("t", "thinker", [{"role": "user", "text": "two"}])
        assert second["text"] == "answer 3" and second["seqs"] == [3, 4]
        # the history went to the model with the reasoning of the first reply
        assert [m["text"] for m in seen[1]] == ["one", "answer 1", "two"]
        assert seen[1][1]["reasoning"] == [SIGNED]
        assert [m["text"] for m in log.messages("t")] == ["one", "answer 1", "two", "answer 3"]
        assert [e.version for e in log.events("t")] == [1, 1, 2, 2]
