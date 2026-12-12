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
"""The fleet's session log from Python (srad/model-wire-clients.md MW-06, MW-07): the
``SessionRecord``, ``SessionEventRecord`` and ``SessionLock`` records Spring AI's
``SpaceSessionRepository`` and LangChain4j's ``SpaceSessionStore`` keep, under the same lock, so
a conversation moves between a Python peer and a Spring or LangChain4j worker. Messages are the
dicts of ``agentspaces.models``.

    sessions = Sessions(peer, agent="analyst")
    sessions.append("trip-42", ["Which way to Basel?"])
    reply = sessions.turn("trip-42", "thinker", ["And after that?"])   # history + turn to the model, both appended
    sessions.messages("trip-42")                                         # the active view, as dicts

An append takes the session's ``SessionLock`` (waiting up to 10 s), writes one
``SessionEventRecord`` of type ``MESSAGE`` per message with the next ``seq`` and one new
``version`` for the append, and completes the lock with the new head. The first append creates
the session: its ``SessionRecord`` and ``SessionLock(id, 0, 0)``. Every write is leased for the
record's time left plus a minute. ``messages`` reads the active view: the events after the newest
``COMPACTION`` boundary, with the events that boundary pins, summarises or preserves."""

from __future__ import annotations

import json
import time
import uuid
from typing import Iterable

from .model_wire import (ConversationSnapshot, SessionEventRecord, SessionLock, SessionRecord, instant_nanos,
                         instant_text)
from .models import Models, from_wire, holder_lock, to_wire
from .space import Space, Template, duration_millis, eq

DEFAULT_SPACE = "conversations"
"""The session log's space unless told otherwise, as in the Spring and LangChain4j memory."""

READ_LIMIT = 100_000
GRACE_MILLIS = 60_000
LOCK_WAIT = "10s"
LOCK_LEASE = "30s"
RETIRE_LEASE = "30s"
REFRESH_SECONDS = 1.0
QUIET_SECONDS = 0.15
KEPT = ("pinnedEventIds", "summaryEventIds", "preservedEventIds")


def message_type(role: str | None) -> str:
    return {"assistant": "ASSISTANT", "system": "SYSTEM", "tool": "TOOL"}.get(role or "", "USER")


def _ids(text) -> list[str]:
    """A compaction's event ids: a JSON array of strings; nothing when it is not one."""
    if not text or not str(text).strip():
        return []
    try:
        ids = json.loads(text)
    except ValueError:
        return []
    return [i for i in ids if isinstance(i, str)] if isinstance(ids, list) else []


def active_view(log: list[SessionEventRecord]) -> list[SessionEventRecord]:
    """The messages of a log in seq order as the Java stores read them: after the newest
    ``COMPACTION``, with the events its ``pinnedEventIds``, ``summaryEventIds`` and
    ``preservedEventIds`` name first, each event once."""
    boundary = next((i for i in range(len(log) - 1, -1, -1) if log[i].type == "COMPACTION"), -1)
    if boundary < 0:
        view = list(log)
    else:
        by_id: dict[str, SessionEventRecord] = {}
        for event in log:
            by_id.setdefault(event.eventId, event)
        placed: set[str] = set()
        view = []
        payload = log[boundary].payload
        for key in KEPT:
            for event_id in _ids(payload.get(key)):
                event = by_id.get(event_id)
                if event is not None and event_id not in placed:
                    placed.add(event_id)
                    view.append(event)
        for event in log[boundary + 1:]:
            if event.eventId not in placed:
                placed.add(event.eventId)
                view.append(event)
    return [e for e in view if e.type == "MESSAGE" and e.message is not None]


class Sessions:
    """The session log over a peer: ``space`` defaults to ``conversations``, ``ttl`` (a new
    session's time to live) to 24 h; ``agent`` labels a new session (its ``agentName``);
    ``models`` is the model service ``turn`` calls (a ``Models`` over the same peer when none is
    given)."""

    def __init__(self, peer, space: str = DEFAULT_SPACE, ttl="24h", agent: str | None = None,
                 models: Models | None = None, agent_identity=None, agent_name: str = "sessions"):
        self.peer = peer
        self.space = Space(peer, space, agent=agent_identity, agent_name=agent_name)
        self.ttl_millis = duration_millis(ttl)
        self.agent = agent
        self._models = models
        # one append at a time on this peer (the SessionLock orders the fleet, and two takes by one holder
        # cannot be told apart by the claim lattice)
        self._local = holder_lock(self.space)

    @property
    def models(self) -> Models:
        if self._models is None:
            self._models = Models(self.peer)
        return self._models

    # ---------------------------------------------------------------------- reading

    def _refresh(self) -> None:
        """Brings the replica up to date before a read: this client pulls a space on demand, so a
        read pulls it (at most once a second) and waits while its states keep folding, up to a
        second; a session another peer wrote before this one joined is read whole."""
        peer = self.peer
        seen = peer.fold_count
        if peer.pull_space_paced(self.space.name, REFRESH_SECONDS):
            deadline = time.monotonic() + REFRESH_SECONDS
            while time.monotonic() < deadline and peer.await_fold(QUIET_SECONDS, since=seen):
                seen = peer.fold_count

    def record(self, session_id: str) -> SessionRecord | None:
        """The session's record (the earliest, should two writers have raced to create it)."""
        self._refresh()
        records = self.space.read_all(Template(SessionRecord, where={"sessionId": eq(session_id)}), READ_LIMIT)
        return min(records, key=lambda r: instant_nanos(r.createdAt) or 0, default=None)

    def exists(self, session_id: str) -> bool:
        return self.record(session_id) is not None

    def events(self, session_id: str) -> list[SessionEventRecord]:
        """Every event of the session, in log order."""
        self._refresh()
        events = self.space.read_all(Template(SessionEventRecord, where={"sessionId": eq(session_id)}), READ_LIMIT)
        return sorted(events, key=lambda e: e.seq)

    def messages(self, session_id: str) -> list[dict]:
        """The session's active view as message dicts; a session from before the log answers its
        ``ConversationSnapshot``."""
        view = active_view(self.events(session_id))
        if not view and self.record(session_id) is None:
            snapshots = self.space.read_all(Template(ConversationSnapshot,
                                                     where={"conversationId": eq(session_id)}), READ_LIMIT)
            latest = max(snapshots, key=lambda s: s.version, default=None)
            return [] if latest is None else [from_wire(m) for m in latest.messages]
        return [from_wire(e.message) for e in view]

    # ---------------------------------------------------------------------- writing

    def _lease_millis(self, record: SessionRecord | None) -> int:
        expires = None if record is None else instant_nanos(record.expiresAt)
        if expires is None:
            return self.ttl_millis
        left = expires // 1_000_000 - int(time.time() * 1000)
        return max(left, 0) + GRACE_MILLIS

    def _create(self, session_id: str) -> None:
        now = time.time_ns() // 1000 * 1000
        metadata = {"agentName": json.dumps(self.agent)} if self.agent else {}
        record = SessionRecord(session_id, instant_text(now), instant_text(now + self.ttl_millis * 1_000_000),
                               metadata)
        lease = self._lease_millis(record)
        self.space.write(record, lease=lease)
        self.space.write(SessionLock(session_id, 0, 0), lease=lease)

    def _take_lock(self, session_id: str):
        taken = self.space.take(Template(SessionLock, where={"sessionId": eq(session_id)}), lease=LOCK_LEASE,
                                timeout=LOCK_WAIT)
        if taken is None:
            raise RuntimeError(f"session {session_id} is busy: its lock was not free within {LOCK_WAIT}")
        return taken

    def append(self, session_id: str, messages: Iterable) -> list[int]:
        """Appends messages in order under the session's lock, creating the session on its first
        append. Answers the seqs the messages took."""
        fresh = [to_wire(m) for m in messages]
        if not fresh:
            return []
        with self._local:
            record = self.record(session_id)
            if record is None:
                self._create(session_id)
                record = self.record(session_id)
            lock = self._take_lock(session_id)
            head: SessionLock = lock.value
            lease = self._lease_millis(record)
            version = head.version + 1
            seq = head.seq
            seqs = []
            try:
                for message in fresh:
                    seq += 1
                    self.space.write(SessionEventRecord(str(uuid.uuid4()), session_id, seq, version, instant_text(),
                                                        "MESSAGE", message_type(message.role), message.text or "",
                                                        message), lease=lease)
                    seqs.append(seq)
            finally:
                lock.complete(SessionLock(session_id, seq, version if seq != head.seq else head.version),
                              lease=lease)
            return seqs

    def delete(self, session_id: str) -> None:
        """Removes the session and its log, under its lock."""
        with self._local:
            if self.record(session_id) is None:
                self._retire(Template(ConversationSnapshot, where={"conversationId": eq(session_id)}))
                return
            lock = self._take_lock(session_id)
            self._retire(Template(SessionEventRecord, where={"sessionId": eq(session_id)}))
            self._retire(Template(SessionRecord, where={"sessionId": eq(session_id)}))
            lock.complete()

    def _retire(self, template: Template) -> None:
        """Every live match out of the space: one this peer wrote is cancelled, as only its issuer
        may; any other is taken and completed."""
        mine = self.peer.identity.peer_id + "/"
        for found in self.space.entries(template, READ_LIMIT):
            if str(found.issuer).startswith(mine):
                self.peer.cancel_entry(self.space.name, found.entry_id, agent=self.space.agent)
                continue
            taken = self.space.take(Template(template.type, where=_field_of(found.value)), lease=RETIRE_LEASE,
                                    timeout="2s")
            if taken is not None:
                taken.complete()

    # ------------------------------------------------------------------------ a turn

    def turn(self, session_id: str, model: str, added: Iterable, options: dict | None = None,
             tools: Iterable | None = None) -> dict:
        """Sends the session's messages, then ``added``, to ``model``; appends ``added`` and the
        reply as one append. Answers the reply, with ``seqs``, the log positions the turn took."""
        added = list(added)
        reply = self.models.chat(model, self.messages(session_id) + added, options, tools)
        reply["seqs"] = self.append(session_id, added + [reply])
        return reply


def _field_of(value) -> dict:
    """The template fields that single out one record of the log."""
    if isinstance(value, SessionEventRecord):
        return {"eventId": eq(value.eventId)}
    if isinstance(value, SessionRecord):
        return {"sessionId": eq(value.sessionId), "createdAt": eq(value.createdAt)}
    if isinstance(value, ConversationSnapshot):
        return {"conversationId": eq(value.conversationId), "version": eq(value.version)}
    raise TypeError(type(value).__name__)
