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
"""The dial-only peer's periodic anti-entropy rounds (SPEC §5.3; Java's ``PeerNode.runAntiEntropy``,
``GroupRuntime.claimAntiEntropyRound`` and ``GossipBus.antiEntropyTick``; owner approval 2026-12-12).

Before, the Python peer pulled a space only on a link (connect, reconnect, resume) or an explicit pull, so
a lost rumor, a cancel above all, stayed until the next link: example 33's Python PDT reader kept a head
the Java readers had cancelled. Now every base period (the founding's gossip period, 1 s by default,
doubling while quiet up to 32 times) the peer sends its seed its own digests, and the seed answers what
differs.

Every test runs on a ``VirtualTime``: nothing waits out a real timer. The deterministic tests stop the
rounds' thread from starting and call ``anti_entropy_tick`` after moving the clock; the one test of the
thread waits only for that thread to answer."""

import threading

import pytest

from agentspaces import cbor, records, wire
from agentspaces import revocation as revocations
from agentspaces.identity import Identity
from agentspaces.peer import (ANTI_ENTROPY_PERIOD_CEILING_S, ANTI_ENTROPY_PERIOD_FLOOR_S, ANTI_ENTROPY_STRETCH,
                              Peer, present)
from agentspaces.timesource import VirtualTime
from test_hlc_logical_limit import T

GROUP = "zPythonAntiEntropy"
SPACE = "tasks"


class _Socket:
    def close(self):
        pass


class LinkedPeer(Peer):
    """A peer on a virtual clock, linked in-process to the other peers of a ``Wire``: an addressed frame
    reaches its peer, an unaddressed one every other, and the wire may drop a frame on its way. The
    rounds' thread does not start (``threaded`` False), so a test runs each round by hand."""

    def __init__(self, wire_, source, threaded=False, **options):
        super().__init__(Identity.generate(), GROUP, time_source=source, **options)
        self.wire = wire_
        self.threaded = threaded
        self.sent = []
        self.digest_sent = threading.Event()
        self._running = True
        self._socket = _Socket()
        wire_.peers[self.identity.peer_id] = self

    def _ensure_anti_entropy_thread(self):
        if self.threaded:
            super()._ensure_anti_entropy_thread()

    def _send(self, kind, body, to=None):
        if self._socket is None:
            return
        self.sent.append((kind, body, to))
        if kind == "DIGEST":
            self.digest_sent.set()
        env = wire.envelope(self.group, kind, self.identity.peer_id,
                            wire.hlc_now(self.identity.peer_id, self._now_ms()), body, to)
        targets = [self.wire.peers[to]] if to else [p for pid, p in self.wire.peers.items()
                                                   if pid != self.identity.peer_id]
        for target in targets:
            if self.wire.drops(self, target, kind, body):
                continue
            if target._accepts(env):
                target._handle(env)
        if kind == "RUMOR" and to is None:  # gossip hands a rumor of its own back to its writer
            rumor = cbor.loads(body)
            if str(rumor.get("streamId", "")).startswith("space:"):
                delta = cbor.loads(rumor["payload"])
                if isinstance(delta.get("state"), dict):
                    self._fold(delta["state"])


class Wire:
    """The in-process links, with a drop rule: ``drop_rumors_to`` loses every space rumor to one peer."""

    def __init__(self):
        self.peers = {}
        self.drop_rumors_to = None
        self.dropped = 0

    def drops(self, sender, target, kind, body) -> bool:
        if kind == "RUMOR" and target is self.drop_rumors_to \
                and str(cbor.loads(body).get("streamId", "")).startswith("space:"):
            self.dropped += 1
            return True
        return False


def _seeded_pair(source):
    """A writer and a reader, each the other's seed: the reader follows the space and holds an entry the
    writer wrote, read off a rumor."""
    w = Wire()
    writer, reader = LinkedPeer(w, source), LinkedPeer(w, source)
    writer.seed_peer, reader.seed_peer = reader.identity.peer_id, writer.identity.peer_id
    reader._pulled_spaces.add(SPACE)
    entry_id = writer.write_entry(SPACE, "T#v1", {"x": 1}, lease_millis=600_000)
    assert present(reader.states[entry_id])
    return w, writer, reader, entry_id


def _digests(peer) -> list:
    """The digests maps of every DIGEST the peer sent, in order."""
    return [records.decode(body, "Bodies.Digest")["digests"] for kind, body, _ in peer.sent if kind == "DIGEST"]


# ------------------------------------------------------------------ a missed cancel, learnt in one round

def test_a_peer_that_missed_a_cancel_learns_it_within_one_round():
    vt = VirtualTime(start_wall_ms=T)
    w, writer, reader, entry_id = _seeded_pair(vt)
    withdrawn = []
    reader.on_withdrawn = withdrawn.append
    reader._arm_anti_entropy()  # the link is ready and its pulls went out: the first round

    w.drop_rumors_to = reader  # the cancel's rumor is lost on the reader's link
    writer.cancel_entry(SPACE, entry_id)
    assert w.dropped == 1
    assert not present(writer.states[entry_id])
    assert present(reader.states[entry_id]), "the reader holds the stale state: no pull came"
    w.drop_rumors_to = None

    assert not reader.anti_entropy_tick(), "no round before one period has passed"
    assert present(reader.states[entry_id])
    vt.advance(reader.anti_entropy_period_s)
    assert reader.anti_entropy_tick(), "one base period after the link-ready pulls, a round runs"

    assert not present(reader.states[entry_id]), "the round's answer carried the cancel"
    assert [dto["record"]["entryId"] for dto in withdrawn] == [entry_id]
    assert reader.anti_entropy_rounds == 1
    # The round offered the reader's own text digest of the space (not an empty one), so the writer
    # answered only the state that differed.
    (space_digest,) = [d[f"space:{SPACE}"] for d in _digests(reader) if f"space:{SPACE}" in d]
    assert f"e:{entry_id}=".encode() in space_digest
    answers = [cbor.loads(body)["deltas"] for kind, body, to in writer.sent if kind == "PULL_RESP"]
    assert len(answers) == 1 and set(answers[0]) == {f"space:{SPACE}"}


def test_a_round_in_sync_moves_nothing_and_offers_the_revocations_and_the_view_by_their_digests():
    vt = VirtualTime(start_wall_ms=T)
    w, writer, reader, entry_id = _seeded_pair(vt)
    held = dict(reader.states[entry_id])
    reader._arm_anti_entropy()
    vt.advance(reader.anti_entropy_period_s)
    assert reader.anti_entropy_tick()
    assert [kind for kind, _, _ in writer.sent if kind == "PULL_RESP"] == [], "nothing differed"
    assert reader.states[entry_id] == held
    control, space = _digests(reader)
    assert set(control) == {*revocations.STREAMS, "view"}
    assert control["view"] == reader.view_digest()
    assert set(space) == {f"space:{SPACE}"}


# ------------------------------------------------------------------ the period, its stretch and its setting

def test_quiet_rounds_double_the_period_up_to_32_times_and_activity_brings_the_base_back():
    vt = VirtualTime(start_wall_ms=T)
    peer = LinkedPeer(Wire(), vt)
    peer._pulled_spaces.add(SPACE)
    peer._arm_anti_entropy()
    base = peer.anti_entropy_period_s
    assert base == 1.0
    waits = []
    for _ in range(7):
        start = vt.monotonic()
        while not peer.anti_entropy_tick():
            vt.advance(base / 2)
        waits.append(vt.monotonic() - start)
    assert waits == [1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 32.0], "a quiet peer stretches, never past 32 times"
    assert ANTI_ENTROPY_STRETCH == 32

    vt.advance(5.0)
    assert not peer.anti_entropy_tick(), "stretched: 32 s after the last round"
    peer.write_entry(SPACE, "T#v1", {"x": 2})  # activity: a write of its own (and its fold)
    assert peer.anti_entropy_period_now_s() == base
    assert peer.anti_entropy_tick(), "the first activity brings the period back to the base at once"
    assert peer.anti_entropy_period_now_s() == base, "a round that saw activity: the next waits one base"
    vt.advance(base)
    assert peer.anti_entropy_tick()
    assert peer.anti_entropy_period_now_s() == 2 * base, "the round just run saw no activity since"


def test_the_base_period_is_the_foundings_gossip_period_unless_set():
    vt = VirtualTime(start_wall_ms=T)
    peer = LinkedPeer(Wire(), vt)
    assert peer.anti_entropy_period_s == 1.0, "Java's default gossip period before a founding is held"
    peer.founding = {"advertisement": {"gossip": {"fanout": 3, "period": "PT2.5S"}}}
    assert peer.anti_entropy_period_s == 2.5
    peer.anti_entropy_period_s = 0.5
    assert peer.anti_entropy_period_s == 0.5
    peer.anti_entropy_period_s = None
    assert peer.anti_entropy_period_s == 2.5
    assert LinkedPeer(Wire(), vt, anti_entropy_period_s=3).anti_entropy_period_s == 3.0
    for wrong in (ANTI_ENTROPY_PERIOD_FLOOR_S / 2, ANTI_ENTROPY_PERIOD_CEILING_S + 1, 0):
        with pytest.raises(ValueError, match="anti-entropy period"):
            peer.anti_entropy_period_s = wrong
        with pytest.raises(ValueError, match="anti-entropy period"):
            LinkedPeer(Wire(), vt, anti_entropy_period_s=wrong)


def test_no_round_runs_before_a_link_is_ready_or_while_the_link_is_down():
    vt = VirtualTime(start_wall_ms=T)
    peer = LinkedPeer(Wire(), vt)
    peer._pulled_spaces.add(SPACE)
    vt.advance(10)
    assert not peer.anti_entropy_tick() and peer.next_anti_entropy_s() is None, "no link was ready yet"
    peer._arm_anti_entropy()
    peer._socket = None  # the link went
    vt.advance(10)
    assert not peer.anti_entropy_tick() and peer.anti_entropy_rounds == 0
    peer._socket = _Socket()
    peer._arm_anti_entropy()  # the next link's pulls: one period from now
    assert not peer.anti_entropy_tick()
    vt.advance(1)
    assert peer.anti_entropy_tick() and peer.anti_entropy_rounds == 1


# ------------------------------------------------------------------ the thread, and close

def test_the_rounds_run_on_their_thread_and_closing_the_peer_stops_them():
    vt = VirtualTime(start_wall_ms=T)
    peer = LinkedPeer(Wire(), vt, threaded=True)
    peer._pulled_spaces.add(SPACE)
    peer._arm_anti_entropy()
    thread = peer._ae_thread
    assert thread is not None and thread.is_alive()
    assert not peer.digest_sent.is_set()

    vt.advance(peer.anti_entropy_period_s)
    assert peer.digest_sent.wait(5), "the thread ran the round that fell due"
    assert peer.anti_entropy_rounds == 1

    peer.close()
    thread.join(5)
    assert not thread.is_alive(), "close ends the rounds' thread"
    rounds, sent = peer.anti_entropy_rounds, len(peer.sent)
    peer._socket = _Socket()  # even with a socket again, a closed peer runs no round
    vt.advance(100)
    assert not peer.anti_entropy_tick()
    assert peer.next_anti_entropy_s() is None
    assert (peer.anti_entropy_rounds, len(peer.sent)) == (rounds, sent)
    peer._watch()  # the watchdog starts no thread for a closed peer
    assert peer._ae_thread is thread and not thread.is_alive()


# ------------------------------------------------------------------ the revocation digests

def test_the_revocation_digests_are_javas_text_digests():
    registry = revocations.Registry(lambda: None)
    assert registry.digest(revocations.PEER_STREAM) == b""
    registry.peers["zB"] = (3, 2, "bb", {})
    registry.peers["zA"] = (3, 1, "aa", {})
    registry.credentials["AGENT:zA/x"] = (3, 1, "cc", {})
    assert registry.digest(revocations.PEER_STREAM) == b"r:zA=aa\nr:zB=bb\n"
    assert registry.digest(revocations.CREDENTIAL_STREAM) == b"c:AGENT:zA/x=cc\n"
    assert registry.digest("view") == b""
