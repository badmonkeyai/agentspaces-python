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
"""The caught-up state (SPEC §7.3, *The caught-up state*; srad/replica-caught-up.md §2.5, §5).

The rule replays every trace of ``caughtup.json`` (the copy of ``tools/conformance/caughtup/caughtup.json``
that ``tools/conformance/caughtup/sync.sh`` keeps). The peer tests run on a ``VirtualTime`` over the
in-process links of ``test_anti_entropy_rounds``: the evidence is E3 (a pull answered with nothing left
out), the view is the seed while the link is up, and the deadlines ride the sweep. Nothing sleeps."""

import json
import logging
import pathlib
import threading

import pytest

from agentspaces import cbor, wire
from agentspaces.catchup import (ALONE, CATCHING, CATCHING_UP, CAUGHT_UP, CEILING, COVERED, FALLBACK, PENDING, PULLED,
                                 UNKNOWN, CatchUpRule, CaughtUpSettings, catching_value, fallback_value, lists,
                                 standing, standing_of, trusted)
from agentspaces.space import Space
from agentspaces.timesource import VirtualTime
from test_anti_entropy_rounds import LinkedPeer, SPACE, Wire, _Socket, _digests
from test_hlc_logical_limit import T

HERE = pathlib.Path(__file__).parent
VECTORS = json.loads((HERE / "caughtup.json").read_text())
SOURCE = HERE.parent.parent / "tools" / "conformance" / "caughtup" / "caughtup.json"


@pytest.fixture(autouse=True)
def _sweep_by_hand(monkeypatch):
    """The sweep's thread does not start: each test runs the sweep (``run_once``) or the rule by hand, so no other
    thread judges the view or a deadline behind the test's back."""
    from agentspaces import space as space_module
    monkeypatch.setattr(space_module._Sweeper, "start", lambda self: None)


# ------------------------------------------------------------------ the rule, by the shared traces

def _replay(trace) -> list:
    s = trace["settings"]
    rule = None
    made = []
    for event in trace["events"]:
        at, op = event["at"], event["op"]
        if op == "open":
            rule = CatchUpRule.local() if trace["local"] else CatchUpRule.replicated(
                s["peers"], s["aloneMs"], s["ceilingMs"], s["rearmMs"], s["preferKeeper"], at)
            continue
        if op == "deadline":
            assert rule.next_deadline() == event["expect"], f"{trace['name']}: the deadline at {at}"
            continue
        t = {"admit": lambda: rule.admit(event["peer"], event["keeper"], at),
             "leave": lambda: rule.leave(event["peer"], at),
             "keeper": lambda: rule.keeper(event["peer"], event["keeper"], at),
             "held": lambda: rule.held(event["peer"], at),
             "covered": lambda: rule.covered(event["peer"], event["how"], at),
             "standing": lambda: _standing_event(rule, trace, event, at),
             "tick": lambda: rule.tick(at)}[op]()
        if t is not None:
            row = {"at": t.at, "state": t.state, "reason": t.reason, "took": t.took,
                   "covers": list(t.covers), "holders": list(t.holders)}
            if t.reason == COVERED:
                row.update(by=t.by, how=t.how)
            if t.rearm:
                row["empty"] = t.empty
            if t.fallback:
                row["fallback"] = True
            made.append(row)
    return made


def _standing_event(rule, trace, event, at):
    """Step 2: the member's hints, read through the codec for the trace's space; a member caught up only by the
    fallback is not trusted, as a catching one (§22.1)."""
    held = standing("1" if event["standing"] else None, event.get("catching"), trace["space"], event.get("fallback"))
    return rule.standing(event["peer"], held != UNKNOWN, not trusted(held), at)


def test_the_vectors_are_the_shared_file():
    assert VECTORS["version"] == 1 and len(VECTORS["traces"]) == 42
    if SOURCE.exists():  # in the workspace: the copy is the source (tools/conformance/caughtup/sync.sh)
        assert (HERE / "caughtup.json").read_bytes() == SOURCE.read_bytes()


@pytest.mark.parametrize("trace", VECTORS["traces"], ids=[t["name"] for t in VECTORS["traces"]])
def test_every_trace_replays_with_its_transitions(trace):
    assert _replay(trace) == trace["expect"]


def test_settings_hold_to_their_ranges():
    for wrong in ({"peers": 0}, {"peers": 9}, {"alone_ms": 999}, {"ceiling_ms": 3_600_001}, {"rearm_ms": -1}):
        with pytest.raises(ValueError):
            CaughtUpSettings(**wrong)
    assert CaughtUpSettings() == CaughtUpSettings(1, 30_000, 300_000, 120_000, True)


# ------------------------------------------------------------------ a peer and its seed

def _pair(source, entries=3):
    """A seed holding ``entries`` of the space and a reader linked to it (each the other's seed), the
    reader's space opened before any pull: catching up, with the seed in view."""
    w = Wire()
    seed, reader = LinkedPeer(w, source), LinkedPeer(w, source)
    seed.seed_peer, reader.seed_peer = reader.identity.peer_id, seed.identity.peer_id
    w.drop_rumors_to = reader  # the reader learns only by pulling
    for i in range(entries):
        seed.write_entry(SPACE, "T#v1", {"x": i}, lease_millis=600_000)
    space = Space(reader, SPACE)
    return w, seed, reader, space


def _transitions(reader):
    return [(t.state, t.reason) for t in reader._catch_ups[SPACE].transitions]


def test_a_pull_answered_whole_covers_the_replica():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    assert space.replica_state() == CATCHING_UP
    status = space.replica_status()
    assert (status.reason, status.holders, status.covers) == ("PENDING", (), ())
    vt.advance(2.4)
    reader.pull_space(SPACE)
    assert space.replica_state() == CAUGHT_UP
    status = space.replica_status()
    assert (status.reason, status.covers, status.holders) == (COVERED, (seed.identity.peer_id,),
                                                              (seed.identity.peer_id,))
    assert status.detail == f"covered by {seed.identity.peer_id[:8]} by pull"
    assert status.since_ms == T + 2400
    t = reader._catch_ups[SPACE].transitions[0]
    assert (t.took, t.by, t.how) == (2400, seed.identity.peer_id, PULLED)
    assert reader._space_entries(SPACE) == 3, "it turned with every entry the seed held"


def _pull_resp(seed, reader, deltas, remainder=None):
    body = {"deltas": cbor.canonical_map(deltas)}
    if remainder is not None:
        body["remainder"] = cbor.canonical_map(remainder)
    seed._send("PULL_RESP", cbor.dumps(body), to=reader.identity.peer_id)


def test_an_answer_with_states_left_out_makes_a_holder_not_a_cover():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    stream = f"space:{SPACE}"
    delta = seed.space_delta_for(SPACE, b"")
    _pull_resp(seed, reader, {stream: delta}, {stream: 7})
    assert space.replica_state() == CATCHING_UP
    assert space.replica_status().holders == (seed.identity.peer_id,)
    assert reader._catch_ups[SPACE].next_deadline_ms() == int(vt.monotonic() * 1000) + 300_000, \
        "a holder in view: only the ceiling ends it now, not the lone bound"
    _pull_resp(seed, reader, {stream: delta}, {stream: 0})
    assert space.replica_state() == CAUGHT_UP and space.replica_status().reason == COVERED


def test_an_undecodable_answer_is_no_cover():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    _pull_resp(seed, reader, {f"space:{SPACE}": b"\xff\x00not cbor"})
    assert space.replica_state() == CATCHING_UP and space.replica_status().holders == ()


def test_an_answer_from_a_member_outside_the_view_is_no_cover():
    vt = VirtualTime(start_wall_ms=T)
    w, seed, reader, space = _pair(vt)
    reader.seed_peer = None  # the seed is not known on this link: the view is empty
    reader.run_catch_ups()
    reader.pull_space(SPACE)
    assert space.replica_state() == CATCHING_UP


def test_a_seed_that_leaves_the_space_out_is_no_holder_and_the_lone_bound_turns_it():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt, entries=0)
    reader.pull_space(SPACE)  # the seed holds nothing of the space: no answer names it
    assert space.replica_state() == CATCHING_UP and space.replica_status().holders == ()
    vt.advance(29.999)
    reader.run_catch_ups()
    assert space.replica_state() == CATCHING_UP
    vt.advance(0.001)
    reader._sweeper.run_once()  # the sweep judges the deadlines
    assert space.replica_state() == CAUGHT_UP and space.replica_status().reason == ALONE
    assert reader._catch_ups[SPACE].transitions[-1].took == 30_000


def test_the_sweep_waits_for_the_next_deadline():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt, entries=0)
    assert reader._sweeper.next_wait() == pytest.approx(30.0)
    vt.advance(12)
    assert reader._sweeper.next_wait() == pytest.approx(18.0)


def test_a_holder_that_never_covers_ends_at_the_ceiling():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    stream = f"space:{SPACE}"
    _pull_resp(seed, reader, {stream: seed.space_delta_for(SPACE, b"")}, {stream: 1})
    vt.advance(299.999)
    reader.run_catch_ups()
    assert space.replica_state() == CATCHING_UP
    vt.advance(0.001)
    reader.run_catch_ups()
    assert space.replica_status().reason == CEILING


def test_the_view_is_the_seed_while_the_link_is_up_with_its_keeper_hint():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    sid = seed.identity.peer_id
    assert reader._catch_up_view() == {sid: False}
    reader.members[sid] = {"resourceHints": {"space.keeper": "1"}}
    assert reader._catch_up_view() == {sid: True}
    reader._socket = None
    assert reader._catch_up_view() == {}


def test_an_empty_view_for_the_rearm_wait_then_the_seed_again_catches_up_again():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    reader.pull_space(SPACE)
    assert space.replica_state() == CAUGHT_UP
    states = []
    space.on_replica_state(states.append)
    reader._socket = None  # the link went
    reader._catch_up_view_moved()
    vt.advance(60)
    reader._socket = _Socket()
    reader._catch_up_view_moved()
    assert space.replica_state() == CAUGHT_UP, "an empty view shorter than the re-arm wait stays sticky"
    reader._socket = None
    reader._catch_up_view_moved()
    vt.advance(120)
    reader._socket = _Socket()
    reader._catch_up_view_moved()  # the seed is back after two minutes of nobody
    assert space.replica_state() == CATCHING_UP and space.replica_status().reason == PENDING
    reader.pull_space(SPACE)
    assert space.replica_state() == CAUGHT_UP
    assert states == [CATCHING_UP, CAUGHT_UP]
    assert _transitions(reader) == [(CAUGHT_UP, COVERED), (CATCHING_UP, PENDING), (CAUGHT_UP, COVERED)]


def test_the_link_going_down_is_read_at_once():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    reader.pull_space(SPACE)
    reader._socket = None
    reader._catch_up_view_moved()
    assert reader._catch_ups[SPACE].rule.view() == ()


def _view(reader):
    return reader._catch_ups[SPACE].rule.view()


def test_a_seed_learnt_from_its_first_addressed_frame_enters_the_view_then():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt, entries=0)
    reader.seed_peer = None
    reader._seed = object()  # a dialled link whose seed is not known yet (tcp)
    reader.run_catch_ups()
    assert _view(reader) == ()
    vt.advance(10)
    seed._handle = lambda env: None  # the seed answers nothing more: no later frame admits it instead
    seed._send("PING", wire.ping_body(7), to=reader.identity.peer_id)
    assert reader.seed_peer == seed.identity.peer_id
    assert _view(reader) == (seed.identity.peer_id,), "admitted when the seed became known"
    assert reader._catch_ups[SPACE].next_deadline_ms() == int(vt.monotonic() * 1000) + 30_000, \
        "the lone bound counts from that admission"


def test_a_seed_attested_at_the_dial_enters_the_view_then():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt, entries=0)
    reader.seed_peer = None
    reader.run_catch_ups()
    reader._attested = seed.identity.peer_id
    try:
        reader._note_dialled(object())
    finally:
        reader._attested = None
    assert _view(reader) == (seed.identity.peer_id,)


def test_a_lost_link_and_a_close_empty_the_view_at_once():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    reader.pull_space(SPACE)
    assert _view(reader) == (seed.identity.peer_id,)

    def lost(count):
        raise OSError("connection closed")
    reader._read_exact = lost
    reader._running, reader._seed = True, None  # no seed to redial: the reader ends after the loss
    reader._read_loop()
    assert _view(reader) == ()
    reader._socket = _Socket()
    reader.run_catch_ups()
    assert _view(reader) == (seed.identity.peer_id,)
    reader.close()
    assert _view(reader) == ()


# ------------------------------------------------------------------ the catch-up pace

def test_rounds_keep_the_base_period_while_a_space_catches_up_then_stretch():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt, entries=0)
    reader._pulled_spaces.add(SPACE)
    reader._arm_anti_entropy()
    base = reader.anti_entropy_period_s
    for _ in range(4):
        vt.advance(base)
        assert reader.anti_entropy_tick(), "catching up: every base period has its round"
    assert reader.anti_entropy_period_now_s() == base
    vt.advance(30)
    reader.run_catch_ups()
    assert space.replica_state() == CAUGHT_UP
    vt.advance(base)
    assert reader.anti_entropy_tick()
    assert reader.anti_entropy_period_now_s() > base, "caught up: quiet rounds stretch again"


# ------------------------------------------------------------------ the API

def test_on_caught_up_runs_once_inline_when_caught_up_and_a_removed_one_never():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    ran, removed = [], []
    space.on_caught_up(lambda: ran.append("waiting"))
    remove = space.on_caught_up(lambda: removed.append("removed"))
    remove()
    assert ran == []
    reader.pull_space(SPACE)
    assert ran == ["waiting"] and removed == []
    reader.pull_space(SPACE)
    assert ran == ["waiting"], "one-shot"
    space.on_caught_up(lambda: ran.append("inline"))
    assert ran == ["waiting", "inline"], "already caught up: at once, before it returns"


def test_a_listener_removed_by_another_of_the_same_turn_never_runs():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    ran = []
    removers = []
    space.on_caught_up(lambda: (ran.append("first"), removers[0]()))
    removers.append(space.on_caught_up(lambda: ran.append("second")))
    reader.pull_space(SPACE)
    assert ran == ["first"], "removed after the turn took it, before it ran"


def test_a_listener_may_call_back_into_the_space_and_one_that_raises_is_dropped(caplog):
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    seen = []
    space.on_caught_up(lambda: seen.append(space.replica_status().reason))

    def boom(state):
        raise RuntimeError("listener fault")
    space.on_replica_state(boom)
    with caplog.at_level(logging.WARNING, logger="agentspaces.catchup"):
        reader.pull_space(SPACE)
    assert seen == [COVERED]
    assert "a replica-state listener threw; dropped" in caplog.text
    assert reader._catch_ups[SPACE]._state_listeners == []


def test_every_space_over_one_name_shares_the_state():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    other = Space(reader, SPACE, agent_name="other")
    reader.pull_space(SPACE)
    assert other.replica_state() == CAUGHT_UP and other._catch_up is space._catch_up


def test_settings_given_at_the_opening_apply_to_the_space():
    vt = VirtualTime(start_wall_ms=T)
    w = Wire()
    reader = LinkedPeer(w, vt)
    space = Space(reader, "records", caught_up=CaughtUpSettings(alone_ms=5_000))
    vt.advance(5)
    reader.run_catch_ups()
    assert space.replica_status().reason == ALONE


class SteppingTime(VirtualTime):
    """A virtual clock that moves itself when the test's own thread waits on it: a wait with a timeout jumps the
    clock to that timeout, and ``on_wait``, when set, runs once in place of the first wait. So the wait under test
    runs on the test's thread, with no second thread and no real time. Other threads (the sweep) wait as on any
    ``VirtualTime``."""

    on_wait = None

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.owner = threading.get_ident()

    def wait(self, condition, seconds, token=None):
        if threading.get_ident() != self.owner:
            return super().wait(condition, seconds, token)
        hook, self.on_wait = self.on_wait, None
        if hook is not None:
            hook()
            return True
        if seconds is not None and seconds > 0:
            self.advance(seconds)
        return False


def test_await_caught_up_answers_false_at_its_timeout_and_true_at_the_turn():
    vt = SteppingTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    started = vt.monotonic()
    assert space.await_caught_up("5s") is False, "a timeout answers False, it never raises"
    assert vt.monotonic() - started == pytest.approx(5.0)
    vt.on_wait = lambda: reader.pull_space(SPACE)  # the cover arrives while the caller waits
    assert space.await_caught_up("60s") is True
    assert space.await_caught_up(0) is True


def test_the_turn_wakes_a_waiting_await_at_once():
    vt = VirtualTime(start_wall_ms=T, real_guard=60.0)  # no re-check of its own while the test runs
    _, seed, reader, space = _pair(vt)
    answers = []
    waiter = threading.Thread(target=lambda: answers.append(space.await_caught_up("1h")))
    waiter.start()
    while not reader._catch_ups[SPACE]._changed._waiters:
        pass  # the waiter is in its wait (no clock moves)
    reader.pull_space(SPACE)
    waiter.join(10)  # a guard, never waited out when green
    assert answers == [True], "the turn woke the wait"


def test_a_space_on_a_peer_with_no_catch_up_counts_as_caught_up():
    class Bare:
        group = "g"

    space = Space.__new__(Space)
    space._catch_up = None
    assert space.replica_state() == CAUGHT_UP and space.replica_status().reason == "LOCAL"
    ran = []
    space.on_caught_up(lambda: ran.append(1))
    assert ran == [1] and space.await_caught_up("1s") is True


# ------------------------------------------------------------------ step 2: the standing hints (srad §3.5, §16)

def test_the_standing_codec_mirrors_javas_standing_hints():
    assert catching_value([], []) == "*", "none open counts as every space catching up"
    assert catching_value(["a", "b"], []) is None, "none catching: the hint is absent"
    assert catching_value(["a", "b"], ["b", "a"]) == "*", "every open space catching"
    assert catching_value(["c", "a", "b"], ["c", "a"]) == "a,c", "sorted, comma-separated"
    assert catching_value(["a", "b,c"], ["b,c"]) == "*", "a name with a comma cannot be listed"
    assert catching_value(["a", "*"], ["*"]) == "*"
    assert catching_value(["a", ""], [""]) == "*"
    long = [f"space-{i:03d}" for i in range(60)]
    assert catching_value(long + ["z"], long) == "*", "a list past 512 bytes names every space"
    assert len(",".join(long[:46]).encode()) <= 512 and catching_value(long + ["z"], long[:46]) == ",".join(long[:46])
    assert catching_value(["｡", "\U0001F600", "x"], ["｡", "\U0001F600"]) == "\U0001F600,｡", \
        "Java's order: UTF-16 code units, so a surrogate pair sorts before U+FF61"
    assert lists("notes,task,tasks2", "tasks") is False and lists("notes,tasks", "tasks") is True
    assert lists("*", "tasks") is True and lists(None, "tasks") is False and lists("", "tasks") is False
    assert standing(None, "tasks", "tasks") == UNKNOWN, "a catching list without space.standing=1 is not read"
    assert standing("1", None, "tasks") == CAUGHT_UP and standing("1", "*", "tasks") == CATCHING


def _hints(peer) -> dict:
    return dict(peer._self_ad_content or ())


def _card(peer, hints: dict, at_ms: int) -> bytes:
    """A member's signed card with these resource hints, issued at ``at_ms``."""
    from agentspaces.identity import instant_iso
    ad = wire.peer_advertisement(peer.group, peer.identity, instant_iso(at_ms), resource_hints=hints)
    return wire.signed_peer_ad(ad, peer.identity)


def test_a_peer_advertises_its_standing_and_the_spaces_still_catching_up_at_most_once_a_second():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    for i in range(2):
        seed.write_entry("notes", "T#v1", {"x": i}, lease_millis=600_000)
    Space(reader, "notes")
    Space(reader, "zeta")
    reader.introduce()
    assert _hints(reader)["space.standing"] == "1" and _hints(reader)["space.catching"] == "*"
    reader._sweeper.run_once()
    assert reader.standing_changes == 0, "every open space catches up: '*' stays"
    reader.pull_space(SPACE)
    reader._sweeper.run_once()
    assert _hints(reader)["space.catching"] == "notes,zeta", "the turn introduced the peer again"
    assert seed.members[reader.identity.peer_id]["resourceHints"]["space.catching"] == "notes,zeta"
    vt.advance(0.25)
    reader.pull_space("notes")
    reader._sweeper.run_once()
    assert _hints(reader)["space.catching"] == "notes,zeta", "a second change within the second waits"
    assert reader._sweeper.next_wait() == pytest.approx(0.75), "the sweep wakes when it may go"
    vt.advance(0.75)
    reader._sweeper.run_once()
    assert _hints(reader)["space.catching"] == "zeta" and reader.standing_changes == 2
    vt.advance(30)
    reader._sweeper.run_once()  # zeta turns ALONE, a quiet second after the last change: at once
    assert "space.catching" not in _hints(reader) and _hints(reader)["space.standing"] == "1"
    assert reader.standing_changes == 3
    vt.advance(1)
    reader._pulled_spaces.add("followed")  # pulled with no Space: no state of its own, so it counts as catching up
    reader._sweeper.run_once()
    assert _hints(reader)["space.catching"] == "followed" and reader.standing_changes == 4


def test_with_standing_off_a_peer_advertises_neither_hint():
    vt = VirtualTime(start_wall_ms=T)
    w = Wire()
    peer = LinkedPeer(w, vt, caught_up_standing=False)
    Space(peer, SPACE)
    peer.introduce()
    assert "space.standing" not in _hints(peer) and "space.catching" not in _hints(peer)
    vt.advance(30)
    peer._sweeper.run_once()
    assert peer.standing_changes == 0


def test_a_catching_seed_gives_no_cover_until_its_card_says_caught_up_and_it_covers_again():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    sid = seed.identity.peer_id
    stream = f"space:{SPACE}"
    _pull_resp(seed, reader, {stream: seed.space_delta_for(SPACE, b"")}, {stream: 3})
    start = int(vt.monotonic() * 1000)
    assert reader._catch_ups[SPACE].next_deadline_ms() == start + 300_000, "a holder in view: the ceiling only"
    reader._accept_peer_ad(_card(seed, {"space.standing": "1", "space.catching": f"notes,{SPACE}"}, T))
    assert reader._catch_ups[SPACE].next_deadline_ms() == start + 30_000, \
        "the card was read at once: no holder free of catching up, so the fallback's bound is due"
    reader.pull_space(SPACE)
    assert space.replica_state() == CATCHING_UP, "a catching seed's cover does not count"
    assert space.replica_status().holders == (sid,) and space.replica_status().covers == ()
    vt.advance(2)
    reader._accept_peer_ad(_card(seed, {"space.standing": "1"}, T + 2000))
    assert space.replica_state() == CATCHING_UP, "a cover given while catching stays void"
    reader.pull_space(SPACE)
    assert space.replica_state() == CAUGHT_UP and space.replica_status().reason == COVERED
    assert space.replica_status().detail == f"covered by {sid[:8]} by pull"


def test_a_seed_still_catching_covers_by_the_fallback_after_the_lone_bound(caplog):
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    reader._accept_peer_ad(_card(seed, {"space.standing": "1", "space.catching": "*"}, T))
    reader.pull_space(SPACE)
    vt.advance(29.999)
    reader._sweeper.run_once()
    assert space.replica_state() == CATCHING_UP
    vt.advance(0.001)
    with caplog.at_level(logging.INFO, logger="agentspaces.catchup"):
        reader._sweeper.run_once()
    assert space.replica_state() == CAUGHT_UP and space.replica_status().reason == COVERED
    assert space.replica_status().detail == f"covered by {seed.identity.peer_id[:8]} by pull (group restart)"
    assert reader._catch_ups[SPACE].transitions[-1].fallback is True
    assert "the group counts as restarted" in caplog.text


def test_a_rearm_clears_the_trusted_covers():
    rule = CatchUpRule.replicated(2, 30_000, 0, 120_000, False, 0)
    rule.admit("P", False, 0)
    rule.admit("Q", False, 0)
    rule.covered("P", PULLED, 100)
    assert rule.covered("Q", PULLED, 200).reason == COVERED
    rule.leave("P", 300)
    rule.leave("Q", 300)
    assert rule.admit("P", False, 200_000).rearm
    rule.admit("Q", False, 200_000)
    rule.held("P", 200_100)
    assert rule.covered("Q", PULLED, 200_200) is None, "P's cover from before the re-arm no longer counts"
    assert rule.covers() == ("Q",)


# ------------------------------------------------------------------ fallback hardening and the equal pull (srad §22, §23)

def test_the_fallback_codec_mirrors_javas_standing_hints():
    assert fallback_value(["a", "b"], []) is None, "none caught up by the fallback: the hint is absent"
    assert fallback_value(["a", "b"], ["b", "a"]) == "*", "every open space turned so"
    assert fallback_value(["c", "a", "b"], ["c", "a"]) == "a,c", "sorted, comma-separated"
    assert fallback_value(["a", "b,c"], ["b,c"]) == "*" and fallback_value(["a", "*"], ["*"]) == "*"
    long = [f"space-{i:03d}" for i in range(60)]
    assert fallback_value(long + ["z"], long) == "*", "a list past 512 bytes names every space"
    assert fallback_value(["｡", "\U0001F600", "x"], ["｡", "\U0001F600"]) == "\U0001F600,｡", "Java's order"
    assert standing("1", "tasks", "tasks", "tasks") == FALLBACK
    assert standing("1", "*", "tasks", "*") == FALLBACK
    assert standing("1", "notes", "tasks", "tasks") == CAUGHT_UP, "space.fallback alone is not read"
    assert standing(None, "tasks", "tasks", "tasks") == UNKNOWN
    assert standing("1", "tasks", "tasks", "notes") == CATCHING
    assert [trusted(s) for s in (UNKNOWN, CAUGHT_UP, CATCHING, FALLBACK)] == [True, True, False, False]
    card = {"space.standing": "1", "space.catching": "tasks", "space.fallback": "tasks"}
    assert standing_of(card, "tasks") == FALLBACK, "a card's three hints"


def test_a_seed_caught_up_only_by_the_fallback_gives_no_cover_before_the_bound():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    reader._accept_peer_ad(_card(seed, {"space.standing": "1", "space.catching": SPACE, "space.fallback": SPACE}, T))
    reader.pull_space(SPACE)
    assert space.replica_state() == CATCHING_UP, "a fallback seed's cover is not trusted"
    assert space.replica_status().holders == (seed.identity.peer_id,) and space.replica_status().covers == ()


def test_an_empty_answer_with_a_remainder_of_zero_covers_the_replica():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    _pull_resp(seed, reader, {}, {f"space:{SPACE}": 0})
    assert space.replica_state() == CAUGHT_UP and space.replica_status().reason == COVERED, \
        "the answer to an equal budgeted pull (§22.2) is E3"
    assert reader._catch_ups[SPACE].transitions[-1].how == PULLED


def test_an_empty_answer_with_states_left_out_is_no_cover():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    _pull_resp(seed, reader, {}, {f"space:{SPACE}": 4})
    assert space.replica_state() == CATCHING_UP and space.replica_status().holders == (seed.identity.peer_id,)


def test_the_fallback_pulls_the_seed_again_and_counts_only_the_fresh_cover():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    reader._accept_peer_ad(_card(seed, {"space.standing": "1", "space.catching": "*"}, T))
    reader.pull_space(SPACE)  # a cover at 0 from a catching seed: before the fallback, so it never counts
    pulls = len(_digests(reader))
    vt.advance(30)
    reader.run_catch_ups()
    assert len(_digests(reader)) == pulls + 1, "the fallback began with no turn: the seed is pulled again at once"
    assert space.replica_state() == CAUGHT_UP and reader._catch_ups[SPACE].transitions[-1].fallback is True
    assert reader._catch_ups[SPACE].transitions[-1].took == 30_000


def test_a_space_caught_up_by_the_fallback_stays_listed_and_is_named_until_a_rearm():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    Space(reader, "notes")  # the seed holds nothing of it: it turns ALONE at the bound
    reader._accept_peer_ad(_card(seed, {"space.standing": "1", "space.catching": "*"}, T))
    reader.pull_space(SPACE)  # the seed holds the space, but still catches it up
    reader.introduce()
    assert "space.fallback" not in _hints(reader)
    vt.advance(30)
    reader._sweeper.run_once()
    assert reader._catch_ups[SPACE].caught_up_by_fallback() and not reader._catch_ups["notes"].caught_up_by_fallback()
    assert _hints(reader)["space.catching"] == SPACE and _hints(reader)["space.fallback"] == SPACE
    assert seed.members[reader.identity.peer_id]["resourceHints"]["space.fallback"] == SPACE, "introduced again"
    reader._socket = None  # the link went, for longer than the re-arm wait
    reader._catch_up_view_moved()
    vt.advance(120)
    reader._socket = _Socket()
    reader._catch_up_view_moved()
    assert space.replica_state() == CATCHING_UP and not reader._catch_ups[SPACE].caught_up_by_fallback()
    reader._sweeper.run_once()
    assert _hints(reader)["space.catching"] == "*", "both spaces re-armed and catch up again"
    assert "space.fallback" not in _hints(reader), "a re-arm clears the fallback name"


def test_a_fallback_change_within_the_second_waits_for_the_bound():
    vt = VirtualTime(start_wall_ms=T)
    _, seed, reader, space = _pair(vt)
    reader.replica_catch_up("notes", CaughtUpSettings(alone_ms=29_500))  # turns ALONE at 29.5 s
    reader._accept_peer_ad(_card(seed, {"space.standing": "1", "space.catching": "*"}, T))
    reader.pull_space(SPACE)
    vt.advance(29.5)
    reader._sweeper.run_once()
    assert _hints(reader)["space.catching"] == SPACE
    changes = reader.standing_changes
    vt.advance(0.5)
    reader._sweeper.run_once()  # SPACE turns by the fallback within the second of the last change
    assert reader._catch_ups[SPACE].caught_up_by_fallback()
    assert reader.standing_changes == changes and "space.fallback" not in _hints(reader)
    assert reader._sweeper.next_wait() == pytest.approx(0.5)
    vt.advance(0.5)
    reader._sweeper.run_once()
    assert _hints(reader)["space.fallback"] == SPACE and reader.standing_changes == changes + 1
