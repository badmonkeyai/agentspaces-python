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
"""The event-driven PDT (AS-110, owner approval 2026-12-14; Java's ``Pdt.joinLoop`` and ``runDue``): the facade
schedules itself. Its loop runs only the due work, sleeps on the peer's time source until the next deadline, wakes
early on a change to the ref space, and stops on close; a run at the backstop that finds work no wake announced counts
a missed wake, and the process watchdog starts a dead loop again.

No test here calls ``tick()``. Every peer runs on one ``VirtualTime``, so time moves only by ``advance``, and
``_settle`` waits until each facade's loop is parked with nothing due (a synchronisation point, never a sleep). Before
2026-12-14 nothing in the library drove PDT, so the writer's superseded head was never cancelled, its live head was
never renewed and a watcher never heard of a new head unless the application called ``tick()``: each test below fails
on that code."""

from agentspaces.capabilities import Content, MemoryStore, Pipes
from agentspaces.pdt import NodeStore, Pdt
from agentspaces.pdt import refs as refs_module
from agentspaces.pdt.refs import CANCEL_GRACE_MS, PREF_TYPE
from agentspaces.peer import present
from agentspaces.space import Space
from agentspaces.timesource import VirtualTime
from fleet import Network, NetPeer

GROUP = "zPythonPdtEventDriven"
HALF_LEASE_S = 300.0  # half the 10-minute head lease: when a writer renews its live head


def _pair():
    vt = VirtualTime()
    network = Network()
    nodes = []
    for _ in range(2):
        peer = NetPeer(network, GROUP, time_source=vt)
        content = Content(Pipes(peer), Space(peer, "content"), MemoryStore(), seed=1)
        nodes.append((peer, Pdt(content, Space(peer, "pdt"), NodeStore(), seed=1, head_lease="10m")))
    for peer, _ in nodes:
        peer.introduce()
    for _, pdt in nodes:
        pdt.trees.advertise()
    _settle(*(pdt for _, pdt in nodes))
    return vt, nodes[0], nodes[1]


def _settle(*pdts) -> None:
    """Waits until each facade's loop has run everything due as of now and sleeps (none before 2026-12-14). A wake the
    loop holds for its change gap (``refs.CHANGE_GAP``, a quarter second after a run a wake asked for) is let run by
    moving the clock to the gap's end, so a settled loop holds no work."""
    for pdt in pdts:
        loop = getattr(pdt, "loop", None)
        if loop is None:
            continue
        for _ in range(20):
            assert loop.idle(10.0), "the loop settles"
            held = loop.held_until()
            if held is None:
                break
            vt = pdt.peer.time
            vt.advance(max(0.0, held - vt.monotonic()))
        else:
            raise AssertionError("the loop kept holding wakes")


def _runs(ref) -> int:
    return getattr(ref, "runs", 0)


def _counter(pdt, name: str) -> int:
    loop = getattr(pdt, "loop", None)
    return 0 if loop is None else getattr(loop, name)


def _heads(peer, root=None) -> dict:
    """The live head entries a peer holds, by entry id, with their root tag."""
    return {entry_id: (dto["record"].get("tags") or {}).get("root") for entry_id, dto in peer.states.items()
            if (dto.get("record") or {}).get("type") == PREF_TYPE and present(dto)
            and (root is None or (dto["record"].get("tags") or {}).get("root") == root)}


def test_a_writers_superseded_version_is_cancelled_after_the_grace_with_no_tick():
    """Proves the cancel grace is a deadline the loop keeps by itself: the writer's first version, superseded by its
    second, stays on both members through the grace and is cancelled on both once the grace passes, with no tick()."""
    vt, (pa, a), (pb, _b) = _pair()
    facts = a.map_ref("facts")
    first = facts.swap(lambda m: m.assoc("k", 1)).root()
    second = facts.swap(lambda m: m.assoc("k", 2)).root()
    _settle(a)
    vt.advance(CANCEL_GRACE_MS / 1000 - 0.5)
    _settle(a)
    assert _heads(pa, first) and _heads(pb, first), "the grace keeps it for a lagging reader"
    vt.advance(1.0)
    _settle(a)
    assert not _heads(pa, first) and not _heads(pb, first), "cancelled on every member once the grace passed"
    assert set(_heads(pa).values()) == {second}


def test_a_writers_live_head_is_renewed_at_half_its_lease_with_no_tick():
    """Proves the renewal at half the head lease is a deadline the loop keeps by itself: the reader sees the lease
    move to a full lease from the renewal, and the head is still the value past the lease it was written with."""
    vt, (pa, a), (pb, b) = _pair()
    root = a.map_ref("facts").swap(lambda m: m.assoc("k", 1)).root()
    _settle(a, b)
    (entry_id,) = _heads(pb, root)
    written_expiry = pb.states[entry_id]["leaseValue"]["expiresAtMillis"]
    vt.advance(HALF_LEASE_S + 0.5)
    _settle(a, b)
    renewed = pb.states[entry_id]["leaseValue"]["expiresAtMillis"]
    assert renewed == vt.wall_ms() + 600_000 > written_expiry, "renewed by the loop at half its lease"
    vt.advance(HALF_LEASE_S)  # past the lease the head was written with
    _settle(a, b)
    assert b.map_ref("facts").deref().to_dict() == {"k": 1}


def test_an_idle_ref_does_no_work_between_its_deadlines():
    """Proves there is no interval and no poll: a ref whose only deadline is its head's renewal is not run at all
    while time passes short of it, backstop runs included; it runs when the renewal falls due (and once more for the
    renewal's own change to the ref space, which a change signal cannot tell from another's), then is idle again until
    the next renewal."""
    vt, (pa, a), _ = _pair()
    facts = a.map_ref("facts")
    root = facts.swap(lambda m: m.assoc("k", 1)).root()
    _settle(a)
    (entry_id,) = _heads(pa, root)
    runs, due_runs = _runs(facts), _counter(a, "due_runs")
    expiry = pa.states[entry_id]["leaseValue"]["expiresAtMillis"]
    for _ in range(10):  # 290 s, short of the renewal at 300 s; the backstop comes round several times
        vt.advance(29.0)
        _settle(a)
    assert _runs(facts) == runs, "the ref's share never ran between its deadlines"
    assert _counter(a, "due_runs") == due_runs, "no deadline fell due"
    assert _counter(a, "backstop_found") == 0, "and the backstop found nothing a wake missed"
    assert pa.states[entry_id]["leaseValue"]["expiresAtMillis"] == expiry
    vt.advance(10.5)
    _settle(a)
    assert _counter(a, "due_runs") == due_runs + 1, "the loop ran at the deadline"
    assert _runs(facts) > runs, "and ran the ref"
    assert pa.states[entry_id]["leaseValue"]["expiresAtMillis"] > expiry, "and the renewal it was due for happened"
    runs = _runs(facts)
    for _ in range(10):  # 290 s more, short of the next renewal
        vt.advance(29.0)
        _settle(a)
    assert _runs(facts) == runs, "idle again until the next renewal"


def test_a_change_to_the_ref_space_wakes_the_loop_before_its_next_deadline():
    """Proves the wake on a ref-space change: a reader's watcher hears the writer's new head with the clock standing
    still, long before any deadline or the backstop, through a run the change asked for."""
    vt, (_pa, a), (_pb, b) = _pair()
    seen = []
    b.map_ref("facts").watch(lambda value: seen.append(value.to_dict()))
    _settle(b)
    vt.advance(1.0)  # clear of the gap a run asked for keeps before the next asked run (CHANGE_GAP)
    _settle(b)
    asked, due, backstop = (_counter(b, name) for name in ("asked_runs", "due_runs", "backstop_runs"))
    mono = vt.monotonic()
    a.map_ref("facts").swap(lambda m: m.assoc("k", 1))
    _settle(b)
    assert vt.monotonic() == mono, "the clock never moved"
    assert seen == [{"k": 1}], "the watcher heard the new head at once"
    assert _counter(b, "asked_runs") > asked, "through a run the change asked for"
    assert (_counter(b, "due_runs"), _counter(b, "backstop_runs")) == (due, backstop)


def test_close_stops_the_loop():
    """Proves close ends the loop's thread and that a closed facade does nothing more: its superseded head is never
    cancelled however far the clock moves. Closing the peer ends the loop of a facade not closed itself."""
    vt, (pa, a), (pb, b) = _pair()
    loop = getattr(a, "loop", None)
    assert loop is not None and loop.alive(), "the facade runs its own loop"
    facts = a.map_ref("facts")
    first = facts.swap(lambda m: m.assoc("k", 1)).root()
    facts.swap(lambda m: m.assoc("k", 2))
    _settle(a)
    a.close()
    assert loop.join(5.0), "close ends the loop's thread"
    runs = loop.runs
    vt.advance(CANCEL_GRACE_MS / 1000 + HALF_LEASE_S)
    assert _heads(pa, first), "nothing runs after close: the superseded head stays"
    assert loop.runs == runs
    pa._watch()  # the watchdog starts no loop for a closed facade
    assert not loop.alive() and loop.restarts == 0
    other = b.loop
    assert other.alive()
    pb._socket = None  # the in-process peer's stand-in socket has nothing to close
    pb.close()
    assert other.join(5.0), "the peer's close ends the loop too"


def test_the_backstop_catches_a_missed_wake_and_counts_it():
    """Proves the backstop: with every wake of the reader's loop dropped (a scripted missed wake, as Java's NodeLoop
    tests drop one), the writer's new head reaches the reader's watcher at the backstop, BACKSTOP_S after the loop last
    slept, and the run is counted as one that found work no wake announced."""
    vt, (_pa, a), (_pb, b) = _pair()
    seen = []
    b.map_ref("facts").watch(lambda value: seen.append(value.to_dict()))
    _settle(b)
    loop = b.loop
    loop.wake = lambda: None  # every wake is lost from here on
    a.map_ref("facts").swap(lambda m: m.assoc("k", 1))
    _settle(b)
    assert seen == [], "the wake was lost"
    vt.advance(refs_module.BACKSTOP_S - 1.0)
    _settle(b)
    assert seen == [] and loop.backstop_found == 0
    vt.advance(1.5)
    _settle(b)
    assert seen == [{"k": 1}], "the backstop ran the work"
    assert loop.backstop_found == 1, "and counted the missed wake"


def test_the_watchdog_starts_a_dead_loop_again():
    """Proves the loop is under the process watchdog, as the sweep and the anti-entropy rounds are: a loop whose thread
    died is started again by the watchdog's check of the peer, counted, and keeps the deadlines again."""
    vt, (pa, a), (pb, _b) = _pair()
    loop = a.loop
    loop._stopped = True  # the thread ends as a thread that died would, while the facade still runs
    loop.wake()
    assert loop.join(5.0), "the thread is gone"
    loop._stopped = False
    pa._watch()
    assert loop.alive() and loop.restarts == 1, "the watchdog started it again"
    facts = a.map_ref("facts")
    first = facts.swap(lambda m: m.assoc("k", 1)).root()
    facts.swap(lambda m: m.assoc("k", 2))
    _settle(a)
    vt.advance(CANCEL_GRACE_MS / 1000 + 0.5)
    _settle(a)
    assert not _heads(pb, first), "the restarted loop keeps the cancel grace"


def test_a_refused_renewal_is_retried_on_its_deadline_and_the_head_outlives_its_first_lease():
    """Proves the renewal retry of Java's Refs (``renewalRetryAt``): a renewal that fails while the head is still live
    here keeps the head and is tried again max(1 ms, min(1 s, half-life / 4)) later, by the loop, which renews it then,
    so the head lives past the lease it was written with. Before, the writer dropped the head on the first failure and
    it lapsed on every member at the end of that lease."""
    vt, (pa, a), (pb, b) = _pair()
    facts = a.map_ref("facts")
    root = facts.swap(lambda m: m.assoc("k", 1)).root()
    _settle(a, b)
    (entry_id,) = _heads(pb, root)
    written = pb.states[entry_id]["leaseValue"]["expiresAtMillis"]
    renew, refused = pa.renew_entry, []

    def refuse_once(*args, **kwargs):
        if not refused:
            refused.append(vt.wall_ms())
            raise OSError("the link to the seed is down")
        return renew(*args, **kwargs)

    pa.renew_entry = refuse_once
    vt.advance(HALF_LEASE_S + 0.5)
    _settle(a, b)
    assert refused, "the renewal at half the lease was refused"
    assert entry_id in facts.own, "the writer keeps the head"
    assert pb.states[entry_id]["leaseValue"]["expiresAtMillis"] == written
    vt.advance(0.5)  # short of the retry, 1 s after the refusal
    _settle(a, b)
    assert pb.states[entry_id]["leaseValue"]["expiresAtMillis"] == written, "not before the retry's deadline"
    vt.advance(1.0)
    _settle(a, b)
    assert pb.states[entry_id]["leaseValue"]["expiresAtMillis"] == vt.wall_ms() + 600_000, "renewed on the retry"
    vt.advance(HALF_LEASE_S)  # past the lease the head was written with
    _settle(a, b)
    assert _heads(pb, root) and b.map_ref("facts").deref().to_dict() == {"k": 1}
