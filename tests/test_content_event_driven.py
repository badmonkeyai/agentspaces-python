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
"""The event-driven content swarm (AS-110, owner approval 2026-12-14): ``Content`` schedules itself, as Java's
content swarm runs as its own due-work participant. Its loop runs only the due work, sleeps on the peer's time source
until the next deadline (a request's timeout, a holdings re-read, a holding's renewal, the tree exchange's), wakes on a
change (a fetch that starts, a want that arrives, an entry of the content space), counts a missed wake at its backstop,
and stops on close. There is no ``run(interval)`` any more.

No test here calls ``tick()``, and none sleeps. Every peer runs on one ``VirtualTime``, and ``_settle`` waits until
each swarm's loop is parked with nothing due. Before 2026-12-14 the swarm did nothing unless the application called
``run()`` (a 250 ms ticker) or ``tick()``, so each test below fails on that code."""

from agentspaces.capabilities import Content, MemoryStore, Pipes
from agentspaces.capabilities import content as c
from agentspaces.dueloop import BACKSTOP_S
from agentspaces.space import Space
from agentspaces.timesource import VirtualTime
from fleet import Network, NetPeer

GROUP = "zPythonContentEventDriven"
PIECE = 64 * 1024
DATA = bytes((i * 31 + 7) & 0xFF for i in range(2 * PIECE + 100))


def _pair():
    """A publisher holding DATA and a second member, on one virtual clock, both loops settled."""
    vt = VirtualTime()
    network = Network()
    nodes = []
    for _ in range(2):
        peer = NetPeer(network, GROUP, time_source=vt)
        nodes.append((peer, Content(Pipes(peer), Space(peer, "content"), MemoryStore(), piece_size=PIECE, seed=7)))
    for peer, _ in nodes:
        peer.introduce()
    (pa, a), (pb, b) = nodes
    root = a.publish(DATA, name="checkpoint.bin")["root"]
    _settle(a, b)
    return vt, root, (pa, a), (pb, b)


def _settle(*swarms) -> None:
    """Waits until each swarm's loop has run everything due as of now and sleeps (none before 2026-12-14); a wake it
    holds for the change gap is let run by moving the clock to the gap's end."""
    for swarm in swarms:
        loop = getattr(swarm, "loop", None)
        if loop is None:
            continue
        for _ in range(20):
            assert loop.idle(10.0), "the loop settles"
            held = loop.held_until()
            if held is None:
                break
            vt = swarm.peer.time
            vt.advance(max(0.0, held - vt.monotonic()))
        else:
            raise AssertionError("the loop kept holding wakes")


def _counter(swarm, name: str) -> int:
    loop = getattr(swarm, "loop", None)
    return 0 if loop is None else getattr(loop, name)


def _holding_expiry(peer, root) -> int:
    (dto,) = [dto for dto in peer.states.values() if (dto.get("record") or {}).get("type") == c.HOLDING_TYPE
              and (dto["record"].get("tags") or {}).get("root") == root]
    return int(dto["leaseValue"]["expiresAtMillis"])


def _silent(swarm) -> None:
    """The holder answers no PIECE_WANT: every request it gets times out."""
    swarm._serve = lambda sender, want: None


def test_an_idle_swarm_does_no_work_between_its_deadlines():
    """Proves there is no interval and no poll: a holder whose only deadline is its holding's renewal (50 s after it
    was written) runs nothing for 49 s, backstop runs aside, and renews the holding by a run at that deadline."""
    vt, root, (pa, a), _ = _pair()
    expiry = _holding_expiry(pa, root)
    due_runs = _counter(a, "due_runs")
    for _ in range(7):  # 49 s, short of the renewal
        vt.advance(7.0)
        _settle(a)
    assert _counter(a, "due_runs") == due_runs, "no deadline fell due"
    assert _counter(a, "backstop_found") == 0, "and the backstop found nothing a wake missed"
    assert _holding_expiry(pa, root) == expiry, "nothing renewed the holding early"
    vt.advance(1.5)
    _settle(a)
    assert _counter(a, "due_runs") == due_runs + 1, "one run, at the renewal's deadline"
    assert _holding_expiry(pa, root) > expiry, "which renewed the holding"


def test_a_request_times_out_by_its_deadline():
    """Proves a fetch's request timeout is a deadline the loop keeps: with the holder silent, the request is still
    out just before Fetch.MIN_TIMEOUT_S and has timed out (the source's window halved, its timeouts counted, the range
    asked again) just after it, with nobody ticking."""
    vt, root, (_pa, a), (_pb, b) = _pair()
    _silent(a)
    fetch = b.fetch(root)
    _settle(b)
    source = fetch.sources[a.self_id]
    assert source.in_flight > 0 and source.timeouts == 0
    vt.advance(c.Fetch.MIN_TIMEOUT_S - 0.5)
    _settle(b)
    assert source.timeouts == 0, "not before its limit"
    vt.advance(1.0)
    _settle(b)
    assert source.timeouts >= 1 and source.window == 1, "timed out at its deadline"
    assert not fetch.done.is_set()


def test_a_new_fetch_and_a_want_that_arrives_wake_the_loops():
    """Proves the wakes: with the clock standing still, starting a fetch wakes the fetcher's loop, and the wants it
    sends wake the holder's loop, each through a run a wake asked for; the fetch then completes through frames alone."""
    vt, root, (_pa, a), (_pb, b) = _pair()
    vt.advance(1.0)  # clear of the gap a run asked for keeps before the next asked run
    _settle(a, b)
    asked_a, asked_b = _counter(a, "asked_runs"), _counter(b, "asked_runs")
    mono = vt.monotonic()
    fetch = b.fetch(root)
    _settle(b, a)
    assert _counter(b, "asked_runs") > asked_b, "the new fetch woke the fetcher's loop"
    assert _counter(a, "asked_runs") > asked_a, "the wants woke the holder's loop"
    assert fetch.wait(5) and fetch.read_bytes() == DATA
    _settle(b, a)
    assert vt.monotonic() - mono <= 2 * 0.25 + 1e-9, "no deadline was needed, only the change gap"


def test_close_stops_the_loop():
    """Proves close ends the loop's thread and that a closed swarm does nothing more: its holding is not renewed
    however far the clock moves. Closing the peer ends another swarm's loop too."""
    vt, root, (pa, a), (pb, b) = _pair()
    loop = getattr(a, "loop", None)
    assert loop is not None and loop.alive(), "the swarm runs its own loop"
    expiry = _holding_expiry(pa, root)
    a.close()
    assert loop.join(5.0), "close ends the loop's thread"
    runs = loop.runs
    vt.advance(60.0)
    assert loop.runs == runs and _holding_expiry(pa, root) == expiry, "nothing runs after close"
    pa._watch()  # the watchdog starts no loop for a closed swarm
    assert not loop.alive() and loop.restarts == 0
    other = b.loop
    assert other.alive()
    pb._socket = None  # the in-process peer's stand-in socket has nothing to close
    pb.close()
    assert other.join(5.0), "the peer's close ends the loop too"


def test_the_backstop_catches_a_missed_wake_and_counts_it():
    """Proves the backstop: with every wake of the fetcher's loop dropped (a scripted missed wake), the loop never
    learns of the new fetch's deadlines, so the silent holder's request times out only at the backstop, BACKSTOP_S
    after the loop last slept, and the run counts the missed wake."""
    vt, root, (_pa, a), (_pb, b) = _pair()
    _silent(a)
    loop = b.loop
    loop.wake = lambda: None  # every wake is lost from here on
    fetch = b.fetch(root)
    source = fetch.sources[a.self_id]
    vt.advance(BACKSTOP_S - 1.0)
    _settle(b)
    assert source.timeouts == 0 and loop.backstop_found == 0, "its timeout passed long ago, but nothing ran it"
    vt.advance(1.5)
    _settle(b)
    assert source.timeouts >= 1, "the backstop ran the timeout"
    assert loop.backstop_found == 1, "and counted the missed wake"
