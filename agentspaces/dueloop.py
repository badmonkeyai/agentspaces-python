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
"""A loop of due work over a peer's time source (AS-110, the Python form of Java's due-work participant on the
group's ``NodeLoop``, srad/agentspaces-event-loop.md §3.2 and §3.3).

An owner gives the loop two functions: ``run_due``, which runs only the work that is due now, and ``next_due``, which
says when the owner next has work, on the time source's monotonic clock, or None. The loop runs the first, asks the
second, and sleeps until that deadline or until the owner calls ``wake`` because something changed. There is no fixed
interval. The PDT facade (``agentspaces.pdt.refs.Pdt``, thread ``pdt-due``) and the content swarm
(``agentspaces.capabilities.content.Content``, thread ``content-due``) each run one.

It is built as this peer's other loops are: the sweep (``space._Sweeper``) and the anti-entropy rounds
(``Peer._anti_entropy_loop``) wait the same way, on the time source with its token, so ``VirtualTime.advance`` drives
it in a test, and it shares the sweep's backstop (SWEEP_BACKSTOP_S) and change gap (CHANGE_GAP_S)."""

from __future__ import annotations

import logging
import threading
from typing import Callable

from .space import CHANGE_GAP_S, SWEEP_BACKSTOP_S
from .timesource import SYSTEM

LOG = logging.getLogger(__name__)

#: The loop sleeps at most this long with nothing due (the backstop, the sweep's SWEEP_BACKSTOP_S). A run at the
#: backstop that finds work no deadline and no wake announced counts a missed wake (``DueLoop.backstop_found``), as
#: Java's ``NodeLoop`` counts ``backstopFoundWork``.
BACKSTOP_S = SWEEP_BACKSTOP_S
#: After a run a wake asked for, the next wake runs no sooner than this after it (the sweep's CHANGE_GAP_S). A burst of
#: changes, such as a pull that folds thousands of entries, then runs the owner a few times a second, never once per
#: change. A deadline is never held back.
CHANGE_GAP = CHANGE_GAP_S
#: A deadline at or before now runs again no sooner than this (Java's ``NodeLoop.MIN_RERUN_NANOS``). It is a spin
#: guard, never a period.
MIN_RERUN_S = 0.001
#: A backstop run counts a missed wake only when the work it found was due this much before the deadline the loop
#: held (Java's ``NodeLoop.MISSED_SLACK_NANOS``).
MISSED_SLACK_S = 0.001


class DueLoop:
    """One daemon thread that runs an owner's due work. It calls ``run_due``, judges the next deadline with
    ``next_due``, and sleeps on the peer's time source until then, or until ``wake``. There is no fixed interval: an
    idle owner sleeps to the backstop, BACKSTOP_S.

    Wakes coalesce. Those that come during a run make one more run. One that comes within CHANGE_GAP of a run a wake
    asked for waits for the gap's end, as the sweep's wakes do.

    The backstop is the loop's own. A run at the backstop that finds work due before the deadline the loop held is a
    missed wake, counted in ``backstop_found`` (Java's ``backstopFoundWork``, EL-Q-REL-03). The process watchdog's
    check of the peer starts a dead thread again through the owner's ``ensure_loop`` (``ensure_alive``, counted in
    ``restarts``), as it does the sweep's and the rounds'. ``stop`` and the peer's close end it."""

    def __init__(self, peer, thread_name: str, label: str, run_due: Callable[[], object],
                 next_due: Callable[[], float | None]):
        self.peer = peer
        self.thread_name = thread_name
        self.label = label
        self._run_due = run_due
        self._next_due = next_due
        self._cond = threading.Condition()
        self._asked = False
        self._stopped = False
        self._thread: threading.Thread | None = None
        #: Whether the loop waits now, the deadline it waits for (monotonic) and the deadline the facade gave (None:
        #: nothing but a wake or the backstop), for ``idle`` and the backstop's judgement.
        self._parked = False
        self._armed: float | None = None
        self._held: float | None = None
        self._gap_until: float | None = None
        self.runs = 0
        self.due_runs = 0
        self.asked_runs = 0
        self.backstop_runs = 0
        self.backstop_found = 0
        self.faults = 0
        self.restarts = 0

    def _source(self):
        return getattr(self.peer, "time", SYSTEM)

    def _done(self) -> bool:
        return self._stopped or bool(getattr(self.peer, "_closed", False))

    def wake(self) -> None:
        with self._cond:
            self._asked = True
            self._cond.notify_all()

    def start(self) -> None:
        with self._cond:
            if self._stopped or (self._thread is not None and self._thread.is_alive()):
                return
            self._thread = threading.Thread(target=self._loop, name=self.thread_name, daemon=True)
            self._thread.start()

    def alive(self) -> bool:
        thread = self._thread
        return thread is not None and thread.is_alive()

    def ensure_alive(self) -> None:
        if self._done() or self.alive():
            return
        LOG.warning("the loop of the %s died; starting it again", self.label)
        self.restarts += 1
        self.start()

    def stop(self) -> None:
        with self._cond:
            self._stopped = True
            self._cond.notify_all()

    def join(self, seconds: float) -> bool:
        """Waits up to ``seconds`` of real time for the thread to end; returns whether it did."""
        thread = self._thread
        if thread is not None:
            thread.join(seconds)
        return not self.alive()

    def idle(self, seconds: float = 5.0) -> bool:
        """For a test: waits, up to ``seconds`` of real time, until the loop waits for a time still ahead on the time
        source, with nothing asked or a wake held for CHANGE_GAP, so everything due as of now has run. Returns whether it
        got there."""
        source = self._source()

        def settled() -> bool:
            if self._done():
                return True
            if not self._parked or self._armed is None:
                return False
            now = source.monotonic()
            return self._armed > now and (not self._asked or (self._gap_until is not None and self._gap_until > now))

        with self._cond:
            return self._cond.wait_for(settled, seconds)

    def held_until(self) -> float | None:
        """For a test on virtual time: when a wake the loop holds for CHANGE_GAP runs, or None when it holds none."""
        with self._cond:
            if self._parked and self._asked and self._gap_until is not None:
                return self._gap_until
            return None

    def _loop(self) -> None:
        source = self._source()
        cause = "asked"  # the first run judges everything
        while not self._done():
            with self._cond:
                self._asked = False
            ran = source.monotonic()
            faulted = self._run(cause, source)
            # a wake after a run a wake asked for waits out the gap, as the sweep's does; a deadline does not
            gap_until = ran + CHANGE_GAP if cause == "asked" else None
            # the next deadline, judged again when a virtual clock moved while it was judged
            while True:
                token = source.token()
                try:
                    # a run that failed is armed at the backstop, as Java's NL-4, never spun on
                    due = None if faulted else self._next_due()
                except Exception:  # noqa: BLE001 - a fault judging leaves the backstop
                    LOG.exception("judging the next deadline of the %s failed", self.label)
                    due = None
                now = source.monotonic()
                if due is not None and due - now < MIN_RERUN_S:
                    due = now + MIN_RERUN_S
                armed = now + BACKSTOP_S if due is None or due - now > BACKSTOP_S else due
                if source.token() == token:
                    break
            with self._cond:
                self._held, self._armed, self._gap_until, self._parked = due, armed, gap_until, True
                self._cond.notify_all()  # tells ``idle``
                while not self._done():
                    token = source.token()
                    now = source.monotonic()
                    if self._asked:
                        if gap_until is None or now >= gap_until:
                            break
                        remaining = min(armed, gap_until) - now
                    else:
                        remaining = armed - now
                    if remaining <= 0:
                        break
                    source.wait(self._cond, remaining, token)
                asked = self._asked
                self._parked = False
            cause = "asked" if asked else "due" if due is not None and armed == due else "backstop"

    def _run(self, cause: str, source) -> bool:
        """One run; returns whether it failed."""
        self.runs += 1
        try:
            if cause == "backstop":
                self.backstop_runs += 1
                found = self._next_due()
                held = self._held
                if found is not None and found <= source.monotonic() and (held is None or found < held - MISSED_SLACK_S):
                    # work was due that no deadline and no wake announced: a missed wake, run late (EL-Q-REL-03)
                    self.backstop_found += 1
                    LOG.info("the backstop of the %s found work due with no wake", self.label)
            elif cause == "due":
                self.due_runs += 1
            else:
                self.asked_runs += 1
            self._run_due()
            return False
        except Exception:  # noqa: BLE001 - a fault in one run never ends the loop
            self.faults += 1
            LOG.exception("a run of the loop of the %s failed", self.label)
            return True
