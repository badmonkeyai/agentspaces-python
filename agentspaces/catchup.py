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

"""The caught-up state of a replica (SPEC §7.3, *The caught-up state*; srad/replica-caught-up.md §2.5, §5).

``CatchUpRule`` is the rule as a pure function of the events a replica sees and a clock reading, the
mirror of Java's ``CatchUpRule``: no thread, clock or I/O of its own, so the traces in
``tools/conformance/caughtup/caughtup.json`` (copied to ``tests/caughtup.json``) replay through it.
``CatchUp`` is one space's state on a peer: the rule fed by the peer's evidence and view, with the
listeners, the wait, and a log line per transition.

This client is dial-only, so its view is one member, its seed, while the link is up. The evidence it
reads is E3 alone (SPEC §7.3): a pull answered with no remainder for the space covers the replica; an
answer that names the space makes the seed a holder. A seed that leaves the space out of its answers is
not a holder, and the lone bound then applies. The rule:

- A holder is a member that named the space in the current catch-up and is in view now.
- A cover counts only from a member in view, once per member. Silence never counts.
- ``COVERED`` once ``peers`` distinct holders covered, one of them a keeper holder while one is in
  view (``prefer_keeper``).
- ``ALONE`` once no holder is in view and ``alone`` passed since the later of the catch-up's start and
  the last admission.
- ``CEILING`` once ``ceiling`` (when not 0) passed since the catch-up's start.
- Sticky: evidence is ignored once caught up. A member entering after the view was empty for
  ``rearm_after`` (when not 0) re-arms it.

Standing (step 2, srad/replica-caught-up.md §3.5): a member's ``space.standing`` and ``space.catching``
hints say whether it is itself still catching the space up (the codec is ``catching_value``, ``lists`` and
``standing``, the mirror of Java's ``StandingHints``).

- A member that reports no standing (an older node, a port without the hints) counts as above.
- A cover counts only from a member that was not catching up when it covered and has not said so since.
  A catching holder is still a holder: it holds ``ALONE`` back.
- The fallback: when no holder in view is free of catching up (the whole group restarted) and ``alone``
  passed since the later of the start and the last admission, every holder's covers count, with the
  keeper rule, but only covers received at or after that moment, the fallback's start (§22.1). Such a turn
  is ``COVERED`` with ``fallback`` set.
- A member caught up only by the fallback lists the space too, and names it in ``space.fallback``
  (``FALLBACK``): its covers are not trusted, as a catching member's are (§22.1)."""

from __future__ import annotations

import dataclasses
import logging
import threading
from typing import Callable

from .timesource import wait_until

LOG = logging.getLogger(__name__)

CATCHING_UP = "CATCHING_UP"
CAUGHT_UP = "CAUGHT_UP"

LOCAL = "LOCAL"
PENDING = "PENDING"
COVERED = "COVERED"
ALONE = "ALONE"
CEILING = "CEILING"

#: The kinds of cover (Java's ``ReconcilableState.Cover``); this client feeds ``PULLED`` (E3).
MATCHED, PULLED, AUDITED, PROBED = "MATCHED", "PULLED", "AUDITED", "PROBED"

#: No deadline.
NEVER = None

#: The card hint a keeper carries (SPEC §5.4).
HINT_KEEPER = "space.keeper"

#: The hint that says a member's hints report its catch-up standing (SPEC §7.3, *Standing*).
HINT_STANDING = "space.standing"
#: The hint that names the spaces a member still has catching up.
HINT_CATCHING = "space.catching"
#: The hint that names, among the listed spaces, those caught up only by the fallback (§22.1).
HINT_FALLBACK = "space.fallback"
#: The ``space.catching`` value that names every space.
CATCHING_ALL = "*"
#: The longest list of names, in UTF-8 bytes, before ``*`` replaces it.
CATCHING_MAX_BYTES = 512

#: A member's standing for one space (Java's ``StandingHints.Standing``).
UNKNOWN, CATCHING, FALLBACK = "UNKNOWN", "CATCHING", "FALLBACK"


def trusted(held: str) -> bool:
    """Whether a member's covers count outside a fallback (Java's ``Standing.trusted``): unknown standing or
    properly caught up. A catching member and one caught up only by the fallback are not trusted."""
    return held in (UNKNOWN, CAUGHT_UP)


def lists(value: str | None, space: str) -> bool:
    """Whether a ``space.catching`` value names a space: ``*``, or one of its comma-separated names is
    exactly the space (Java's ``StandingHints.lists``)."""
    if not value:
        return False
    if value == CATCHING_ALL:
        return True
    return space in value.split(",")


def standing(standing_hint: str | None, catching_hint: str | None, space: str,
             fallback_hint: str | None = None) -> str:
    """A member's standing for one space from its card's hints: ``UNKNOWN`` without ``space.standing=1``,
    ``CAUGHT_UP`` when ``space.catching`` does not list the space, else ``FALLBACK`` when ``space.fallback``
    also names it and ``CATCHING`` when not (Java's ``StandingHints.standing``). ``space.fallback`` is read
    only for a listed space, so it never makes a member more trusted."""
    if standing_hint != "1":
        return UNKNOWN
    if not lists(catching_hint, space):
        return CAUGHT_UP
    return FALLBACK if lists(fallback_hint, space) else CATCHING


def standing_of(hints: dict | None, space: str) -> str:
    """A member's standing for one space from its card's resource hints, ``UNKNOWN`` when none."""
    if hints is None:
        return UNKNOWN
    return standing(hints.get(HINT_STANDING), hints.get(HINT_CATCHING), space, hints.get(HINT_FALLBACK))


def _java_order(name: str) -> list:
    """Java's ``String.compareTo`` order: by UTF-16 code units, so every port sorts the list alike."""
    data = name.encode("utf-16-be")
    return [int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2)]


def catching_value(open_names, catching_names) -> str | None:
    """The ``space.catching`` value for a node's spaces in its group (Java's
    ``StandingHints.catchingValue``): the sorted, comma-separated names still catching up; ``*`` when
    every open space catches up (none open counts as every), when the list passes 512 bytes, or when a
    name is empty, holds a comma or is ``*``; None when none catches up (the hint is then absent)."""
    open_set = set(open_names)
    if not open_set:
        return CATCHING_ALL  # nothing open yet: whatever opens first starts catching up
    catching = set(catching_names)
    if not catching:
        return None
    if catching >= open_set:
        return CATCHING_ALL
    return _listed(catching)


def fallback_value(open_names, fallback_names) -> str | None:
    """The ``space.fallback`` value for a node's spaces in its group (Java's ``StandingHints.fallbackValue``):
    the sorted, comma-separated names caught up only by the fallback, which ``catching_value`` also lists;
    ``*`` when every open space turned so, when the list passes 512 bytes, or when a name is empty, holds a
    comma or is ``*``; None when none did (the hint is then absent)."""
    fallback = set(fallback_names)
    if not fallback:
        return None
    open_set = set(open_names)
    if open_set and fallback >= open_set:
        return CATCHING_ALL
    return _listed(fallback)


def _listed(names_set: set) -> str:
    names = sorted(names_set, key=_java_order)
    for name in names:
        if not name or "," in name or name == CATCHING_ALL:
            return CATCHING_ALL  # a name a list cannot carry: overstate, never understate
    value = ",".join(names)
    return CATCHING_ALL if len(value.encode("utf-8")) > CATCHING_MAX_BYTES else value


@dataclasses.dataclass(frozen=True)
class CaughtUpSettings:
    """The rule's bounds (Java's ``CaughtUpSettings``; Spring ``agentspaces.space.caught-up.*``)."""

    peers: int = 1
    alone_ms: int = 30_000
    ceiling_ms: int = 300_000
    rearm_ms: int = 120_000
    prefer_keeper: bool = True

    def __post_init__(self):
        if not 1 <= self.peers <= 8:
            raise ValueError(f"peers is from 1 to 8, not {self.peers}")
        if not 1_000 <= self.alone_ms <= 600_000:
            raise ValueError(f"alone is from 1 s to 10 min, not {self.alone_ms} ms")
        if not 0 <= self.ceiling_ms <= 3_600_000:
            raise ValueError(f"ceiling is from 0 to 1 h, not {self.ceiling_ms} ms")
        if not 0 <= self.rearm_ms <= 3_600_000:
            raise ValueError(f"rearm-after is from 0 to 1 h, not {self.rearm_ms} ms")


@dataclasses.dataclass(frozen=True)
class Transition:
    """One transition of the state: ``took`` is how long the catch-up lasted (0 for a re-arm), ``by``
    and ``how`` name the cover that made a ``COVERED`` turn, ``empty`` how long the view had been empty
    for a re-arm."""

    state: str
    reason: str
    at: int
    took: int
    covers: tuple
    holders: tuple
    by: str | None = None
    how: str | None = None
    empty: int = 0
    fallback: bool = False

    @property
    def rearm(self) -> bool:
        return self.state == CATCHING_UP


@dataclasses.dataclass(frozen=True)
class ReplicaStatus:
    """A replica's caught-up status (Java's ``ReplicaStatus``): ``since_ms`` on the wall clock, the
    covering holders and the holders in view, and how the last transition came about."""

    state: str
    reason: str
    since_ms: int
    covers: tuple
    holders: tuple
    detail: str = ""


#: The status of a space that is not replicated: caught up for good.
LOCAL_STATUS = ReplicaStatus(CAUGHT_UP, LOCAL, 0, (), (), "")


class CatchUpRule:
    """The caught-up rule (Java's ``CatchUpRule``): each event method takes the time of the event in
    milliseconds and returns the ``Transition`` it made, or None. The caller serialises the calls."""

    def __init__(self, peers: int, alone_ms: int, ceiling_ms: int, rearm_ms: int, prefer_keeper: bool,
                 state: str, reason: str, now_ms: int):
        if peers < 1:
            raise ValueError(f"peers must be at least 1: {peers}")
        self._peers = peers
        self._alone = alone_ms
        self._ceiling = ceiling_ms
        self._rearm = rearm_ms
        self._prefer_keeper = prefer_keeper
        self.state = state
        self.reason = reason
        self.since_ms = now_ms
        self._started = now_ms
        self._last_admission = now_ms
        self._empty_since: int | None = now_ms  # the view starts empty; the caller admits who is in it
        self._view: dict = {}     # member -> keeper, in admission order
        self._held: dict = {}     # members that named the space in the current catch-up, in order
        # member -> (kind, ms) of its latest cover, in the order of first covers: the fallback counts only covers
        # from its start on (§22.1)
        self._covers: dict = {}
        # step 2: the covers from a member not catching up then and not since, and the catching members
        self._trusted: dict = {}
        self._catching: dict = {}
        self._fallback = False  # the last judgement counted catching holders' covers
        self._covers_at_turn: tuple = ()
        self._holders_at_turn: tuple = ()

    @classmethod
    def replicated(cls, peers: int, alone_ms: int, ceiling_ms: int, rearm_ms: int, prefer_keeper: bool,
                   open_ms: int) -> "CatchUpRule":
        """A replicated space's rule, opened at ``open_ms``: catching up, its deadlines armed."""
        return cls(peers, alone_ms, ceiling_ms, rearm_ms, prefer_keeper, CATCHING_UP, PENDING, open_ms)

    @classmethod
    def local(cls) -> "CatchUpRule":
        """A local space's rule: caught up for the reason ``LOCAL``, for good."""
        return cls(1, 0, 0, 0, False, CAUGHT_UP, LOCAL, 0)

    # the reads

    def covers(self) -> tuple:
        """The covering holders in view that count: now while catching up, else as of the last turn."""
        if self.state != CATCHING_UP:
            return self._covers_at_turn
        holders = self._holders()
        if self._fallback:
            return self._covering(holders, self._fresh(self._fallback_start()))
        return self._covering(self._standing(holders), self._trusted)

    @property
    def in_fallback(self) -> bool:
        """Whether the last judgement, still catching up, counted catching holders' covers: the fallback began
        and no cover from its start on has turned the replica yet."""
        return self.state == CATCHING_UP and self._fallback

    def holders(self) -> tuple:
        """The holders in view: now while catching up, else as of the last turn."""
        return self._holders() if self.state == CATCHING_UP else self._holders_at_turn

    def in_view(self, member) -> bool:
        return member in self._view

    def view(self) -> tuple:
        return tuple(self._view)

    # the events

    def admit(self, member, keeper: bool, now_ms: int) -> Transition | None:
        """A member entered the view (or was in it at the opening), or its keeper flag is now known. A first
        member after an empty view of at least the re-arm wait re-arms a caught-up replica."""
        if self.reason == LOCAL:
            return None
        if member in self._view:
            self._view[member] = bool(keeper)
            return self._evaluate(now_ms, None, None)
        rearmed = None
        if (not self._view and self.state == CAUGHT_UP and self._rearm > 0 and self._empty_since is not None
                and now_ms - self._empty_since >= self._rearm):
            empty = now_ms - self._empty_since
            self.state, self.reason = CATCHING_UP, PENDING
            self.since_ms = self._started = now_ms
            self._held.clear()
            self._covers.clear()
            self._trusted.clear()
            self._fallback = False
            rearmed = Transition(self.state, self.reason, now_ms, 0, (), (), None, None, empty)
        self._view[member] = bool(keeper)
        self._empty_since = None
        self._last_admission = now_ms
        return rearmed if rearmed is not None else self._evaluate(now_ms, None, None)

    def keeper(self, member, keeper: bool, now_ms: int) -> Transition | None:
        """A member's keeper flag changed while it is in view."""
        if self.reason == LOCAL or member not in self._view or self._view[member] == bool(keeper):
            return None
        self._view[member] = bool(keeper)
        return self._evaluate(now_ms, None, None)

    def standing(self, member, reports: bool, catching: bool, now_ms: int) -> Transition | None:
        """A member's standing hints, read when it enters the view and whenever its card changes (step 2).
        A member that says it is catching up loses the cover it gave, which counts again only if it covers
        once more when it is not. ``catching`` is ignored unless the member ``reports``."""
        if self.reason == LOCAL:
            return None
        was = member in self._catching
        now_catching = bool(reports and catching)
        if was == now_catching:
            return None
        if now_catching:
            self._catching[member] = True
            self._trusted.pop(member, None)
        else:
            del self._catching[member]
        return self._evaluate(now_ms, None, None) if member in self._view else None

    def leave(self, member, now_ms: int) -> Transition | None:
        """A member left the view."""
        if self.reason == LOCAL or member not in self._view:
            return None
        del self._view[member]
        if not self._view:
            self._empty_since = now_ms
        return self._evaluate(now_ms, None, None)

    def held(self, member, now_ms: int) -> Transition | None:
        """E2 or E5: a member named the space."""
        if self.state != CATCHING_UP:
            return None
        self._held.setdefault(member, True)
        return self._evaluate(now_ms, None, None)

    def covered(self, member, how: str, now_ms: int) -> Transition | None:
        """E1, E3, E4 or E5-equal: a member covered the replica. Ignored from a member not in view."""
        if self.state != CATCHING_UP or member not in self._view:
            return None
        self._held.setdefault(member, True)
        self._covers[member] = (how, now_ms)  # the latest; the order stays that of the first
        if member not in self._catching:
            self._trusted.setdefault(member, how)
        return self._evaluate(now_ms, member, how)

    def tick(self, now_ms: int) -> Transition | None:
        """Time passed: the lone bound and the ceiling."""
        return self._evaluate(now_ms, None, None)

    def next_deadline(self) -> int | None:
        """When the rule next turns by time alone, if no other event comes first: the ceiling, and the
        lone bound while no holder is in view or, until the fallback began, no holder free of catching up;
        None when caught up or when nothing is due."""
        if self.state != CATCHING_UP:
            return NEVER
        due = [self._started + self._ceiling] if self._ceiling > 0 else []
        holders = self._holders()
        if not holders or (not self._fallback and not self._standing(holders)):
            due.append(max(self._started, self._last_admission) + self._alone)
        return min(due) if due else NEVER

    # the rule

    def _evaluate(self, now_ms: int, by, how) -> Transition | None:
        if self.state != CATCHING_UP:
            return None
        holders = self._holders()
        standing = self._standing(holders)
        bound = now_ms - max(self._started, self._last_admission) >= self._alone
        # step 2: covers count from holders free of catching up, or from every holder once none appeared in the bound,
        # and then only the covers that came from the fallback's start on (§22.1)
        self._fallback = not standing and bool(holders) and bound
        counting = holders if self._fallback else standing
        counted = self._fresh(self._fallback_start()) if self._fallback else self._trusted
        covering = self._covering(counting, counted)
        keeper_covers = True
        keeper_cover = None
        if self._prefer_keeper:
            keeper_holder = False
            keeper_covers = False
            for holder in counting:
                if self._view.get(holder) is True:
                    keeper_holder = True
                    if holder in covering:
                        keeper_covers = True
                        keeper_cover = holder if keeper_cover is None else keeper_cover
            keeper_covers = keeper_covers or not keeper_holder
        if len(covering) >= self._peers and keeper_covers:
            if by is None or by not in covering:
                # the turn came from a view change or the bound: name the keeper's cover in a fallback, else the eldest
                by = keeper_cover if self._fallback and keeper_cover is not None else covering[0]
                how = counted.get(by)
            return self._turn(COVERED, now_ms, covering, holders, by, how, self._fallback)
        if not holders and bound:
            return self._turn(ALONE, now_ms, covering, holders, None, None)
        if self._ceiling > 0 and now_ms - self._started >= self._ceiling:
            return self._turn(CEILING, now_ms, covering, holders, None, None)
        return None

    def _turn(self, why: str, now_ms: int, covering: tuple, holders: tuple, by, how,
              fallback: bool = False) -> Transition:
        self.state, self.reason, self.since_ms = CAUGHT_UP, why, now_ms
        self._covers_at_turn, self._holders_at_turn = covering, holders
        return Transition(self.state, self.reason, now_ms, now_ms - self._started, covering, holders, by, how, 0,
                          fallback)

    def _fallback_start(self) -> int:
        """When the fallback begins, or began: the lone bound after the later of the start and the last admission."""
        return max(self._started, self._last_admission) + self._alone

    def _fresh(self, from_ms: int) -> dict:
        """The covers received at or after a moment, each with its kind, in the order of the members' first covers."""
        return {member: how for member, (how, at) in self._covers.items() if at >= from_ms}

    def _holders(self) -> tuple:
        return tuple(member for member in self._held if member in self._view)

    def _standing(self, holders: tuple) -> tuple:
        """The holders free of catching up: those whose hints do not say they still catch the space up."""
        if not self._catching:
            return holders
        return tuple(member for member in holders if member not in self._catching)

    @staticmethod
    def _covering(holders: tuple, source: dict) -> tuple:
        """The members of ``holders`` with a cover in ``source``, in the order the covers came."""
        return tuple(member for member in source if member in holders)


def _seconds(millis: int) -> str:
    if millis >= 60_000 and millis % 60_000 == 0:
        return f"{millis // 60_000} min"
    return f"{millis / 1000:.1f} s"


_KINDS = {MATCHED: "a matching opening", PULLED: "pull", AUDITED: "audit", PROBED: "probe"}


def _detail(t: Transition) -> str:
    if t.reason == COVERED:
        return (f"covered by {str(t.by)[:8]} by {_KINDS.get(t.how, str(t.how).lower())}"
                + (" (group restart)" if t.fallback else ""))
    if t.reason == ALONE:
        return "no other holder in view"
    if t.reason == CEILING:
        return "the ceiling passed"
    if t.reason == PENDING:
        return f"re-armed after an empty view of {_seconds(t.empty)}"
    return "local"


class CatchUp:
    """One space's caught-up state on a peer (Java's ``CatchUp``): the rule fed by the peer's evidence
    and view, with the listeners and the wait.

    Every event goes through the rule under this object's lock, which nothing else takes. A transition
    updates the state at once and is published after the lock is released, one publisher at a time and
    in order: the log line, the one-shot listeners taken at the turn, then the state listeners. So a
    listener may call back into the space; it must not block."""

    def __init__(self, space: str, settings: CaughtUpSettings, clock_ms: Callable[[], int],
                 wall_ms: Callable[[], int], view: Callable[[], dict], time_source,
                 entries: Callable[[], int] = lambda: 0, wake: Callable[[], None] = lambda: None,
                 local: bool = False, standing: Callable[[str], str] = lambda member: UNKNOWN,
                 refresh: Callable[[], None] = lambda: None):
        self.space = space
        self.settings = settings
        self._clock_ms = clock_ms
        self._wall_ms = wall_ms
        self._view = view
        self._time = time_source
        self._entries = entries
        self._wake = wake
        self._standing = standing  # a member's standing for this space, from its card (step 2)
        # asks the view for fresh evidence when the fallback begins with no turn: only covers from its start on
        # count, and a port with few or no periodic rounds would else wait for one (§22.1, §23.8)
        self._refresh = refresh
        self._in_fallback = False
        self._fallback_began = False
        self._by_fallback = False  # the last turn to CAUGHT_UP was by the fallback; cleared by a re-arm
        self._lock = threading.RLock()
        self._publishing = threading.Lock()
        self._changed = threading.Condition()
        self._pending: list = []
        self._once: list = []
        self._state_listeners: list = []
        now = clock_ms()
        self.rule = CatchUpRule.local() if local else CatchUpRule.replicated(
            settings.peers, settings.alone_ms, settings.ceiling_ms, settings.rearm_ms, settings.prefer_keeper, now)
        self._since_wall = wall_ms()
        self._detail = "local" if local else "opened"
        self.transitions: list = []  # every transition made, for a status page and the tests
        if not local:
            with self._lock:
                self._observe_view(now)
            self._drain()

    # the reads

    @property
    def state(self) -> str:
        return self.rule.state

    def catching(self) -> bool:
        return self.rule.state == CATCHING_UP

    def caught_up_by_fallback(self) -> bool:
        """Whether the replica is caught up, but only by the fallback: its peer lists the space in
        ``space.catching`` and names it in ``space.fallback``, so peers count its covers only in a fallback
        of their own (§22.1)."""
        return self._by_fallback and self.rule.state == CAUGHT_UP

    def status(self) -> ReplicaStatus:
        if self.rule.reason == LOCAL:
            return LOCAL_STATUS
        with self._lock:
            return ReplicaStatus(self.rule.state, self.rule.reason, self._since_wall, self.rule.covers(),
                                 self.rule.holders(), self._detail)

    def next_deadline_ms(self) -> int | None:
        with self._lock:
            return self.rule.next_deadline()

    # the evidence

    def held(self, member: str) -> None:
        if not self.catching():
            return  # sticky: a caught-up replica pays nothing
        with self._lock:
            now = self._clock_ms()
            self._observe_view(now)
            self._enqueue(self.rule.held(member, now))
        self._drain()
        self._refresh_if_fallback_began()

    def covered(self, member: str, how: str) -> None:
        if not self.catching():
            return
        with self._lock:
            now = self._clock_ms()
            self._observe_view(now)
            self._enqueue(self.rule.covered(member, how, now))
        self._drain()
        self._refresh_if_fallback_began()

    def run(self) -> int | None:
        """Reads the view, then the deadlines; returns the next deadline on the rule's clock, or None."""
        if self.rule.reason == LOCAL:
            return NEVER
        with self._lock:
            now = self._clock_ms()
            self._observe_view(now)
            self._enqueue(self.rule.tick(now))
            due = self.rule.next_deadline()
        self._drain()
        self._refresh_if_fallback_began()
        return due

    # listeners and the wait

    def on_caught_up(self, listener: Callable[[], None]) -> Callable[[], None]:
        entry = [listener, False]  # the listener, and whether it ran or was removed
        with self._lock:
            if self.rule.state == CATCHING_UP:
                self._once.append(entry)

                def remove() -> None:
                    entry[1] = True
                    with self._lock:
                        if entry in self._once:
                            self._once.remove(entry)
                return remove
        self._run_once(entry)  # caught up already: at once, on the caller's thread
        return lambda: None

    def on_state(self, listener: Callable[[str], None]) -> Callable[[], None]:
        self._state_listeners.append(listener)

        def remove() -> None:
            try:
                self._state_listeners.remove(listener)
            except ValueError:
                pass
        return remove

    def await_caught_up(self, seconds: float | None) -> bool:
        with self._changed:
            return wait_until(self._time, self._changed, lambda: self.rule.state == CAUGHT_UP, seconds)

    # under the lock

    def _observe_view(self, now: int) -> None:
        view = self._view()
        for gone in [m for m in self.rule.view() if m not in view]:
            self._enqueue(self.rule.leave(gone, now))
        for member, keeper in view.items():
            # step 2: the member's standing first, so neither its admission nor its evidence counts a
            # catching member; read on every pass, since a card's standing hints move as its spaces turn
            self._standing_of(member, now)
            if self.rule.in_view(member):
                self._enqueue(self.rule.keeper(member, keeper, now))
            else:
                self._enqueue(self.rule.admit(member, keeper, now))

    def _standing_of(self, member, now: int) -> None:
        """Tells the rule a member's standing hints for this space (srad/replica-caught-up.md §3.5, step 2). A
        member caught up only by the fallback lists the space too: not trusted, as a catching one (§22.1)."""
        held = self._standing(member)
        self._enqueue(self.rule.standing(member, held != UNKNOWN, not trusted(held), now))

    def _note_fallback(self) -> None:
        """Under the lock, after the rule judged: notes when its fallback began with no turn."""
        now_in = self.rule.in_fallback
        if now_in and not self._in_fallback:
            self._fallback_began = True
        self._in_fallback = now_in

    def _refresh_if_fallback_began(self) -> None:
        """With the lock released: the fallback began and nothing turned the replica, so ask for fresh evidence."""
        with self._lock:
            self._note_fallback()
            began, self._fallback_began = self._fallback_began, False
        if began and self.catching():
            self._refresh()

    def _enqueue(self, t: Transition | None) -> None:
        if t is None:
            return
        self._by_fallback = t.state == CAUGHT_UP and t.fallback
        run = []
        if t.state == CAUGHT_UP and self._once:
            run, self._once = self._once, []
        self._detail = _detail(t)
        self._since_wall = self._wall_ms()
        self.transitions.append(t)
        self._pending.append((t, run))
        with self._changed:
            self._changed.notify_all()

    # publishing, with the lock released

    def _drain(self) -> None:
        if not self._pending:
            return
        with self._publishing:
            while True:
                with self._lock:
                    if not self._pending:
                        return
                    t, run = self._pending.pop(0)
                self._publish(t, run)

    def _publish(self, t: Transition, run: list) -> None:
        self._log(t)
        self._wake()
        for entry in run:
            self._run_once(entry)
        for listener in list(self._state_listeners):
            try:
                listener(t.state)
            except Exception:  # noqa: BLE001 - a listener that throws is logged and dropped
                LOG.warning("space %s: a replica-state listener threw; dropped", self.space, exc_info=True)
                try:
                    self._state_listeners.remove(listener)
                except ValueError:
                    pass

    def _run_once(self, entry: list) -> None:
        if entry[1]:
            return
        entry[1] = True
        try:
            entry[0]()
        except Exception:  # noqa: BLE001
            LOG.warning("space %s: a caught-up listener threw; dropped", self.space, exc_info=True)

    def _log(self, t: Transition) -> None:
        held = f"{self._entries():,} entries held"
        if t.reason == COVERED:
            restart = (f"; no holder that was itself caught up appeared in {_seconds(self.settings.alone_ms)}, "
                       "so the group counts as restarted") if t.fallback else ""
            LOG.info("space %s caught up in %s (%s, %s%s)", self.space, _seconds(t.took), _detail(t), held, restart)
        elif t.reason == ALONE:
            LOG.info("space %s caught up in %s (no other holder heard in %s; this replica counts as the "
                     "group's only one, %s)", self.space, _seconds(t.took), _seconds(self.settings.alone_ms), held)
        elif t.reason == CEILING:
            LOG.warning("space %s counts as caught up after %s, its ceiling, without the covers the rule asks "
                        "(%d of %d covers, %s)", self.space, _seconds(t.took), len(t.covers), self.settings.peers,
                        held)
        elif t.reason == PENDING:
            LOG.info("space %s is catching up again: the view was empty for %s and a member entered it",
                     self.space, _seconds(t.empty))
