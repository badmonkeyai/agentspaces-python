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
"""A reader whose newer versions load slowly (example 33's PersistentValuesTest, 2026-12-11).

Under load the Python reader of example 33 derefed the EMPTY map for minutes: it had loaded a version, the writer
superseded and, two seconds later, cancelled it, and every live head left was still loading, so ``heads()`` was empty
and ``deref`` the empty value. Two defects made it:

1. ``heads()`` answered only the loaded live heads, so with every live version still loading it answered none. A read
   now answers the last heads it found loaded (or the latest held version) until a newer one loads.
2. The reader looked at heads only on a read. Between two reads the writers swapped hundreds of times, each version's
   small delta rode inline on its head, and each head was cancelled two seconds after the next one. The next read saw
   only the last heads, whose deltas link nodes of the cancelled versions, and fetched the whole difference by request,
   in failing 10 s attempts under load. The tick now offers every folded head's inline delta to the store, a cancelled
   head's included, and starts the fetch of a live head whose root is missing, as Java's Refs takes each head on its
   event.

The fleet is the in-process one of test_pdt_swarm, on a pinned clock; a slow fetch is a fetch that never finishes
until the test lands it. Nothing sleeps."""

import threading

from agentspaces.pdt import NodeStore, PMap, refs
from fleet import Clock
from test_pdt_swarm import HeldPeer, HoldingNetwork, GROUP
from agentspaces.capabilities import Content, MemoryStore, Pipes
from agentspaces.pdt import Pdt
from agentspaces.space import Space

EMPTY_MAP_ROOT = PMap.empty(NodeStore()).root()
NOW_MS = 1_800_000_000_000


class SlowFetch:
    """A tree fetch that stays under way until the test lands or fails it; ``wait`` never blocks."""

    def __init__(self, root: str):
        self.root = root
        self.done = threading.Event()
        self.failure = None
        self.cancelled = False

    @property
    def complete(self) -> bool:
        return self.done.is_set() and self.failure is None

    def wait(self, timeout_s=None) -> bool:
        return self.complete

    def cancel(self) -> None:
        self.cancelled = True
        self.failure = "cancelled"
        self.done.set()

    def land(self, source: NodeStore, target: NodeStore) -> None:
        for cid in source.reachable(self.root):
            target.put_verified(cid, source.get(cid))
        self.done.set()


def _node(network, clock):
    peer = HeldPeer(network, GROUP, clock=clock)
    content = Content(Pipes(peer), Space(peer, "content"), MemoryStore(), seed=1)
    # scheduled=False: every step here is driven by hand (a read, a tick), and the facade's own loop would follow the
    # writer's heads in the background, landing the very roots these tests keep missing
    pdt = Pdt(content, Space(peer, "pdt"), NodeStore(), seed=1, scheduled=False)
    return peer, pdt


def _fleet():
    network, clock = HoldingNetwork(), Clock(NOW_MS)
    (wp, writer), (rp, reader) = _node(network, clock), _node(network, clock)
    for peer in (wp, rp):
        peer.introduce()
    for pdt in (writer, reader):
        pdt.trees.advertise()
    return clock, writer, reader


def _slow_fetches(pdt):
    """Replaces the reader's tree fetches with ones that stay under way; the list of those started."""
    started = []

    def fetch_tree(root, haves=(), prefer=(), timeout=None):
        for f in started:
            if f.root == root and not f.done.is_set():
                return f
        f = SlowFetch(root)
        started.append(f)
        return f

    pdt.trees.fetch_tree = fetch_tree
    return started


def _cancel_superseded(clock, writer):
    """The writer's tick after the cancel grace: it cancels its own superseded heads (PD-R-03)."""
    clock.advance(refs.CANCEL_GRACE_MS + 1)
    writer.tick()


def _live_roots(pdt, name):
    return {h.root for h in pdt.map_ref(name)._live_entries()}


def _big_map(n=2000):
    return lambda m: m.assoc_many({f"key-{i}": f"value {i} " + "x" * 100 for i in range(n)})


# ------------------------------------------------------------------ 1. the last loaded version

def test_a_read_answers_the_last_loaded_version_while_every_live_head_is_still_loading():
    clock, writer, reader = _fleet()
    w, r = writer.map_ref("facts"), reader.map_ref("facts")
    v1 = w.swap(lambda m: m.assoc("alpha", 1)).root()          # small: the delta rides inline
    assert r.deref().root() == v1
    slow = _slow_fetches(reader)
    v2 = w.swap(lambda m: m.assoc_many({f"k{i}": "v" * 200 for i in range(300)})).root()   # by request
    _cancel_superseded(clock, writer)
    assert _live_roots(reader, "facts") == {v2}, "the writer cancelled v1: the one live head is still loading"
    # the defect: heads() was [] and deref the empty map
    assert [h.root for h in r.heads()] == [v1]
    assert r.deref().root() == v1 != EMPTY_MAP_ROOT
    assert r.deref().to_dict() == {"alpha": 1}
    assert [f.root for f in slow] == [v2] and not slow[0].done.is_set()
    # the fetch lands: the newer version is the read's at once
    slow[0].land(writer.store, reader.store)
    assert [h.root for h in r.heads()] == [v2]
    assert r.deref().root() == v2 == w.deref().root()


def test_the_last_loaded_heads_hold_across_several_slow_versions_and_a_failed_fetch():
    clock, writer, reader = _fleet()
    w, r = writer.map_ref("facts"), reader.map_ref("facts")
    v1 = w.swap(lambda m: m.assoc("alpha", 1)).root()
    assert r.deref().root() == v1
    slow = _slow_fetches(reader)
    w.swap(lambda m: m.assoc_many({f"k{i}": "v" * 200 for i in range(300)}))
    _cancel_superseded(clock, writer)
    assert r.deref().root() == v1 and r.heads_late["timeout"] == 1
    slow[0].failure = "no reachable holder answered"
    slow[0].done.set()                                           # the attempt fails: the backoff runs
    assert r.deref().root() == v1 and r.heads_late["failedFetch"] == 1
    v3 = w.swap(lambda m: m.assoc_many({f"j{i}": "w" * 200 for i in range(300)})).root()
    _cancel_superseded(clock, writer)
    assert _live_roots(reader, "facts") == {v3}
    assert r.deref().root() == v1 and [h.root for h in r.heads()] == [v1]
    assert [f.root for f in slow][-1] == v3


def test_a_reader_that_never_loaded_a_version_still_reads_the_empty_value():
    clock, writer, reader = _fleet()
    slow = _slow_fetches(reader)
    w, r = writer.map_ref("facts"), reader.map_ref("facts")
    w.swap(lambda m: m.assoc_many({f"k{i}": "v" * 200 for i in range(300)}))
    assert r.heads() == [] and r.deref().root() == EMPTY_MAP_ROOT
    assert len(slow) == 1


def test_a_swap_while_the_newer_version_loads_continues_from_the_last_loaded_version_not_the_empty_value():
    clock, writer, reader = _fleet()
    w, r = writer.map_ref("facts"), reader.map_ref("facts")
    v1 = w.swap(lambda m: m.assoc("alpha", 1)).root()
    assert r.deref().root() == v1
    slow = _slow_fetches(reader)
    v2 = w.swap(lambda m: m.assoc_many({f"k{i}": "v" * 200 for i in range(300)})).root()
    _cancel_superseded(clock, writer)
    mine = r.swap(lambda m: m.assoc("beta", 2))
    assert mine.to_dict() == {"alpha": 1, "beta": 2}
    head = next(h for h in r._live_entries() if h.root == mine.root())
    assert head.base == (v1,) and head.seq == 2
    # once v2 lands the reader merges the fork against v1 and keeps every key of both
    slow[0].land(writer.store, reader.store)
    merged = r.deref()
    assert merged.get("alpha") == 1 and merged.get("beta") == 2 and merged.get("k7") == "v" * 200
    assert {h.root for h in r.heads()} == {v2, mine.root()}


# ------------------------------------------------------------------ 2. the full follow between reads

def _reader_holding(writer, reader, root):
    for cid in writer.store.reachable(root):
        reader.store.put_verified(cid, writer.store.get(cid))


def _three_small_swaps(clock, writer, between=None):
    w = writer.map_ref("facts")
    roots = []
    for key in ("key-1", "key-777", "key-1500"):
        roots.append(w.swap(lambda m, key=key: m.assoc(key, "changed")).root())
        if between is not None:
            between()
        _cancel_superseded(clock, writer)
    return roots


def test_a_reader_that_reads_rarely_loads_the_latest_version_from_the_inline_deltas_of_cancelled_heads():
    clock, writer, reader = _fleet()
    w, r = writer.map_ref("facts"), reader.map_ref("facts")
    v0 = w.swap(_big_map()).root()                               # too large inline: the reader holds it already
    _reader_holding(writer, reader, v0)
    assert r.deref().root() == v0
    slow = _slow_fetches(reader)
    roots = _three_small_swaps(clock, writer)                    # the reader neither reads nor ticks meanwhile
    assert _live_roots(reader, "facts") == {roots[-1]}, "the two earlier versions are cancelled"
    assert r.deref().root() == roots[-1] == w.deref().root()
    assert slow == [], "every delta came inline, the cancelled heads' included: nothing was fetched"
    assert r.deref().get("key-1") == "changed" and r.deref().get("key-777") == "changed"


def test_the_tick_takes_each_heads_inline_delta_as_it_folds_and_a_read_needs_no_fetch():
    clock, writer, reader = _fleet()
    w, r = writer.map_ref("facts"), reader.map_ref("facts")
    v0 = w.swap(_big_map()).root()
    _reader_holding(writer, reader, v0)
    assert r.deref().root() == v0
    slow = _slow_fetches(reader)
    roots = _three_small_swaps(clock, writer, between=reader.tick)
    assert all(reader.store.complete(root) for root in roots), "the tick loaded each version as its head folded"
    assert r.deref().root() == roots[-1] and slow == []


def test_the_tick_starts_the_fetch_of_a_live_head_it_cannot_load_inline_and_cancels_it_once_the_head_is_gone():
    clock, writer, reader = _fleet()
    w, r = writer.map_ref("facts"), reader.map_ref("facts")
    v1 = w.swap(lambda m: m.assoc("alpha", 1)).root()
    assert r.deref().root() == v1
    slow = _slow_fetches(reader)
    v2 = w.swap(lambda m: m.assoc_many({f"k{i}": "v" * 200 for i in range(300)})).root()
    reader.tick()                                                # no read: the follow starts the fetch
    assert [f.root for f in slow] == [v2] and r.fetching.get(v2) is slow[0]
    reader.tick()
    assert len(slow) == 1, "one fetch per root while it runs"
    # the writer moves on with a small swap and cancels v2; v3 names v2 as its base, so v2's fetch runs on
    v3 = w.swap(lambda m: m.assoc("gamma", 3)).root()
    _cancel_superseded(clock, writer)
    assert _live_roots(reader, "facts") == {v3}
    reader.tick()
    assert not slow[0].cancelled and r.fetching.get(v2) is slow[0], "a live head's base keeps its fetch, as in Java"
    # one more swap and v3 is cancelled too: no live head names v2, and its session is cancelled
    v4 = w.swap(lambda m: m.assoc("delta", 4)).root()
    _cancel_superseded(clock, writer)
    assert _live_roots(reader, "facts") == {v4}
    reader.tick()
    assert slow[0].cancelled and v2 not in r.fetching
    assert reader.store.complete(v3) is False, "v3's delta links v2's nodes, which never came"
    assert r.deref().root() == v1, "the read keeps v1 while v4 loads"
    assert slow[-1].root == v4
    slow[-1].land(writer.store, reader.store)
    assert r.deref().root() == v4 == w.deref().root()


# ------------------------------------------------------------------ 3. what a busy reader spends

def test_an_incomplete_root_is_judged_again_without_a_walk_while_the_node_it_lacks_is_still_missing():
    clock, writer, reader = _fleet()
    w, r = writer.map_ref("facts"), reader.map_ref("facts")
    v0 = w.swap(_big_map()).root()
    nodes = sorted(writer.store.reachable(v0))
    for cid in nodes:
        if cid != v0:
            reader.store.put_verified(cid, writer.store.get(cid))
    walks = []
    missing = reader.store.missing
    reader.store.missing = lambda root: walks.append(root) or missing(root)
    assert not r.held(v0) and not r.held(v0) and not r.held(v0)
    assert walks == [v0], "one walk: the root node it lacks is still missing"
    reader.store.put_verified(v0, writer.store.get(v0))
    assert r.held(v0) and r.held(v0) and walks == [v0, v0]


def test_a_fetch_names_the_heads_held_bases_first_and_at_most_max_base_held_versions():
    clock, writer, reader = _fleet()
    w, r = writer.map_ref("facts"), reader.map_ref("facts")
    roots = []
    for i in range(12):
        roots.append(w.swap(lambda m, i=i: m.assoc(f"k{i}", i)).root())
        r.deref()
    slow = _slow_fetches(reader)
    haves = []
    fetch_tree = reader.trees.fetch_tree
    reader.trees.fetch_tree = lambda root, haves_=(), **kw: haves.append(list(kw.get("haves", haves_))) or \
        fetch_tree(root, **kw)
    w.swap(lambda m: m.assoc_many({f"big{i}": "v" * 200 for i in range(300)}))
    r.heads(False)
    assert len(haves) == 1 and haves[0][0] == roots[-1], "the head's base first"
    assert len(haves[0]) == refs.MAX_BASE and len(set(haves[0])) == refs.MAX_BASE
    assert set(haves[0]) <= set(roots) and slow
