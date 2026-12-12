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
"""A reader under load whose merge could not walk to a common base (example 33's PersistentValuesTest, core gate 3,
2026-12-11).

After round 1 the Python reader held three heads where the Java readers held two: an older version whose cancel had
not reached it yet, and the two round heads. Its merge walked the base links down from the heads, met versions the
writers had cancelled meanwhile, asked for their vg nodes (which the writers had released) one load timeout after
another while the read held the ref, found no common base, and took the later head whole: a root no Java reader had,
for the whole 126 s window (stats: chainNodesMissed 8, treeFetchesActive 8). Three defects made it:

1. The reader recorded a version only when a look found its entry live; Java's Refs records every head that arrives
   (onEvent, toHead). A version written and cancelled between two looks was known by its vg node alone. Now every
   head entry the reader folds joins the known versions, live or not, so the walk reads its bases from its record.
2. Each missing vg node cost its own load timeout, one after the other; Java's ChainReader stops fetching for the
   merge once one fetch failed. Now a merge's walks share one chain reader that does the same.
3. The ref's tick waited for the ref lock a read held, so the facade's tick, the tree fetches' own ticks included,
   stalled behind every slow read; and a node load that timed out left its batch under way. Now the tick passes a
   held ref over, and a load that gives up cancels its batch.

The fleet is the in-process one of test_pdt_swarm on a pinned clock. A dropped fetch is a load that fails at once;
a dropped cancel is a state the reader keeps from before it. Nothing sleeps."""

import copy

import pytest

from agentspaces.capabilities import Content, MemoryStore, Pipes
from agentspaces.pdt import NodeStore, Pdt, cids, nodes
from agentspaces.pdt.refs import CANCEL_GRACE_MS, NO_COMMON_BASE, PREF_TYPE, Head
from agentspaces.peer import present
from agentspaces.space import Space
from fleet import Clock
from test_pdt_swarm import GROUP, HeldPeer, HoldingNetwork, release

NOW_MS = 1_800_000_000_000


def _node(network, clock):
    peer = HeldPeer(network, GROUP, clock=clock)
    content = Content(Pipes(peer), Space(peer, "content"), MemoryStore(), seed=1)
    return peer, Pdt(content, Space(peer, "pdt"), NodeStore(), seed=1, head_lease="10m")


def _fleet(n):
    network, clock = HoldingNetwork(), Clock(NOW_MS)
    members = [_node(network, clock) for _ in range(n)]
    for peer, _pdt in members:
        peer.introduce()
    for _peer, pdt in members:
        pdt.trees.advertise()
    return network, clock, members


def _entry_of(peer, root) -> str:
    (entry_id,) = [i for i, dto in peer.states.items() if (dto.get("record") or {}).get("type") == PREF_TYPE
                   and (dto["record"].get("tags") or {}).get("root") == root]
    return entry_id


def _drop_fetches(pdt) -> list:
    """Every node load of the reader fails at once, as one whose batch the network dropped under load; the CIDs asked."""
    asked = []

    def load(cid, prefer=(), timeout=None):
        asked.append(cid)
        raise nodes.NodeUnavailable(cid, list(prefer), f"node {cid} could not be fetched: dropped")

    pdt.trees.load = load
    return asked


def _round_with_a_stale_head():
    """Example 33's round 1 in small. The writer ``a`` writes v0, v1, v2; ``b`` forks from v2 while ``a`` writes a3, so
    the round ends with two heads, a3 and b3, whose lowest common base is v2. The reader ``r`` read v0 before the round
    and does not look again until the round is over: ``a`` cancels v0 and v1 (the strict ancestors of v2) meanwhile,
    and v0's cancel never reaches ``r``, so v0 is still live there."""
    network, clock, [(pa, a), (_pb, b), (pr, r)] = _fleet(3)
    writer, forker, reader = a.map_ref("facts"), b.map_ref("facts"), r.map_ref("facts")
    v0 = writer.swap(lambda m: m.assoc_many({"k0": "v0", "k1": "v0", "k2": "v0"})).root()
    assert reader.deref().root() == v0
    v1 = writer.swap(lambda m: m.assoc("k1", "v1")).root()
    v2 = writer.swap(lambda m: m.assoc("k2", "v2")).root()
    assert forker.deref().root() == v2
    network.holding = True                       # the two swaps run at once: neither sees the other's head
    a3 = writer.swap(lambda m: m.assoc("a", "a3")).root()
    b3 = forker.swap(lambda m: m.assoc("b", "b3")).root()
    release(network)
    stale = copy.deepcopy(pr.states[_entry_of(pr, v0)])
    for _ in range(2):
        clock.advance(CANCEL_GRACE_MS + 1)
        a.tick()
    assert not present(pr.states[_entry_of(pr, v0)]) and not present(pr.states[_entry_of(pr, v1)])
    pr.states[_entry_of(pr, v0)] = stale         # the delta that cancelled v0 was dropped on the way to the reader
    return (a, r), writer, reader, (v0, v1, v2, a3, b3)


def test_a_reader_merges_over_the_versions_cancelled_between_its_looks_as_java_does():
    (a, r), writer, reader, (v0, v1, v2, a3, b3) = _round_with_a_stale_head()
    asked = _drop_fetches(r)
    conflicts = []
    reader.on_conflict(conflicts.append)
    assert {h.root for h in writer.heads()} == {a3, b3}
    expected = writer.deref()
    assert expected.to_dict() == {"k0": "v0", "k1": "v1", "k2": "v2", "a": "a3", "b": "b3"}
    # the reader's live view still holds v0, which no live entry supersedes, as the Python reader held bafyreicecc
    assert {h.root for h in reader.heads()} == {v0, a3, b3}
    value = reader.deref()
    # the defect: v1 was known by its vg node alone, its fetch failed, the walks shared no root, and the later head won
    # whole (NO_COMMON_BASE): the reader's root was b3's, where every Java reader merged
    assert value.root() != b3
    assert value.to_dict() == expected.to_dict() and value.root() == expected.root()
    assert [c.reason for c in conflicts if c.reason == NO_COMMON_BASE] == []
    assert reader.known[v1].base == (v0,), "the cancelled version's record gave its bases"
    assert asked == [] and r.stats()["chainNodesMissed"] == 0, "no vg node was needed"


def test_one_failed_vg_node_fetch_ends_the_fetching_for_the_whole_merge():
    """Java's ChainReader: once one batch failed, the merge's walks ask for no other vg node; each node left out starts
    its backoff. A merge whose versions nobody describes costs one load timeout, not one per node."""
    _network, clock, [(pa, a), (_pr, r)] = _fleet(2)
    reader = r.map_ref("facts")
    issuer = a.space_agent_id()
    ghosts = {f"u{i}": cids.of(f"the vg node of u{i}, which nobody holds".encode()) for i in range(1, 4)}
    heads = [Head(cids.of(f"head {i}".encode()), (f"u{i}",), 5, 0, "map", "multi", issuer, (NOW_MS, i, issuer),
                  f"e{i}", NOW_MS + 600_000) for i in range(1, 4)]
    for h in heads:
        reader.known[h.root] = h
    reader.ancestry.update(ghosts)
    asked = _drop_fetches(r)
    assert reader._common_base(heads) is None
    # the defect: one ask, and one load timeout, for each of the three nodes in turn while the read held the ref
    assert asked == [ghosts["u1"]]
    assert set(reader.chain_misses) == set(ghosts.values()), "every node left out waits out a backoff"
    assert r.stats()["chainNodesMissed"] == 3
    # within the backoff the next merge asks nobody
    assert reader._common_base(heads) is None and asked == [ghosts["u1"]]


class _ReadInProgress:
    """The ref lock while a read on another thread holds it: a tick that waits for it fails the test."""

    def acquire(self, blocking=True, timeout=-1):
        if blocking:
            raise AssertionError("the tick waited for a read")
        return False

    def release(self):
        raise AssertionError("released a lock never acquired")

    def __enter__(self):
        raise AssertionError("the tick waited for a read")

    def __exit__(self, *exc):
        return False


def test_the_tick_passes_over_a_ref_a_read_holds():
    _network, clock, [(pa, a), (_pr, r)] = _fleet(2)
    ref = a.map_ref("facts")
    ref.swap(lambda m: m.assoc("k", 1))
    ref.retries["a root whose fetch failed"] = [1, 0.0]
    ref.watch(lambda value: None)
    assert ref.own, "the writer tends its own head on the tick"
    ref._lock = _ReadInProgress()
    ref.tick()   # the defect: the retry step waited for the lock, and the whole facade tick with it


def test_a_node_load_that_gives_up_ends_its_batch():
    _network, _clock, [(_pa, a)] = _fleet(1)
    ghost = cids.of(b"a node nobody holds")
    with pytest.raises(nodes.NodeUnavailable):
        a.trees.load(ghost, prefer=[], timeout=0.0)
    # the defect: the batch stayed under way, counted in treeFetchesActive, until a tick found it stalled
    assert a.trees.stats()["treeFetchesActive"] == 0
