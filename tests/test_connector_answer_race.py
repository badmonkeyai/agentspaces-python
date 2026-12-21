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
"""Python's ``ConnectorRuntime`` withdraws its cached answers as Java's does (srad/a2ui-remix.md, review r3 P2 and
P3; Java's ``ConnectorAnswerRaceTest``): ``withdraw_results`` (CC-L-09) cancels an asset's live answers; a change
that lands while an answer is read makes the answer withdraw itself and read again (§10.22); a change that keeps
landing leaves the last answer for at most 2 s (L12); and a query whose hash already has this runtime's live answer
is served by it without running the provider again. The runtime's serve loop is not started: each test takes the
query itself and calls ``answer`` on a thread, so the provider is held on an event and nothing sleeps."""

import logging
import threading

from agentspaces.capabilities.connect import DataQuery, DataResult, canonical_hash
from agentspaces.capabilities.schemas import CAPPED_ANSWER_LEASE_MS, ConnectorRuntime
from agentspaces.space import Space, Template, eq
from fleet import Clock, fleet

ASSET = "orders"


class Orders:
    """A text provider over a list of rows. ``hold`` makes the next read wait, after it has read its rows, until
    ``release`` is set; ``on_read`` runs after each read (a change landing while the answer is read)."""

    def __init__(self):
        self.rows = [{"id": "1"}]
        self.reads = 0
        self.hold = False
        self.reading = threading.Event()
        self.release = threading.Event()
        self.on_read = None

    def describe_assets(self, group, issuer, now_ms):
        return [{"id": f"aspace://{group}/asset/{ASSET}", "issuer": issuer, "group": group,
                 "issued": "2026-01-01T00:00:00Z", "ttl": "PT1H", "asset": ASSET, "uri": "mem:orders",
                 "description": "Orders", "shape": "table:orders", "freshness": "PT5M", "costHints": {},
                 "access": {"mode": "read"}}]

    def query(self, asset, parameters):
        rows = [dict(r) for r in self.rows]  # the source as it is now
        self.reads += 1
        if self.hold:
            self.hold = False
            self.reading.set()
            assert self.release.wait(10), "the test never released the read"
        if self.on_read is not None:
            self.on_read()
        return rows, None


def _rig(group: str):
    clock = Clock(1_765_000_000_000)
    (peer,) = fleet(group, 1, clock=clock)
    provider = Orders()
    runtime = ConnectorRuntime(peer, provider, "py-orders")
    runtime.refresh_cards()  # the cards, so the asset's freshness is known; the serve loop stays off
    return clock, peer, provider, runtime


def _answer(runtime: ConnectorRuntime, asker: Space) -> threading.Thread:
    """Writes a query for every row and answers it on a thread, as the serve loop would."""
    query = DataQuery(canonical_hash(ASSET, {}), ASSET, {}, "asker")
    asker.write(query, lease="1m")
    taken = runtime.space.take(Template(DataQuery, where={"asset": eq(ASSET)}), lease="1m", timeout="5s")
    assert taken is not None
    worker = threading.Thread(target=runtime.answer, args=(taken,), daemon=True)
    worker.start()
    return worker


def _live(asker: Space):
    return asker.entries(Template(DataResult, where={"queryHash": eq(canonical_hash(ASSET, {}))}), 16)


def test_a_change_while_an_answer_is_read_withdraws_it_and_the_next_identical_query_sees_the_change():
    _, peer, provider, runtime = _rig("zPyRace")
    asker = Space(peer, "data", agent_name="asker")
    provider.hold = True
    worker = _answer(runtime, asker)
    assert provider.reading.wait(10)
    provider.rows.append({"id": "2"})       # the source changes after the read ...
    assert runtime.withdraw_results(ASSET) == 0, "nothing of this answer is registered yet"
    provider.release.set()                   # ... and before the answer is registered
    worker.join(10)
    assert not worker.is_alive()

    live = _live(asker)
    assert len(live) == 1, "the stale answer was withdrawn and one fresh answer written"
    assert [r["id"] for r in live[0].value.rows] == ["1", "2"]
    assert provider.reads == 2 and runtime.executed == 2


def test_withdraw_results_cancels_the_live_answer_so_the_next_query_reaches_the_source():
    _, peer, provider, runtime = _rig("zPyWithdraw")
    asker = Space(peer, "data", agent_name="asker")
    _answer(runtime, asker).join(10)
    assert len(_live(asker)) == 1 and provider.reads == 1
    provider.rows.append({"id": "2"})
    assert runtime.withdraw_results(ASSET) == 1
    assert _live(asker) == [] and runtime.withdrawn == 1
    _answer(runtime, asker).join(10)
    assert provider.reads == 2
    assert [r["id"] for r in _live(asker)[0].value.rows] == ["1", "2"]


def test_a_query_whose_own_answer_is_live_is_served_by_it_without_running_the_provider():
    _, peer, provider, runtime = _rig("zPyPullOnce")
    asker = Space(peer, "data", agent_name="asker")
    _answer(runtime, asker).join(10)
    _answer(runtime, asker).join(10)
    assert provider.reads == 1, "the second identical query is served by the live answer"
    assert runtime.served_from_space == 1 and runtime.executed == 1
    assert len(_live(asker)) == 1


def test_another_peers_result_for_the_hash_never_suppresses_the_source():
    clock = Clock(1_765_000_000_000)
    peer, other = fleet("zPyPoison", 2, clock=clock)
    provider = Orders()
    runtime = ConnectorRuntime(peer, provider, "py-orders")
    runtime.refresh_cards()
    Space(other, "data", agent_name="poisoner").write(
        DataResult(canonical_hash(ASSET, {}), ASSET, [{"id": "forged"}], None, "py-orders"), lease="5m")
    asker = Space(peer, "data", agent_name="asker")
    assert len(_live(asker)) == 1, "the other peer's result reached this replica"
    _answer(runtime, asker).join(10)
    assert provider.reads == 1 and runtime.served_from_space == 0


def test_a_change_during_every_read_leaves_the_last_answer_for_at_most_two_seconds(caplog):
    clock, peer, provider, runtime = _rig("zPyCapped")
    asker = Space(peer, "data", agent_name="asker")
    provider.on_read = lambda: runtime.withdraw_results(ASSET)  # every read sees a change land meanwhile
    with caplog.at_level(logging.WARNING, logger="agentspaces.capabilities.schemas"):
        _answer(runtime, asker).join(10)
    assert provider.reads == 4, "the first answer and three more reads"
    live = _live(asker)
    assert len(live) == 1
    left = live[0].expires_at_millis - clock.millis
    assert 0 < left <= CAPPED_ANSWER_LEASE_MS, f"the last answer stands {left} ms, not its 5 min freshness"
    warnings = [r for r in caplog.records if "changed while each of its last 4 answers" in r.getMessage()]
    assert len(warnings) == 1
