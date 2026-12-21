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
"""Python's ``ConnectorRuntime`` answers ``AssetInvocation``s and pushes ``AssetChange``s as Java's
does (srad/a2ui-remix.md §6.8, release 2 deferred items): an operation runs once per invocation id
and a retry is answered from memory; an operation its card does not list, or a requester the
authorizer refuses, is refused before the provider runs; an operation whose card names a desk in
``hitl.<op>`` runs only with that desk's approval, used once, for these arguments, while valid; the
card carries ``effects.<op>`` and ``hitl.<op>``; and a materializing provider's change becomes one
``AssetChange`` leased for the asset's freshness. Over the in-memory fleet, no sleeps: every wait is
on the space."""

import datetime
import hashlib
import threading

from agentspaces import cbor
from agentspaces.capabilities import connect, hitl
from agentspaces.capabilities.connect import AssetChange, AssetInvocationResult, Item, SchemaRef, asset_cards
from agentspaces.capabilities.schemas import Change, ConnectorRuntime, InvokeResult, TypedProvider
from agentspaces.identity import instant_iso
from agentspaces.space import WRITTEN, Space, Template, eq
from fleet import fleet

CLAIM = SchemaRef("urn:example:Claim", "1", "")


class Claims(TypedProvider):
    """Claims with two operations, ``close`` and ``pay`` (``pay`` needs the desk), counting each run, and a
    change feed the test drives."""

    def __init__(self, desk_ref: str = ""):
        self.runs: list[tuple] = []
        self.sink = None
        operations = {
            "close": {"run": self._close, "effects": "write"},
            "pay": {"run": self._pay, "effects": "write", "hitl": desk_ref},
        }
        super().__init__([{"asset": "claims", "description": "Claims", "conforms_to": [CLAIM], "freshness": "PT5M",
                           "items": lambda parameters, schema: [], "operations": operations}])

    def _close(self, params, invocation_id, requester):
        self.runs.append(("close", params.get("claim"), requester))
        return {"claim": params.get("claim", ""), "state": "closed"}

    def _pay(self, params, invocation_id, requester):
        self.runs.append(("pay", params.get("claim"), requester))
        return InvokeResult(True, {"paid": params.get("amount", "")}, None, CLAIM,
                            Item(params.get("claim", ""), "r2", None, False, {"claimId": params.get("claim", "")}))

    def materialize(self, sink):
        self.sink = sink

        class Feed:
            def close(self_inner):
                self.sink = None
        return Feed()


def _desk_card(peer, name="claims-desk") -> dict:
    card = {"id": f"aspace://{peer.group}/asset/{name}", "issuer": peer.identity.peer_id, "group": peer.group,
            "issued": instant_iso(peer._now_ms() - peer._now_ms() % 1000), "ttl": "PT1H", "asset": name, "uri": "desk:claims",
            "description": "Claims desk", "shape": "hitl:approval", "freshness": "PT1M",
            "costHints": cbor.canonical_map({}), "access": {"mode": "invoke", "invoke-ops": "ask,status,cancel"}}
    peer.publish_ad(connect.ASSET_CARD_TYPE, card)
    return card


def _decide(desk_space, approval: str, verdict: str, params: dict, valid_until: str | None = None) -> None:
    """The desk's decision on the ask ``approval``, bound to the call of ``pay`` with ``params``."""
    call = connect.AssetInvocation("claims", "pay", params, "x")
    result = {"verdict": verdict, "by": "ada", "argsHash": hitl.call_hash(call),
              "decidedAt": _now_iso(desk_space.peer, 0)}
    if valid_until:
        result["validUntil"] = valid_until
    desk_space.write(AssetInvocationResult(approval, "claims-desk", "ask", True, result, None), lease="1h")


def _now_iso(peer, plus_ms: int) -> str:
    when = datetime.datetime.fromtimestamp((peer._now_ms() + plus_ms) / 1000, datetime.timezone.utc)
    return when.isoformat().replace("+00:00", "Z")


def test_an_invocation_runs_once_and_unlisted_or_unpermitted_calls_never_reach_the_provider():
    host_peer, caller_peer = fleet("zPyInvoke", 2)
    provider = Claims()
    runtime = ConnectorRuntime(host_peer, provider, "py-claims",
                               authorizer=lambda requester, asset, op: op != "close" or
                               requester == caller_peer.identity.peer_id).start()
    try:
        (card,) = asset_cards(caller_peer, "claims")
        access = card["access"]
        assert access["invoke-ops"] == "close,pay" and access["effects.close"] == "write"
        assert access["mode"] == "read-invoke" and "hitl.pay" not in access, "no desk named, no hitl key"
        space = Space(caller_peer, "data", agent_name="caller")

        first = connect.invoke(space, card, "close", {"claim": "C-1"}, timeout="10s", invocation_id="inv-1")
        assert first is not None and first.ok and first.result == {"claim": "C-1", "state": "closed"}
        assert provider.runs == [("close", "C-1", caller_peer.identity.peer_id)], "the requester is the signer"
        again = connect.invoke(space, card, "close", {"claim": "C-1"}, timeout="10s", invocation_id="inv-1")
        assert again is not None and again.ok and again.result == first.result

        # the runtime answers one invocation at a time, so once this later one is answered the retry was handled
        unknown = connect.invoke(space, card, "delete", {"claim": "C-1"}, timeout="10s")
        assert unknown is not None and not unknown.ok and unknown.error == "unknown-operation"
        assert unknown.result["rule"] == "invoke-ops" and "(close,pay)" in unknown.result["detail"]
        assert len(provider.runs) == 1 and runtime.repeated == 1, "a retry under the same id never runs again"

        stranger_space = Space(host_peer, "data", agent_name="stranger")
        refused = connect.invoke(stranger_space, card, "close", {"claim": "C-2"}, timeout="10s")
        assert refused is not None and refused.error == "refused-scope"
        assert refused.result["rule"] == "aspace:connector-invoke:claims:close"
        assert len(provider.runs) == 1 and runtime.invoke_refused == 2
    finally:
        runtime.close()


def test_an_operation_with_a_desk_runs_only_with_its_approval_once_for_its_arguments():
    host_peer, caller_peer, desk_peer = fleet("zPyHitl", 3)
    desk = _desk_card(desk_peer)
    provider = Claims(desk["id"])
    gate = hitl.ApprovalGate(lambda: asset_cards(host_peer),
                             space_of=lambda d: Space(host_peer, hitl.space_of(d), agent_name="gate"),
                             clock=host_peer._now_ms)
    runtime = ConnectorRuntime(host_peer, provider, "py-claims", approval_gate=gate).start()
    try:
        (card,) = asset_cards(caller_peer, "claims")
        assert card["access"]["hitl.pay"] == desk["id"] and card["access"]["effects.pay"] == "write"
        space = Space(caller_peer, "data", agent_name="caller")
        desk_space = Space(desk_peer, "data", agent_name="desk")
        pay = {"claim": "C-1", "amount": "10.00"}

        def call(params):
            r = connect.invoke(space, card, "pay", params, timeout="10s")
            assert r is not None
            return r

        without = call(pay)
        assert without.error == "approval-required" and without.result["rule"] == "hitl.pay"
        assert "pass approval=<its invocation id>" in without.result["detail"]
        assert call({**pay, "approval": "ask-1"}).error == "approval-pending"

        _decide(desk_space, "ask-1", "approved", pay)
        paid = call({**pay, "approval": "ask-1"})
        assert paid.ok and paid.result == {"paid": "10.00"} and paid.schema == CLAIM and paid.item.key == "C-1"
        assert [r[0] for r in provider.runs] == ["pay"]
        assert call({**pay, "approval": "ask-1"}).error == "approval-used", "one approval runs one call"

        _decide(desk_space, "ask-2", "approved", pay)
        assert call({**pay, "amount": "99.00", "approval": "ask-2"}).error == "approval-mismatch"
        _decide(desk_space, "ask-3", "rejected", pay)
        assert call({**pay, "approval": "ask-3"}).error == "approval-refused"
        _decide(desk_space, "ask-4", "approved", pay, valid_until=_now_iso(host_peer, -1000))
        assert call({**pay, "approval": "ask-4"}).error == "approval-expired"
        # a decision another peer wrote under the desk's ask id is not the desk's
        Space(caller_peer, "data", agent_name="forger").write(AssetInvocationResult(
            "ask-5", "claims-desk", "ask", True, {"verdict": "approved", "argsHash": hitl.call_hash(
                connect.AssetInvocation("claims", "pay", pay, "x"))}, None), lease="1h")
        assert call({**pay, "approval": "ask-5"}).error == "approval-pending"
        assert [r[0] for r in provider.runs] == ["pay"], "no refused call reached the provider"
        # close names no desk: it runs without an approval
        assert connect.invoke(space, card, "close", {"claim": "C-1"}, timeout="10s").ok
    finally:
        runtime.close()


def test_a_pending_approval_is_judged_again_on_a_retry_under_the_same_id_and_runs_once():
    """srad/replica-caught-up.md §20: the feed retries an approved write under one id (``<ask>-approved``). An
    ``approval-pending`` refusal is not remembered, so the retry runs once the decision is there; a used refusal is."""
    host_peer, caller_peer, desk_peer = fleet("zPyHitlRetry", 3)
    desk = _desk_card(desk_peer)
    provider = Claims(desk["id"])
    gate = hitl.ApprovalGate(lambda: asset_cards(host_peer),
                             space_of=lambda d: Space(host_peer, hitl.space_of(d), agent_name="gate"),
                             clock=host_peer._now_ms)
    runtime = ConnectorRuntime(host_peer, provider, "py-claims", approval_gate=gate).start()
    try:
        (card,) = asset_cards(caller_peer, "claims")
        space = Space(caller_peer, "data", agent_name="caller")
        desk_space = Space(desk_peer, "data", agent_name="desk")
        pay = {"claim": "C-1", "amount": "10.00", "approval": "ask-1"}
        retry_id = "ask-1-approved"

        def answered_after(sentinel: str) -> None:
            # the runtime answers one invocation at a time, so once this later one is answered the retry was handled
            assert connect.invoke(space, card, "close", {"claim": sentinel}, timeout="10s") is not None

        first = connect.invoke(space, card, "pay", pay, timeout="10s", invocation_id=retry_id)
        assert first is not None and first.error == "approval-pending" and provider.runs == []

        _decide(desk_space, "ask-1", "approved", pay)
        ran = threading.Event()

        def on_event(event):
            if event.kind == WRITTEN and event.entry.value.ok:
                ran.set()
        with space.watch(Template(AssetInvocationResult, where={"invocationId": eq(retry_id)}), on_event):
            space.write(connect.AssetInvocation("claims", "pay", pay, retry_id), lease="5m")
            assert ran.wait(10), f"the retry was not judged again: runs {provider.runs}, repeated {runtime.repeated}"
        assert [r[0] for r in provider.runs] == ["pay"] and runtime.repeated == 0

        space.write(connect.AssetInvocation("claims", "pay", pay, retry_id), lease="5m")
        answered_after("S-1")
        assert runtime.repeated == 1 and [r[0] for r in provider.runs] == ["pay", "close"], "a run result is remembered"

        used = connect.invoke(space, card, "pay", pay, timeout="10s", invocation_id="ask-1-again")
        assert used is not None and used.error == "approval-used"
        space.write(connect.AssetInvocation("claims", "pay", pay, "ask-1-again"), lease="5m")
        answered_after("S-2")
        assert runtime.repeated == 2, "a used refusal is still remembered"
        assert [r[0] for r in provider.runs] == ["pay", "close", "close"]
    finally:
        runtime.close()


def test_a_desk_named_by_name_in_an_open_group_needs_a_pinned_issuer():
    host_peer, desk_peer = fleet("zPyHitlName", 2)
    desk = _desk_card(desk_peer)
    cards = lambda: asset_cards(host_peer)  # noqa: E731
    assert hitl.resolve("#claims-desk", cards())[1] == \
        "the group is open, so anyone could offer #claims-desk; pin the desk's card id"
    assert hitl.resolve("#claims-desk", cards(), policy="CLOSED")[0]["id"] == desk["id"]
    pinned = hitl.Trust(pinned={desk_peer.identity.peer_id})
    assert hitl.resolve("#claims-desk", cards(), trust=pinned)[0]["id"] == desk["id"]
    assert hitl.resolve("#nobody", cards(), trust=pinned)[1] == "no live desk named #nobody"
    assert hitl.required({"access": {"hitl.pay": "chat"}}, "pay") is None, "a step, not a desk"
    # the arguments' hash is Java's: sorted keys, approval left out
    assert hitl.arguments_of({"b": "2", "a": "1\n", "approval": "x"}) == '{"a":"1\\n","b":"2"}'
    assert hitl.args_hash("claims#pay", "{}") == hashlib.sha256(b"claims#pay#{}").hexdigest()


def test_a_materializing_providers_change_becomes_one_leased_asset_change():
    host_peer, reader_peer = fleet("zPyChanges", 2)
    provider = Claims()
    runtime = ConnectorRuntime(host_peer, provider, "py-claims").start()
    try:
        assert provider.sink is not None, "the runtime subscribed to the provider's changes"
        provider.sink(Change("claims", "C-1", {"claimId": "C-1", "state": "open"}, CLAIM,
                             Item("C-1", "r3", None, False, {"claimId": "C-1", "state": "open"}), "upsert"))
        reader = Space(reader_peer, "data", agent_name="reader")
        changes = reader.entries(Template(AssetChange, where={"asset": eq("claims")}), 16)
        assert len(changes) == 1 and runtime.materialized == 1
        change = changes[0].value
        assert (change.key, change.servedBy, change.op, change.schema) == ("C-1", "py-claims", "upsert", CLAIM)
        assert change.item.value == {"claimId": "C-1", "state": "open"} and change.row["state"] == "open"
        lease = changes[0].expires_at_millis - host_peer._now_ms()
        assert 4 * 60_000 < lease <= 5 * 60_000, "leased for the card's freshness, PT5M"
    finally:
        runtime.close()
    assert provider.sink is None, "close() closed the provider's feed"
