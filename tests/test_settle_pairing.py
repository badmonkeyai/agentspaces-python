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

"""The winner's side of the settle guarantee's second rule, with its evidence paired (SPEC v0.1.36 §7.4,
"Pairing the evidence"), and the winner's targeted rounds (SPEC v0.1.37 §9.4), as Java's
``ReplicatedSpace.noteOutbidCompletion`` and ``displacedPulls`` keep them. Ported from the TypeScript
``event-loop-parity.test.ts`` (rule two, the store race, the targeted rounds) and Ruby's
``settle_pairing_test.rb``.

``b`` is the winner: its claim on the entry, stamped first, is the one the lattice keeps. The rival's claim,
stamped later at the same epoch, is displaced; the rival never heard of ``b``'s claim, did the work and
completed. Its completion authenticates only under its own claim (§11a.4), so ``b`` pairs the two, from one
frame or from two in either order. Frames are delivered by hand; time is pinned or virtual."""

from dataclasses import dataclass

import pytest

from agentspaces import cbor, wire
from agentspaces.identity import Identity
from agentspaces.peer import DISPLACED_PER_ENTRY, DISPLACED_PULL_MAX
from agentspaces.seed import Seed
from agentspaces.space import Space, Taken, entry
from test_event_loop_parity import VPeer, _BothClocks, _frame, _relayed_answers, _until
from test_hlc_logical_limit import T, _write
from test_hlc_round_four import Link

LEASE = 300_000


@entry("com.acme.PairOutcome#v1")
@dataclass
class Outcome:
    note: str


class Race:
    """A writer ``host``, the winner ``b`` holding its claim on one entry of ``tasks``, and a rival whose
    later claim at the same epoch ``b``'s displaces, with the rival's completion made under it."""

    def __init__(self, space: bool = True, peer: VPeer | None = None, clock: _BothClocks | None = None):
        self.clock = clock or _BothClocks()
        self.host, self.rival = Identity.generate(), Identity.generate()
        self.b = peer or VPeer(self.clock.vt, clock=self.clock.clock)
        self.space = Space(self.b, "tasks") if space else None
        self.b._pulled_spaces.add("tasks")
        self.write = _write(self.host, T, lease_millis=600_000)
        self.entry_id = self.write["record"]["entryId"]
        self.space_id = self.write["record"]["spaceId"]
        Link(self.host, self.b).rumor(self.write)
        self.holder = self.b.identity.agent("python")
        self.mine = wire.signed_claim(wire.take_claim(self.entry_id, self.space_id, 1, f"{T}:0:{self.holder}",
                                                      self.holder, 0.0, T + LEASE), self.b.identity)
        self.b.claims[self.entry_id] = self.mine
        self.theirs = self.claim_of(self.rival, 10)
        self.completion = self.completion_of(self.rival)
        self.link = Link(self.rival, self.b)
        self.b.sent.clear()

    def claim_of(self, identity: Identity, offset: int, entry_id: str | None = None) -> dict:
        """``identity``'s worker's claim at epoch 1, stamped ``offset`` ms after ``b``'s."""
        holder = identity.agent("worker")
        return wire.signed_claim(wire.take_claim(entry_id or self.entry_id, self.space_id, 1,
                                                 f"{T + offset}:0:{holder}", holder, 0.0, T + LEASE), identity)

    def completion_of(self, identity: Identity) -> dict:
        """The entry completed by ``identity``'s peer, signed as the holder of its own claim signs it."""
        return wire.sign_state({**self.write, "completed": True}, identity, None, T + 20)

    def claim_frame(self, signed: dict | None = None) -> None:
        self.link.rumor(None, claim=(self.entry_id, signed or self.theirs))

    def completion_frame(self, state: dict | None = None) -> None:
        self.link.rumor(state or self.completion)

    def item_ids(self) -> list:
        return [cbor.loads(body)["itemId"] for kind, body, _ in self.b.sent if kind == "RUMOR"]

    def digests_to(self, peer_id: str) -> list:
        return [body for kind, body, to in self.b.sent if kind == "DIGEST" and to == peer_id]


# --------------------------------------------------------------- rule two: noted, acknowledged, counted

@pytest.mark.parametrize("order", ["claim first", "completion first"])
def test_the_winner_pairs_a_displaced_claim_and_its_completion_from_different_frames(order):
    race = Race()
    b = race.b
    if order == "claim first":
        race.claim_frame()
        assert not b.knows_displaced_completion(race.entry_id), "a claim alone is half the evidence"
        race.completion_frame()
    else:
        race.completion_frame()
        assert not b.knows_displaced_completion(race.entry_id), "a completion alone proves nothing"
        race.claim_frame()
    assert b.knows_displaced_completion(race.entry_id)
    assert not b.states[race.entry_id].get("completed"), "the displaced completion itself stays dropped"
    assert b._claim_of(race.entry_id)["holder"] == race.holder, "b's claim still holds"

    b.sent.clear()
    taken = Taken(race.space, race.entry_id, {"x": 1}, 60_000)
    with pytest.raises(ValueError, match="acknowledged a displaced holder's completion"):
        taken.complete(Outcome("done twice"))
    assert b.states[race.entry_id]["completed"], "b completed under its own claim, with no result"
    assert race.item_ids() == [f"d:{race.entry_id}"], "the acknowledgement alone went out: no result entry"
    assert b.displaced_acknowledged == 1 and b.duplicate_completions == 0
    assert not b.knows_displaced_completion(race.entry_id)

    # A replica that dropped the rival's completion converges on b's, which it authenticates.
    replica = VPeer(race.clock.vt, clock=race.clock.clock)
    Link(race.host, replica).rumor(race.write)
    replica._receive(_frame(b.identity, replica, "RUMOR", b.sent[-1][1], logical=7))
    assert replica.states[race.entry_id]["completed"]


def test_the_displaced_holders_own_completion_delta_carries_both_halves_in_one_frame():
    race = Race()
    race.link.rumor(race.completion, claim=(race.entry_id, race.theirs))
    assert race.b.knows_displaced_completion(race.entry_id)


def test_a_winner_that_already_did_the_work_counts_the_late_displaced_completion_once_as_a_duplicate():
    race = Race()
    b = race.b
    taken = Taken(race.space, race.entry_id, {"x": 1}, 60_000)
    assert taken.complete(Outcome("done by b")) is not None, "b did the work and wrote its result"
    race.claim_frame()
    race.completion_frame()
    assert b.duplicate_completions == 1
    race.completion_frame()
    race.link.rumor(race.completion, claim=(race.entry_id, race.theirs))
    assert b.duplicate_completions == 1, "once per entry"
    assert b.displaced_acknowledged == 0
    assert not b.knows_displaced_completion(race.entry_id)


def test_a_forged_or_strangers_completion_is_no_evidence_and_the_take_does_the_work():
    race = Race()
    b = race.b
    forged = {**race.completion, "stateSig": bytes(64)}
    stranger = race.completion_of(Identity.generate())
    race.completion_frame(forged)
    race.completion_frame(stranger)
    race.claim_frame()
    assert not b.knows_displaced_completion(race.entry_id), "neither verifies under the rival's claim"
    assert Taken(race.space, race.entry_id, {"x": 1}, 60_000).complete(Outcome("done")) is not None
    assert b.displaced_acknowledged == 0


def test_a_holder_revoked_after_its_claim_merged_is_no_evidence():
    race = Race()
    b = race.b
    race.claim_frame()
    assert race.theirs in b._displaced_claims[race.entry_id], "the claim merged and was displaced"
    b.revocations.peers[race.rival.peer_id] = ("FOUNDER", T, "test", {})  # SPEC §5.6, judged before the rest
    race.completion_frame()
    assert not b.knows_displaced_completion(race.entry_id)


def test_a_completion_whose_displaced_claim_has_lapsed_is_no_evidence():
    race = Race()
    b = race.b
    short = wire.signed_claim(wire.take_claim(race.entry_id, race.space_id, 1,
                                              f"{T + 10}:0:{race.rival.agent('worker')}", race.rival.agent("worker"),
                                              0.0, T + 1_000), race.rival)
    race.claim_frame(short)
    race.clock.advance(2_000)
    race.completion_frame()
    assert not b.knows_displaced_completion(race.entry_id), "made under a claim that lapsed here"


def test_a_completion_at_an_epoch_the_ordered_log_decided_is_no_evidence():
    race = Race()
    race.b.note_log_decided(race.entry_id, 1)
    race.claim_frame()
    race.completion_frame()
    assert not race.b.knows_displaced_completion(race.entry_id), "there the log alone names the holder"


def test_a_better_claim_is_not_a_displaced_one():
    race = Race()
    b = race.b
    earlier = race.claim_of(race.rival, -5)
    race.claim_frame(earlier)
    assert b._claim_of(race.entry_id)["holder"] == race.rival.agent("worker"), "the rival's earlier claim wins"
    race.completion_frame()
    assert b.states[race.entry_id]["completed"], "its completion authenticates under the lattice's claim"
    assert not b.knows_displaced_completion(race.entry_id) and b.duplicate_completions == 0


# ------------------------------------------------------------------- pairing across frames, at most four

def test_pairing_keeps_at_most_four_displaced_claims_per_entry_the_oldest_going_first():
    race = Race()
    b = race.b
    rivals = [Identity.generate() for _ in range(DISPLACED_PER_ENTRY + 1)]
    for i, rival in enumerate(rivals):
        race.claim_frame(race.claim_of(rival, 10 + i))
    kept = b._displaced_claims[race.entry_id]
    assert len(kept) == DISPLACED_PER_ENTRY == 4
    assert [c["claim"]["holder"] for c in kept] == [r.agent("worker") for r in rivals[1:]], "the oldest went"
    race.completion_frame(race.completion_of(rivals[0]))
    assert not b.knows_displaced_completion(race.entry_id), "its claim is no longer kept, so nothing pairs it"
    race.completion_frame(race.completion_of(rivals[-1]))
    assert b.knows_displaced_completion(race.entry_id), "a kept claim pairs with its completion"


def test_pairing_keeps_at_most_four_dropped_completions_per_entry_the_oldest_going_first():
    race = Race()
    b = race.b
    race.completion_frame()  # the rival's, before its claim
    for _ in range(DISPLACED_PER_ENTRY):
        race.completion_frame(race.completion_of(Identity.generate()))  # strangers' completions push it out
    assert len(b._unproven_completions[race.entry_id]) == DISPLACED_PER_ENTRY
    race.claim_frame()
    assert not b.knows_displaced_completion(race.entry_id), "the rival's completion was let go"
    race.completion_frame()  # offered again, as anti-entropy offers it
    assert b.knows_displaced_completion(race.entry_id)
    race.completion_frame()
    assert len(b._unproven_completions[race.entry_id]) == DISPLACED_PER_ENTRY, "a repeat is kept once"


def test_a_collected_entry_takes_its_settle_lines_along():
    race = Race()
    race.claim_frame()
    race.completion_frame()
    assert race.b.knows_displaced_completion(race.entry_id)
    race.b._forget_settle_lines(race.entry_id)
    assert all(race.entry_id not in lines for lines in (
        race.b._outbid_completions, race.b._displaced_claims, race.b._unproven_completions,
        race.b._displaced_pulls))


# ------------------------------------------------------------------------------------ the take's window

def test_a_take_that_learns_of_the_displaced_completion_in_its_window_comes_back_empty():
    host, rival = Identity.generate(), Identity.generate()

    class Winner(VPeer):
        injected = False

        def await_fold(self, max_seconds, since=None):
            own = self._claim_of(entry_id)
            if not Winner.injected and own and str(own["holder"]).startswith(self.identity.peer_id + "/"):
                Winner.injected = True
                holder = rival.agent("worker")
                stamp = f"{wire.hlc_physical(own['stamp']) + 5}:0:{holder}"
                theirs = wire.signed_claim(wire.take_claim(entry_id, own["spaceId"], own["epoch"], stamp, holder,
                                                           0.0, own["expiresAtMillis"]), rival)
                link = Link(rival, self)
                link.rumor(None, claim=(entry_id, theirs))
                link.rumor(wire.sign_state({**write, "completed": True}, rival, None, T + 20))
            return super().await_fold(max_seconds, since)

    from fleet import Clock
    peer = Winner(clock=Clock(T))
    write = _write(host, T, lease_millis=600_000)
    entry_id = write["record"]["entryId"]
    Link(host, peer).rumor(write)
    peer.sent.clear()
    taken = peer.take_entry("tasks", "T#v1", lease_millis=60_000, settle_seconds=0.02, timeout_seconds=0.3)
    assert taken is None, "the take acknowledged the displaced completion and came back empty"
    assert Winner.injected
    assert peer.states[entry_id]["completed"] and peer.displaced_acknowledged == 1
    assert [cbor.loads(body)["itemId"].split(":")[0] for kind, body, _ in peer.sent if kind == "RUMOR"] == \
        ["c", "d"], "its claim, then the acknowledgement: no result"


# --------------------------------------------------------------- the winner's targeted rounds (SPEC §9.4)

def test_targeted_round_a_winner_asks_its_displaced_holder_at_once_and_pairs_the_answer():
    race = Race(space=False)
    b = race.b
    race.claim_frame()
    assert not b.knows_displaced_completion(race.entry_id)
    (digest,) = race.digests_to(race.rival.peer_id)
    assert b.displaced_pull_rounds == 1, "one targeted round, at once, with no periodic round"
    assert list(cbor.loads(digest)["digests"]) == ["space:tasks"]
    # the displaced holder answers with what the winner lacks: its completion, under its own claim
    sync = cbor.dumps({"states": [race.completion], "claims": cbor.canonical_map({race.entry_id: race.theirs})})
    b._receive(_frame(race.rival, b, "PULL_RESP", cbor.dumps({"deltas": {"space:tasks": sync}}), b.identity.peer_id,
                      logical=11))
    assert b.knows_displaced_completion(race.entry_id), "paired within one targeted round"
    race.clock.advance(60_000)
    b._run_displaced_pulls()
    assert len(race.digests_to(race.rival.peer_id)) == 1, "the completion noted, the rounds end"
    assert b._displaced_pulls == {}


def test_targeted_round_with_no_answer_rounds_at_0_1_3_7_15_and_31_s_six_in_all_then_nothing():
    race = Race(space=False)
    b = race.b
    race.claim_frame()
    at, seen = [0], 1
    for elapsed in range(125, 120_001, 125):  # steps a float sums exactly, so a round falls on its deadline
        race.clock.advance(125)
        b._run_displaced_pulls()
        n = len(race.digests_to(race.rival.peer_id))
        at += [elapsed] * (n - seen)
        seen = n
    assert at == [0, 1_000, 3_000, 7_000, 15_000, 31_000]
    assert b.displaced_pull_rounds == DISPLACED_PULL_MAX == 6
    assert b._displaced_pulls == {}


def test_targeted_round_a_holder_displaced_later_is_asked_at_once():
    race = Race(space=False)
    b = race.b
    race.claim_frame()
    race.clock.advance(200)
    other = Identity.generate()
    race.claim_frame(race.claim_of(other, 15))
    assert len(race.digests_to(other.peer_id)) == 1, "not at the line's next backoff"
    assert len(race.digests_to(race.rival.peer_id)) == 2, "the rival is asked with it"


def test_targeted_round_a_holder_displaced_in_two_spaces_is_asked_for_both_in_one_round():
    clock = _BothClocks()
    b = VPeer(clock.vt, clock=clock.clock)
    host, rival = Identity.generate(), Identity.generate()
    b._pulled_spaces.update({"tasks", "jobs"})
    ids = []
    for name, n in (("tasks", 1), ("jobs", 2)):
        _, body = wire.entry_delta(name, b.group, "T#v1", cbor.dumps({"x": n}), host, "w", 600_000, now_ms=T)
        state = cbor.loads(cbor.loads(body)["payload"])["state"]
        b._fold(state)
        ids.append((state["record"]["entryId"], state["record"]["spaceId"]))
    holder, worker = b.identity.agent("python"), rival.agent("worker")
    for entry_id, space_id in ids:
        b.claims[entry_id] = wire.signed_claim(wire.take_claim(entry_id, space_id, 1, f"{T}:0:{holder}", holder,
                                                               0.0, T + LEASE), b.identity)
    b.sent.clear()
    for entry_id, space_id in ids:
        b._fold_claim(entry_id, wire.signed_claim(wire.take_claim(entry_id, space_id, 1, f"{T + 10}:0:{worker}",
                                                                  worker, 0.0, T + LEASE), rival))
    clock.advance(1_000)
    b.sent.clear()
    before = b.displaced_pull_rounds
    b._run_displaced_pulls()
    (digest,) = [body for kind, body, to in b.sent if kind == "DIGEST" and to == rival.peer_id]
    assert sorted(cbor.loads(digest)["digests"]) == ["space:jobs", "space:tasks"], "both spaces in one round"
    assert b.displaced_pull_rounds == before + 1, "one round toward the holder, as Java counts it"


def test_targeted_round_a_winner_that_completed_the_entry_or_whose_claim_lapsed_asks_no_more():
    race = Race()
    b = race.b
    race.claim_frame()
    assert len(race.digests_to(race.rival.peer_id)) == 1
    Taken(race.space, race.entry_id, {"x": 1}, 60_000).complete(Outcome("done by b"))
    race.clock.advance(60_000)
    b._run_displaced_pulls()
    assert len(race.digests_to(race.rival.peer_id)) == 1, "only the round before the completion"

    lapsed = Race(space=False)
    lapsed.claim_frame()
    lapsed.clock.advance(LEASE + 1)
    lapsed.b._run_displaced_pulls()
    assert len(lapsed.digests_to(lapsed.rival.peer_id)) == 1 and lapsed.b._displaced_pulls == {}


def test_targeted_round_the_sweep_runs_the_rounds_after_the_first():
    race = Race()  # a Space: its sweep runs the rounds that are due
    b = race.b
    race.claim_frame()
    assert len(race.digests_to(race.rival.peer_id)) == 1
    race.clock.advance(1_000)
    assert _until(lambda: len(race.digests_to(race.rival.peer_id)) == 2), "the second round, 1 s after the first"
    b.close()


def test_targeted_round_through_the_seed_reaches_a_dial_only_python_holder_which_answers_and_the_winner_pairs():
    """End to end, Python to Python, both dial-only behind one seed: the winner's round goes in a RELAY_FRAME, the
    displaced holder answers it with its completion and its claim (owner decision 1 of 2026-11-23), and the winner
    pairs them."""
    clock = _BothClocks()
    seed = Identity.generate()
    b = VPeer(clock.vt, clock=clock.clock)
    c = VPeer(clock.vt, clock=clock.clock)
    race = Race(space=False, peer=b, clock=clock)
    Space(c, "tasks")
    Link(race.host, c).rumor(race.write)
    holder = c.identity.agent("python")
    own = wire.signed_claim(wire.take_claim(race.entry_id, race.space_id, 1, f"{T + 10}:0:{holder}", holder, 0.0,
                                            T + LEASE), c.identity)
    c.claims[race.entry_id] = own
    Taken(c._agentspaces_spaces[0], race.entry_id, {"x": 1}, 60_000).complete()  # c did the work
    Link(b.identity, c).rumor(None, claim=(race.entry_id, race.mine))  # then heard of b's better claim
    for p in (b, c):
        p._seed, p.seed_peer = Seed("seed", 1, "tcp"), seed.peer_id
    b.sent.clear()
    c.sent.clear()
    Link(seed, b).rumor(None, claim=(race.entry_id, own))  # the seed carries c's claim, which b's displaces
    (relay,) = [body for kind, body, to in b.sent if kind == "RELAY_FRAME" and to == seed.peer_id]
    assert cbor.loads(relay)["target"] == c.identity.peer_id and b.relayed_frames == 1
    c._receive(_frame(seed, c, "RELAY_FRAME", relay, c.identity.peer_id, logical=21))
    (deltas,) = _relayed_answers(c, b.identity.peer_id)
    assert c.displaced_digest_answers == 1
    answer = next(body for kind, body, to in c.sent if kind == "RELAY_FRAME")
    b._receive(_frame(seed, b, "RELAY_FRAME", answer, b.identity.peer_id, logical=23))
    assert b.knows_displaced_completion(race.entry_id), "the winner paired the holder's claim and completion"
    assert not b.states[race.entry_id].get("completed")
    b.close()
    c.close()
