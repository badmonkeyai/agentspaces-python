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

"""The warrants (SPEC §7.5a, annex I.10; srad/authorization.md phase 2, AZ-G-07, AZ-J-08): every
``warrants_*`` vector of golden.json reads as ``warrants_cases`` says, the index judges as Java's
WarrantsIndex judges (standing, officers, postures, stamps, D25, the delegation expiry, D27), and a
warranted group of in-process Python peers refuses a forbidden write locally and at every replica."""

import base64
import json
import pathlib

import pytest

from agentspaces import cbor, digests, social, warrants as w, wire
from agentspaces.identity import Identity, derive_id

from fleet import Clock, Network, NetPeer

GOLDEN = json.loads((pathlib.Path(__file__).parent / "golden.json").read_text())
_READ: set = set()


def _vector(name: str):
    _READ.add(name)
    return GOLDEN[name]


def _bytes(name: str) -> bytes:
    return bytes.fromhex(_vector(name))


# ------------------------------------------------------------------ the vectors (annex I.10)

def test_every_permission_text_parses_to_its_canonical_text_and_cbor():
    cases = _vector("warrants_permission_cases")
    assert len(cases) == 12
    for c in cases:
        p = w.Permission.parse(c["text"])
        assert p.text() == c["canonical"], c["text"]
        assert p.encode() == bytes.fromhex(c["cbor"]), c["text"]
        assert w.Permission.read(bytes.fromhex(c["cbor"])) == p
        assert w.Permission.parse(p.text()) == p


def test_every_malformed_text_is_refused_at_its_position():
    for c in _vector("warrants_permission_malformed"):
        with pytest.raises(w.PermissionSyntaxError) as refused:
            w.Permission.parse(c["text"])
        assert refused.value.position == c["position"], c["text"]
        assert refused.value.expected == c["expected"], c["text"]


def test_every_record_vector_reads_as_its_case_says():
    founders = w.RoleBook.read(_bytes("warrants_role_book_cbor"))
    verdicts = []
    for c in _vector("warrants_cases"):
        if c["record"] in ("kind", "replace", "act"):
            continue  # D36, D46 and D65 cases have their own tests
        data = _bytes(c["vector"])
        try:
            if c["record"] == "book":
                book = w.RoleBook.read(data)
                assert book.encode() == data and book.verifies(), c["vector"]
                got = "refused" if w.book_refusal(book, c["signer"], founders.officers) else "valid"
            else:
                grant = w.RoleGrant.read(data)
                assert grant.encode() == data and grant.verifies(), c["vector"]
                now = w._instant_nanos(c["now"]) // 1_000_000
                got = ("refused" if w.grant_refusal(grant, c["signer"])
                       else "valid" if grant.live_at(now) else "expired")
        except w.WarrantsError:
            got = "undecodable"
        assert got == c["verdict"], f"{c['vector']}: {c['why']}"
        verdicts.append(got)
    assert {"valid", "refused", "undecodable", "expired"} <= set(verdicts)
    assert len(founders.officers) == 1
    assert founders.posture_of("ledger") == w.CLOSED
    assert founders.attested_of("chat") == ("subject",)
    assert founders.delegation_keys is None
    assert len(w.RoleBook.read(_bytes("warrants_role_book_officers_at_cap_cbor")).officers) == 4
    trusting = w.RoleBook.read(_bytes("warrants_role_book_delegation_keys_cbor"))
    assert len(trusting.delegation_keys) == 1 and trusting.trusts_delegation_key(trusting.delegation_keys[0])
    revoke = w.RoleGrant.read(_bytes("warrants_role_grant_revoke_cbor"))
    worker = w.RoleGrant.read(_bytes("warrants_role_grant_cbor"))
    assert revoke.revokes and revoke.subject == worker.subject
    assert max([revoke, worker], key=w.RoleGrant.newest_key) is revoke


def test_every_kind_case_covers_and_names_as_it_says():
    """D36 (2026-12-10): a kind covers a schema name it equals or whose tail after '.', '$' or '/' it names; a
    refusal names the schema name by its last tail, else its full name, else no kind."""
    kinds = [c for c in _vector("warrants_cases") if c["record"] == "kind"]
    assert len(kinds) == 12
    for c in kinds:
        p = w.Permission.parse(c["permission"])
        got = "covered" if w.covers_kind(p, c["schemaName"]) else "not-covered"
        assert got == c["verdict"], f"{c['permission']} on {c['schemaName']}: {c['why']}"
        assert w.short_kind(c["schemaName"]) == c.get("names"), c["schemaName"]
    assert {c["verdict"] for c in kinds} == {"covered", "not-covered"}


def test_every_replace_case_replaces_or_is_outranked_as_it_says():
    """D46 (2026-12-10, outrank to replace): a newer grant replaces the counted one only when its signer stands at least
    as high and may grant every role either grant names."""
    cases = [c for c in _vector("warrants_cases") if c["record"] == "replace"]
    assert len(cases) == 10
    for c in cases:
        r = w.replace_refusal(c["olderSigner"], c["olderRoles"], c["newerSigner"], c["newerRoles"])
        got = "replaces" if r is None else "outranked"
        assert got == c["verdict"], c["why"]
    assert {c["verdict"] for c in cases} == {"replaces", "outranked"}


def test_each_act_case_counts_the_grant_by_the_acts_own_time_d65():
    """D65 (2026-12-15): whether a counted grant counts for an act, judged at the act's own time (``counts_for``): an
    ended grant that names roles for an act stamped while it was live, a revocation for no act, a live grant for any
    act."""
    cases = [c for c in _vector("warrants_cases") if c["record"] == "act"]
    assert len(cases) == 5
    for c in cases:
        g = w.RoleGrant.read(_bytes(c["vector"]))
        now = w._instant_nanos(c["now"]) // 1_000_000
        act = w._instant_nanos(c["act"]) // 1_000_000 if c.get("act") is not None else None
        got = "counts" if w.counts_for(g, now, act) else "not-counted"
        assert got == c["verdict"], f"{c['vector']}: {c['why']}"
    assert {c["verdict"] for c in cases} == {"counts", "not-counted"}


def test_the_roles_hint_carries_the_worker_grant():
    grants = w.read_hint(_vector("warrants_roles_hint"))
    assert grants == [w.RoleGrant.read(_bytes("warrants_role_grant_cbor"))]
    assert w.hint(grants) == GOLDEN["warrants_roles_hint"]


def test_a_reader_refuses_what_is_not_the_wire_encoding():
    data = _bytes("warrants_role_grant_cbor")
    grant = w.RoleGrant.read(data)
    m = grant.to_map()
    reordered = dict(reversed(list(m.items())))
    with pytest.raises(w.WarrantsError):
        w.RoleGrant.read(cbor.dumps(reordered))
    with pytest.raises(w.WarrantsError):
        w.RoleGrant.read(cbor.dumps({**m, "extra": 1}))
    tampered = bytearray(data)
    tampered[-2] ^= 1  # the signature's last byte; the last byte of all is the map's break
    assert not w.RoleGrant.read(bytes(tampered)).verifies()  # a bad signature decodes and never verifies
    with pytest.raises(w.WarrantsError):
        w.read_hint(GOLDEN["warrants_roles_hint"] + "=")
    with pytest.raises(w.WarrantsError):
        w.Permission.read(cbor.dumps({**w.Permission.parse("read jobs").to_map(), "cond": {}}))


def test_the_golden_file_holds_no_warrants_vector_this_suite_does_not_read():
    keys = {k for k in GOLDEN if k.startswith("warrants_")}
    assert len(keys) == 20
    for c in GOLDEN["warrants_cases"]:
        if "vector" in c:
            _READ.add(c["vector"])
    _READ.update({"warrants_permission_cases", "warrants_permission_malformed", "warrants_roles_hint",
                  "warrants_cases"})
    assert keys <= _READ


def test_the_person_grant_vector_decodes_verifies_and_re_encodes_byte_for_byte():
    """srad/person-subject.md (SPEC §7.5a draft, 2026-12-20): the founder grants the custom role analyst to
    ``person:<sha-256 of https://idp.example.org|ana>``; its case row says valid."""
    data = _bytes("warrants_role_grant_person_cbor")
    grant = w.RoleGrant.read(data)
    assert grant.encode() == data and grant.verifies()
    assert grant.subject == w.person_subject("https://idp.example.org", "ana")
    assert w.is_person_subject(grant.subject) and grant.roles == ("analyst",)
    row = next(c for c in GOLDEN["warrants_cases"] if c.get("vector") == "warrants_role_grant_person_cbor")
    now = w._instant_nanos(row["now"]) // 1_000_000
    assert (row["record"], row["signer"], row["verdict"]) == ("grant", "founder", "valid")
    assert w.grant_refusal(grant, row["signer"]) is None and grant.live_at(now)
    resigned = w.RoleGrant(grant.group, grant.subject, grant.roles, grant.book, grant.version, grant.issued_at,
                           grant.not_before, grant.not_after, grant.issuer, grant.issuer_key, grant.sig)
    assert resigned.encode() == data


def test_a_person_subject_is_the_digest_of_issuer_and_sub_and_names_custom_roles_only():
    import hashlib
    subject = w.person_subject("https://idp.example.org", "ana")
    assert subject == "person:" + hashlib.sha256("https://idp.example.org|ana".encode("utf-8")).hexdigest()
    assert w.is_person_subject(subject) and w.is_subject(subject)
    for bad in ("person:" + "A" * 64, "person:" + "a" * 63, "person:ana", "person:", "person:" + "a" * 65):
        assert not w.is_person_subject(bad) and not w.is_subject(bad), bad
    with pytest.raises(ValueError):
        w.person_subject("", "ana")
    with pytest.raises(ValueError):
        w.person_subject("https://idp.example.org", "")
    assert w.new_grant(FOUNDER, GROUP, subject, ["analyst"], T0).subject == subject
    for built_in in w.BUILT_IN:
        with pytest.raises(w.WarrantsError, match="person"):
            w.new_grant(FOUNDER, GROUP, subject, ["analyst", built_in], T0)
    # the roles hint never carries a person grant, written or read
    person = w.new_grant(FOUNDER, GROUP, subject, ["analyst"], T0)
    with pytest.raises(w.WarrantsError, match="person"):
        w.hint([person])
    smuggled = base64.urlsafe_b64encode(cbor.dumps([person.to_map()])).rstrip(b"=").decode("ascii")
    with pytest.raises(w.WarrantsError, match="person"):
        w.read_hint(smuggled)


# ------------------------------------------------------------------ the index

T0 = 1_767_225_600_000  # 2026-01-01T00:00:00Z
DAY = 24 * 3600 * 1000
GROUP = derive_id(b"warrants-python-test")


def _id(seed: str) -> Identity:
    import hashlib
    return Identity.from_seed(hashlib.sha256(seed.encode()).digest())


FOUNDER, OFFICER_ID, STEWARD_ID, MEMBER_ID, OTHER_ID = (_id(s) for s in ("f", "o", "s", "m", "x"))


def _book(signer=FOUNDER, version=1, now=T0, **kw):
    kw.setdefault("spaces", {"jobs": "guarded", "ledger": "closed", "chat": ("guarded", ["subject"])})
    kw.setdefault("roles", {"worker": ("Takes jobs", ["take jobs any", "write ledger"]),
                            "poster": ("Posts as a person", ["write chat stamp subject"])})
    return w.new_book(signer, GROUP, version, now, **kw)


def _agent(identity: Identity, name="python") -> str:
    return identity.agent(name)


def test_standing_roots_at_the_founder_and_a_revoked_signer_takes_its_grants_with_it():
    index = w.WarrantsIndex(GROUP, FOUNDER.peer_id)
    index.offer_book(_book(officers=[w.peer_subject(OFFICER_ID.peer_id)]), T0)
    officer = w.new_grant(FOUNDER, GROUP, w.peer_subject(OFFICER_ID.peer_id), ["officer"], T0)
    steward = w.new_grant(OFFICER_ID, GROUP, w.peer_subject(STEWARD_ID.peer_id), ["steward"], T0)
    worker = w.new_grant(STEWARD_ID, GROUP, w.peer_subject(MEMBER_ID.peer_id), ["worker"], T0)
    for g in (worker, steward, officer):  # any arrival order converges
        index.offer_grant(g, T0)
    assert index.standing(OFFICER_ID.peer_id, T0) == w.OFFICER
    assert index.standing(STEWARD_ID.peer_id, T0) == w.STEWARD
    assert index.roles(_agent(MEMBER_ID), T0) == {"member", "worker"}
    assert index.officers(T0) == [w.peer_subject(FOUNDER.peer_id), w.peer_subject(OFFICER_ID.peer_id)]
    assert index.judge(_agent(MEMBER_ID), w.TAKE, "jobs", None, False, {}, T0).permitted
    # the founder revokes the officer: its steward and the steward's grant lapse with it (D15)
    index.offer_grant(w.new_grant(FOUNDER, GROUP, w.peer_subject(OFFICER_ID.peer_id), [], T0 + 1, version=2), T0 + 1)
    assert index.standing(OFFICER_ID.peer_id, T0 + 1) == w.NONE
    assert index.standing(STEWARD_ID.peer_id, T0 + 1) == w.NONE
    refused = index.judge(_agent(MEMBER_ID), w.TAKE, "jobs", None, False, {}, T0 + 1)
    assert not refused.permitted and refused.reason == "standing"


def test_a_steward_cannot_demote_an_officer_d46():
    """D46 (outrank to replace): a steward's newer grant for the officer's subject, or for a subject the founder
    granted, never counts and is refused as ``outranked``; the officer keeps officer and its book keeps counting."""
    index = w.WarrantsIndex(GROUP, FOUNDER.peer_id)
    index.offer_book(_book(officers=[w.peer_subject(OFFICER_ID.peer_id)]), T0)
    index.offer_grant(w.new_grant(FOUNDER, GROUP, w.peer_subject(OFFICER_ID.peer_id), ["officer"], T0), T0)
    index.offer_grant(w.new_grant(OFFICER_ID, GROUP, w.peer_subject(STEWARD_ID.peer_id), ["steward"], T0), T0)
    index.offer_grant(w.new_grant(FOUNDER, GROUP, w.peer_subject(MEMBER_ID.peer_id), ["worker"], T0), T0)
    index.offer_book(_book(signer=OFFICER_ID, version=2, now=T0 + 1, officers=[w.peer_subject(OFFICER_ID.peer_id)]), T0 + 1)
    demote = w.new_grant(STEWARD_ID, GROUP, w.peer_subject(OFFICER_ID.peer_id), ["member"], T0 + 2, version=1 << 40)
    over = w.new_grant(STEWARD_ID, GROUP, w.peer_subject(MEMBER_ID.peer_id), [], T0 + 2, version=2)
    for g in (demote, over):
        v = index.judge_record(g, _agent(STEWARD_ID), T0 + 2)
        assert not v.counts and v.reason == "outranked" and not v.strikes
        index.offer_grant(g, T0 + 2)
    assert w.peer_subject(OFFICER_ID.peer_id) in index.officers(T0 + 2)
    assert index.standing(OFFICER_ID.peer_id, T0 + 2) == w.OFFICER
    assert index.grant(w.peer_subject(MEMBER_ID.peer_id), T0 + 2).roles == ("worker",)
    # an officer replaces the steward's grant, and a steward another steward's
    index.offer_grant(w.new_grant(STEWARD_ID, GROUP, w.peer_subject(OTHER_ID.peer_id), ["worker"], T0 + 3), T0 + 3)
    index.offer_grant(w.new_grant(OFFICER_ID, GROUP, w.peer_subject(OTHER_ID.peer_id), [], T0 + 4, version=2), T0 + 4)
    assert index.grant(w.peer_subject(OTHER_ID.peer_id), T0 + 4).roles == ()


def test_postures_kinds_stamps_and_observers():
    index = w.WarrantsIndex(GROUP, FOUNDER.peer_id)
    index.offer_book(_book(), T0)
    m = _agent(MEMBER_ID)
    assert index.judge(m, w.WRITE, "jobs", "Job#v1", True, {}, T0).permitted  # guarded: write own
    assert index.judge(m, w.TAKE, "jobs", "Job#v1", True, {}, T0).permitted  # take own
    others = index.judge(m, w.TAKE, "jobs", "Job#v1", False, {}, T0)
    assert not others.permitted and others.reason == "no-grant" and "role officer or worker" in others.explain
    closed = index.judge(m, w.WRITE, "ledger", None, True, {}, T0)
    assert not closed.permitted and "posture closed" in closed.explain
    assert not index.judge(m, w.WRITE, "jobs", w.BOOK_TYPE, True, {}, T0).permitted  # a reserved kind
    stamped = index.judge(m, w.WRITE, "chat", None, True, {"subject": "alice"}, T0)
    assert not stamped.permitted and stamped.reason == "stamp"
    index.offer_grant(w.new_grant(FOUNDER, GROUP, w.peer_subject(MEMBER_ID.peer_id), ["poster", "worker"], T0), T0)
    assert index.judge(m, w.WRITE, "chat", None, True, {"subject": "alice"}, T0).permitted
    assert index.judge(m, w.WRITE, "ledger", None, True, {}, T0).permitted
    assert index.judge(m, w.TAKE, "jobs", None, False, {}, T0).permitted
    index.offer_grant(w.new_grant(FOUNDER, GROUP, w.peer_subject(OTHER_ID.peer_id), ["observer"], T0), T0)
    x = _agent(OTHER_ID)
    assert index.judge(x, w.READ, "jobs", None, False, {}, T0).permitted
    assert not index.judge(x, w.WRITE, "jobs", None, True, {}, T0).permitted
    assert index.roles(x, T0) == {"observer"}
    # SPACE_READ and the op permissions through the authorizer
    assert not w.authorize(index, x, "SPACE_READ", "ledger", T0)
    assert w.authorize(index, x, "SPACE_READ", "jobs", T0)
    assert w.authorize(index, _agent(FOUNDER), "SPACE_READ", "ledger", T0)


def test_a_namespaced_kind_is_named_by_its_tail_and_the_judge_never_throws():
    """D36: a permission names an IRI schema name by a tail after '/'; refusals name it by its last tail."""
    finding = "https://example.org/console#Finding"
    chat = "https://example.org/agentspaces/a2ui/v1/ChatMessage"
    index = w.WarrantsIndex(GROUP, FOUNDER.peer_id)
    index.offer_book(_book(spaces={"findings": "closed", "lines": "closed"},
                           roles={"analyst": ("Writes findings", ["write findings/console#Finding own"]),
                                  "talker": ("Writes lines", ["write lines/ChatMessage", f"take lines/{chat} any"]),
                                  "old": ("Before D36", ["write lines/ChatMessage#v1"])}), T0)
    index.offer_grant(w.new_grant(FOUNDER, GROUP, w.peer_subject(MEMBER_ID.peer_id), ["analyst", "talker"], T0), T0)
    index.offer_grant(w.new_grant(FOUNDER, GROUP, w.peer_subject(OTHER_ID.peer_id), ["old"], T0), T0)
    m, x = _agent(MEMBER_ID), _agent(OTHER_ID)
    assert index.judge(m, w.WRITE, "findings", finding, True, {}, T0).permitted
    assert index.judge(m, w.WRITE, "lines", chat, True, {}, T0).permitted
    assert index.judge(m, w.TAKE, "lines", chat, False, {}, T0).permitted
    old = index.judge(x, w.WRITE, "lines", chat, True, {}, T0)
    assert not old.permitted and old.reason == "kind"
    assert old.explain.startswith("write lines/ChatMessage own needs role officer or talker")
    none = index.judge(x, w.WRITE, "findings", finding, True, {}, T0)
    assert not none.permitted and none.explain.startswith("write findings/console#Finding own needs role analyst or officer")
    assert index.judge(x, w.WRITE, "findings", "a.b,c", True, {}, T0).explain.startswith("write findings own needs")
    assert index.judge(x, w.WRITE, "findings", "https://example.org/app/", True, {}, T0).explain.startswith(
        "write findings/https://example.org/app/ own needs")
    assert w.Permission.parse(f"write findings/{finding}").kind == finding


def test_closed_until_the_book_arrives_then_judged_again():
    index = w.WarrantsIndex(GROUP, FOUNDER.peer_id)
    moved = []
    index.on_change(lambda: moved.append(True))
    early = index.judge(_agent(MEMBER_ID), w.WRITE, "jobs", None, True, {}, T0)
    assert not early.permitted and early.reason == "no-book" and "(D27)" in early.explain
    assert index.judge(_agent(FOUNDER), w.WRITE, "jobs", None, True, {}, T0).permitted
    assert not w.Admission(index).admits_read(_agent(MEMBER_ID), "jobs", T0)
    # D28: the warrants space keeps its own rule before the book
    steward = w.new_grant(FOUNDER, GROUP, w.peer_subject(STEWARD_ID.peer_id), ["steward"], T0)
    assert index.judge_record(steward, _agent(FOUNDER), T0).counts
    index.offer_book(_book(), T0)
    assert moved and index.judge(_agent(MEMBER_ID), w.WRITE, "jobs", None, True, {}, T0).permitted
    still = index.judge(_agent(MEMBER_ID), w.WRITE, "ledger", None, True, {}, T0)
    assert still.reason == "no-grant"


def test_a_grant_counts_from_not_before_less_drift_until_not_after_exactly():
    index = w.WarrantsIndex(GROUP, FOUNDER.peer_id)
    index.offer_book(_book(), T0)
    g = w.new_grant(FOUNDER, GROUP, w.peer_subject(MEMBER_ID.peer_id), ["worker"], T0 + DAY, lifetime_ms=DAY)
    index.offer_grant(g, T0)
    m = _agent(MEMBER_ID)
    assert not index.judge(m, w.TAKE, "jobs", None, False, {}, T0 + DAY - w.MAX_DRIFT_MILLIS - 1).permitted
    assert index.judge(m, w.TAKE, "jobs", None, False, {}, T0 + DAY - w.MAX_DRIFT_MILLIS).permitted
    assert index.judge(m, w.TAKE, "jobs", None, False, {}, T0 + 2 * DAY - 1).permitted
    late = index.judge(m, w.TAKE, "jobs", None, False, {}, T0 + 2 * DAY)
    assert not late.permitted and late.reason == "expired"


def test_a_steward_signs_no_officer_grant_and_no_sensitive_book():
    index = w.WarrantsIndex(GROUP, FOUNDER.peer_id)
    index.offer_book(_book(), T0)
    index.offer_grant(w.new_grant(FOUNDER, GROUP, w.peer_subject(STEWARD_ID.peer_id), ["steward"], T0), T0)
    s = _agent(STEWARD_ID)
    officer = w.new_grant(STEWARD_ID, GROUP, w.peer_subject(MEMBER_ID.peer_id), ["officer"], T0)
    assert index.judge_record(officer, s, T0).reason == "officer"
    assert index.judge_record(w.new_grant(STEWARD_ID, GROUP, w.peer_subject(STEWARD_ID.peer_id), ["steward"], T0),
                              s, T0).reason == "self"
    sensitive = _book(STEWARD_ID, version=2)  # poster stamps subject
    assert index.judge_record(sensitive, s, T0).reason == "sensitive"
    plain = _book(STEWARD_ID, version=2, roles={"worker": ("Takes jobs", ["take jobs any"])})
    assert index.judge_record(plain, s, T0).counts
    forged = w.new_grant(STEWARD_ID, GROUP, w.peer_subject(MEMBER_ID.peer_id), ["worker"], T0)
    verdict = index.judge_record(forged, _agent(MEMBER_ID), T0)  # carried by a peer other than its signer
    assert not verdict.counts and verdict.strikes and verdict.reason == "forged"


def _credential(signer: Identity, invite: Identity, candidate: str, not_after: int) -> str:
    delegation = social.delegate(signer, GROUP, invite.public_raw, not_after, "test")
    return social.issue_delegated(delegation, invite, candidate)


def test_a_delegation_proves_its_subject_until_its_expiry_and_only_while_its_signer_is_trusted():
    index = w.WarrantsIndex(GROUP, FOUNDER.peer_id)
    index.offer_book(_book(), T0)
    invite = _id("invite")
    credential = _credential(FOUNDER, invite, MEMBER_ID.peer_id, T0 + DAY)
    proof = w.proven_delegation(credential, MEMBER_ID.peer_id, GROUP, FOUNDER.peer_id)
    assert proof is not None and proof.signer_key_hex is None
    assert w.proven_delegation(credential, OTHER_ID.peer_id, GROUP, FOUNDER.peer_id) is None  # not its candidate
    index.offer_grant(w.new_grant(FOUNDER, GROUP, proof.subject, ["worker"], T0, lifetime_ms=7 * DAY), T0)
    index.prove_delegations(MEMBER_ID.peer_id, [proof], T0)
    m = _agent(MEMBER_ID)
    assert index.judge(m, w.TAKE, "jobs", None, False, {}, T0 + DAY - 1).permitted
    expired = index.judge(m, w.TAKE, "jobs", None, False, {}, T0 + DAY)
    assert not expired.permitted and expired.reason == "expired" and "delegation" in expired.explain
    # D25: a delegation another key signed counts only while the book lists the key
    k2 = _id("k2")
    other = w.proven_delegation(_credential(k2, invite, OTHER_ID.peer_id, T0 + DAY), OTHER_ID.peer_id, GROUP,
                                FOUNDER.peer_id)
    assert other.signer_key_hex == k2.public_raw.hex()
    index.offer_grant(w.new_grant(FOUNDER, GROUP, other.subject, ["worker"], T0, lifetime_ms=7 * DAY), T0)
    index.prove_delegations(OTHER_ID.peer_id, [other], T0)
    x = _agent(OTHER_ID)
    untrusted = index.judge(x, w.TAKE, "jobs", None, False, {}, T0)
    assert not untrusted.permitted and untrusted.reason == "standing" and "delegationKeys" in untrusted.explain
    index.offer_book(_book(version=2, delegation_keys=[k2.public_raw.hex()]), T0)
    assert index.judge(x, w.TAKE, "jobs", None, False, {}, T0).permitted
    index.offer_book(_book(version=3), T0)  # a newer book that drops the key ends its delegations
    assert not index.judge(x, w.TAKE, "jobs", None, False, {}, T0).permitted


# ------------------------------------------------------------------ a warranted group of Python peers

def test_a_person_grant_is_looked_up_only_and_never_gives_an_agent_a_right():
    """Java's WarrantsIndexTest.aPersonGrantIsLookedUpOnlyAndNeverGivesAnAgentARight: ``person_roles`` answers the
    live counted grant's roles the counted book defines with no permission; no agent, peer or delegation is judged
    under the subject (no write, take, read, standing or officer)."""
    ana = w.person_subject("https://idp.example.org", "ana")
    index = w.WarrantsIndex(GROUP, FOUNDER.peer_id)
    granted = w.new_grant(FOUNDER, GROUP, ana, ["analyst", "worker"], T0, lifetime_ms=10 * DAY)
    index.offer_grant(granted, T0)
    assert index.person_roles(ana, T0) == set(), "empty with no book"
    index.offer_book(_book(roles={"analyst": ("Acknowledges", []),
                                  "worker": ("Takes jobs", ["take jobs any", "write ledger"])}), T0)
    assert index.person_roles(ana, T0) == {"analyst"}, "a role that carries a permission never counts for a person"
    assert index.person_roles(w.person_subject("https://idp.example.org", "bo"), T0) == set()
    with pytest.raises(ValueError):
        index.person_roles(w.peer_subject(MEMBER_ID.peer_id), T0)
    assert index.held_until(ana) == granted.not_after_ms and index.held_until("person:" + "0" * 64) is None
    for who in (FOUNDER, MEMBER_ID, OTHER_ID):
        agent = _agent(who)
        assert ana not in index.subjects_of(agent, T0)
        if who is not FOUNDER:
            assert index.roles(agent, T0) == {"member"}
            assert not index.is_officer(agent, T0)
            assert not index.judge(agent, w.WRITE, "ledger", None, True, None, T0).permitted
            assert not index.judge(agent, w.TAKE, "jobs", None, False, None, T0).permitted
            assert not index.judge(agent, w.READ, "ledger", None, False, None, T0).permitted
            assert index.standing(who.peer_id, T0) == w.NONE
    assert index.person_roles(ana, T0 + 10 * DAY) == set(), "expired"
    index.offer_grant(w.new_grant(FOUNDER, GROUP, ana, [], T0 + DAY, version=2), T0 + DAY)
    assert index.person_roles(ana, T0 + DAY) == set(), "revoked"


class _Peer(NetPeer):
    """A fleet peer with a chosen identity."""

    def __init__(self, network, identity, clock, founder):
        super().__init__(network, GROUP, clock=clock, founder=founder)
        del network.peers[self.identity.peer_id]
        self.identity = identity
        network.add(self)


def _fleet(*identities, warranted=True):
    network, clock = Network(), Clock(T0)
    peers = [_Peer(network, i, clock, FOUNDER.peer_id) for i in identities]
    if warranted:
        for p in peers:
            p.enable_warrants()
    for p in peers:
        p.introduce()
    return network, clock, peers


def _held(peer, entry_id) -> bool:
    return entry_id in peer.states


def test_a_legacy_group_advertises_and_judges_nothing_new():
    _, _, (f, m) = _fleet(FOUNDER, MEMBER_ID, warranted=False)
    assert w.AUTHZ_HINT not in f.wire_hints and w.ROLES_HINT not in f.resource_hints
    entry = m.write_entry("ledger", "Note#v1", {"text": "anything"})
    assert _held(f, entry)
    assert (f.members[m.identity.peer_id].get("resourceHints") or {}).get(w.AUTHZ_HINT) is None


def test_a_forbidden_write_is_refused_locally_and_by_every_replica():
    network, clock, (f, m, x) = _fleet(FOUNDER, MEMBER_ID, OTHER_ID)
    assert (f.members[m.identity.peer_id]["resourceHints"]).get(w.AUTHZ_HINT) == w.AUTHZ_HINT_VALUE
    # D27: before the book a member's write fails at once
    with pytest.raises(w.SpaceAdmissionError, match="no counted role book"):
        m.write_entry("jobs", "Job#v1", {"n": 1})
    book = f.warrants.write_book(spaces={"jobs": "guarded", "ledger": "closed"},
                                 roles={"worker": ("Takes jobs", ["take jobs any"])})
    for p in (f, m, x):
        assert p.warrants.book() == book
    job = m.write_entry("jobs", "Job#v1", {"n": 1})
    assert _held(f, job) and _held(x, job)
    with pytest.raises(w.SpaceAdmissionError, match="posture closed"):
        m.write_entry("ledger", "Note#v1", {"text": "forged"})
    with pytest.raises(w.SpaceAdmissionError):
        m.take_entry("ledger", "Note#v1", timeout_seconds=0.01)
    # a spoiler that bypasses its own check: every honest replica drops all of its writes, without a strike
    bypassed = []
    m.warrants, saved = None, m.warrants
    for n in range(20):
        bypassed.append(m.write_entry("ledger", "Note#v1", {"text": f"forged {n}"}))
    m.warrants = saved
    assert not any(_held(f, e) or _held(x, e) for e in bypassed)
    assert all(_held(m, e) for e in bypassed)  # the spoiler's own replica holds them
    assert f.warrants.index.refusals.count("ledger", "write", "no-grant") == 20
    # an inbound claim on another's job is refused without a grant, and counts with one
    claim = wire.signed_claim(wire.take_claim(job, m.states[job]["record"]["spaceId"], 1,
                                              f"{T0}:0:{_agent(OTHER_ID)}", _agent(OTHER_ID), 0.0, T0 + 60_000),
                              OTHER_ID)
    f._fold_claim(job, claim)
    assert f._claim_of(job) is None
    f.warrants.grant(w.peer_subject(OTHER_ID.peer_id), ["worker"])
    assert f._claim_of(job) is not None, "the refused claim is judged again when the grant counts"
    assert x.warrants.permits(w.TAKE, "jobs") and "worker" in x.warrants.roles()


def test_a_replica_without_the_book_holds_nothing_until_it_arrives():
    network, clock, (f, m) = _fleet(FOUNDER, MEMBER_ID)
    f.warrants.write_book(spaces={"jobs": "guarded"})
    job = m.write_entry("jobs", "Job#v1", {"n": 1})
    book_state = next(d for d in f.states.values() if d["record"]["type"] == w.BOOK_TYPE)
    late = _Peer(network, _id("late"), clock, FOUNDER.peer_id)
    late.enable_warrants()
    late.warrants.learn("jobs")  # a space this replica follows is judged under its name
    late._fold(m.states[job])  # the member's write reaches the late replica before the book
    assert not _held(late, job)
    assert late.warrants.index.refusals.count("jobs", "write", "no-book") == 1
    late._fold(book_state)
    assert _held(late, job), "judged again once the book counts (D27)"
    assert late.warrants.refused_judged_again >= 1


def test_a_hinted_grant_and_a_proven_delegation_count_at_every_replica():
    invite = _id("invite-2")
    credential = _credential(FOUNDER, invite, MEMBER_ID.peer_id, T0 + DAY)
    subject = w.proven_delegation(credential, MEMBER_ID.peer_id, GROUP, FOUNDER.peer_id).subject
    hinted = w.new_grant(FOUNDER, GROUP, subject, ["worker"], T0)
    network, clock = Network(), Clock(T0)
    f = _Peer(network, FOUNDER, clock, FOUNDER.peer_id)
    m = _Peer(network, MEMBER_ID, clock, FOUNDER.peer_id)
    m.resource_hints[social.HINT_KEY] = credential
    f.enable_warrants()
    m.enable_warrants(grant=w.hint([hinted]))
    assert m.resource_hints[w.ROLES_HINT] == w.hint([hinted])
    f.introduce()
    m.introduce()
    f.warrants.write_book(spaces={"jobs": "guarded"}, roles={"worker": ("Takes jobs", ["take jobs any"])})
    assert f.warrants.index.roles(_agent(MEMBER_ID), T0) == {"member", "worker"}
    assert m.warrants.roles() == {"member", "worker"}
    clock.advance(DAY)  # the delegation expires: the hinted grant names a subject the member no longer proves
    assert f.warrants.index.roles(_agent(MEMBER_ID), T0 + DAY) == {"member"}


def _claim(holder: Identity, entry_id: str, space_id: str, stamp: int = T0) -> dict:
    return wire.signed_claim(wire.take_claim(entry_id, space_id, 1, f"{stamp}:0:{_agent(holder)}", _agent(holder),
                                             0.0, stamp + 60_000), holder)


def test_a_take_heard_before_its_entry_waits_and_is_judged_by_the_entrys_writer_d50():
    """D50: a replica that hears a take before the entry it takes (after a partition, a batch's claims fold before
    its states) does not judge it yet: the claim waits, acknowledged, and is judged by the entry's real writer once
    the record arrives. The owner's take of its own entry lands; a stranger's take of the same entry is still
    refused and counted (this client keeps no strikes). A completion heard after its claim lands too."""
    network, clock, (f, m, x) = _fleet(FOUNDER, MEMBER_ID, OTHER_ID)
    f.warrants.write_book(spaces={"jobs": "guarded"})
    book_state = next(d for d in f.states.values() if d["record"]["type"] == w.BOOK_TYPE)
    job = m.write_entry("jobs", "Job#v1", {"n": 1})
    space_id = m.states[job]["record"]["spaceId"]
    owners, strangers = _claim(MEMBER_ID, job, space_id), _claim(OTHER_ID, job, space_id)

    late = _Peer(network, _id("d50-late"), clock, FOUNDER.peer_id)
    late.enable_warrants()
    late.warrants.learn("jobs")
    late._fold(book_state)
    assert late.warrants.book() is not None
    late._fold_claim(job, strangers)
    late._fold_claim(job, owners)
    assert not _held(late, job) and late._claim_of(job) is None
    assert late.warrants.claims_held_pending == 2 and late.warrants.claims_pending == 1
    owner_line = f"c:{job}={digests.claim_hash(owners['claim'])}"
    stranger_line = f"c:{job}={digests.claim_hash(strangers['claim'])}"
    assert {owner_line, stranger_line} <= set(late._acks[space_id]), "acknowledged while they wait"
    assert late.warrants.index.refusals.counts() == {}, "not judged while the entry is unknown"

    late._fold(m.states[job])  # the entry arrives
    assert _held(late, job)
    assert late._claim_of(job)["holder"] == _agent(MEMBER_ID), "the owner's own take lands"
    assert late.warrants.claims_judged_late == 2 and late.warrants.claims_pending == 0
    assert late.warrants.index.refusals.count("jobs", "take", "no-grant") == 1, "the stranger's take is refused"
    assert owner_line not in late._acks[space_id] and stranger_line in late._acks[space_id]

    # a completion: the owner takes and completes its own entry; a replica hears the claim before the completed state
    job2 = m.write_entry("jobs", "Job#v1", {"n": 2})
    assert m.take_entry("jobs", "Job#v1", lease_millis=3_600_000, settle_seconds=0.0, timeout_seconds=1.0,
                        matches=lambda d, t: d["n"] == 2) == job2
    m.complete_entry("jobs", job2)
    assert m.states[job2].get("completed")
    later = _Peer(network, _id("d50-later"), clock, FOUNDER.peer_id)
    later.enable_warrants()
    later.warrants.learn("jobs")
    later._fold(book_state)
    later._fold_claim(job2, m.claims[job2])
    assert not _held(later, job2)
    later._fold(m.states[job2])
    assert _held(later, job2) and later.states[job2].get("completed"), "the completion authenticates once judged"
    assert later._claim_of(job2)["holder"] == _agent(MEMBER_ID)
    assert later.warrants.index.refusals.counts() == {}


# ------------------------------------------------------------------ D65: an act's own time

def test_an_ended_grant_counts_for_acts_stamped_while_it_was_live_and_a_revocation_for_none_d65():
    """D65 at the judge: a grant ended (written again with notAfter now) still counts for an act stamped before the
    end, not for one stamped after it nor one judged as it happens; a revocation counts for no act, whenever stamped;
    an act time at or after the judge's clock counts for nothing more than the judge's clock does."""
    index = w.WarrantsIndex(GROUP, FOUNDER.peer_id)
    index.offer_book(_book(), T0)
    m, x = _agent(MEMBER_ID), _agent(OTHER_ID)
    person = {"subject": "person:ana"}
    for who in (MEMBER_ID, OTHER_ID):
        index.offer_grant(w.new_grant(FOUNDER, GROUP, w.peer_subject(who.peer_id), ["poster"], T0), T0)
    before = T0 + 60_000
    assert index.judge(m, w.WRITE, "chat", None, True, person, before).permitted
    ended_at = T0 + 120_000
    current = index.grant(w.peer_subject(MEMBER_ID.peer_id), ended_at)
    ended = w.RoleGrant(GROUP, current.subject, current.roles, 1, current.version + 1, f"{ended_at}:0:{FOUNDER.peer_id}",
                        w.instant_text(ended_at - w.MAX_GRANT_LIFETIME_MILLIS), w.instant_text(ended_at),
                        FOUNDER.peer_id, FOUNDER.public_raw).signed(FOUNDER)
    index.offer_grant(ended, ended_at)
    index.offer_grant(w.new_grant(FOUNDER, GROUP, w.peer_subject(OTHER_ID.peer_id), [], ended_at, version=2), ended_at)
    now = ended_at + 60_000
    assert index.grant(w.peer_subject(MEMBER_ID.peer_id), now) == ended
    assert index.judge(m, w.WRITE, "chat", None, True, person, now, before).permitted, "an act stamped before the end"
    assert not index.judge(m, w.WRITE, "chat", None, True, person, now, ended_at + 1).permitted, "stamped after"
    refused = index.judge(m, w.WRITE, "chat", None, True, person, now)
    assert not refused.permitted and refused.reason == "stamp", "an act judged now"
    assert not index.judge(m, w.WRITE, "chat", None, True, person, now, now).permitted, "an act time is before now"
    assert not index.judge(x, w.WRITE, "chat", None, True, person, now, before).permitted, "a revocation, for no act"
    assert index.roles(m, now) == {"member"}


def test_a_late_replica_merges_what_an_ended_writer_did_while_it_held_the_role_and_nothing_revoked_d65():
    """D65 (Java's WarrantedSpaceTest.anEndedGrantStillCountsForWhatItsHolderDidWhileItHeldTheRoleAndARevocationForNothing):
    a door writes a stamped person line and claims a job, then the founder ends its grant; a second door does the same
    and is revoked. A replica that joins only afterwards, and so judges both lines and both claims late, merges the
    ended door's line and claim, written while it held the role, and refuses the revoked door's. The ended door's own
    replica refuses its write after the end."""
    ended_id, revoked_id = _id("d65-ended"), _id("d65-revoked")
    network, clock, (f, e, r) = _fleet(FOUNDER, ended_id, revoked_id)
    f.warrants.write_book(spaces={"chat": ("guarded", ["subject"]), "jobs": "guarded"},
                          roles={"scribe": ("Writes person lines and takes jobs",
                                            ["write chat own stamp subject", "take jobs any"])})
    for who in (ended_id, revoked_id):
        f.warrants.grant(w.peer_subject(who.peer_id), ["scribe"])
    assert all("scribe" in p.warrants.roles() for p in (e, r)), "the book and both grants reach the doors"

    line_e = e.write_entry("chat", "Line#v1", {"text": "before the end"}, tags={"subject": "person:ana"})
    line_r = r.write_entry("chat", "Line#v1", {"text": "before the revocation"}, tags={"subject": "person:bo"})
    job_e = f.write_entry("jobs", "Job#v1", {"n": 1})
    job_r = f.write_entry("jobs", "Job#v1", {"n": 2})
    jobs_space = f.states[job_e]["record"]["spaceId"]

    def claim(holder, entry_id):
        stamp = clock.millis
        return wire.signed_claim(wire.take_claim(entry_id, jobs_space, 1, f"{stamp}:0:{_agent(holder)}",
                                                 _agent(holder), 0.0, stamp + 3_600_000), holder)

    claim_e, claim_r = claim(ended_id, job_e), claim(revoked_id, job_r)
    assert all(_held(f, x) for x in (line_e, line_r)), "the founder merges both lines while their writers hold the role"
    before = clock.millis

    clock.advance(60_000)
    ended_at = clock.millis
    ending = f.warrants.end(w.peer_subject(ended_id.peer_id))
    assert ending is not None and ending.roles == ("scribe",) and ending.not_after_ms == ended_at
    f.warrants.revoke(w.peer_subject(revoked_id.peer_id))
    assert f.warrants.end(w.peer_subject(revoked_id.peer_id)) is None, "a revocation has nothing to end"
    assert "scribe" not in e.warrants.roles() and "scribe" not in r.warrants.roles()
    clock.advance(60_000)
    with pytest.raises(w.SpaceAdmissionError):
        e.write_entry("chat", "Line#v1", {"text": "after the end"}, tags={"subject": "person:ana"})

    late = _Peer(network, _id("d65-late"), clock, FOUNDER.peer_id)
    late.enable_warrants()
    late.warrants.learn("chat")
    late.warrants.learn("jobs")
    for d in [d for d in f.states.values() if d["record"]["type"] in (w.BOOK_TYPE, w.GRANT_TYPE)]:
        late._fold(d)
    assert late.warrants.index.grant(w.peer_subject(ended_id.peer_id), clock.millis) == ending
    for d in (e.states[line_e], r.states[line_r], f.states[job_e], f.states[job_r]):
        late._fold(d)
    late._fold_claim(job_e, claim_e)
    late._fold_claim(job_r, claim_r)
    assert _held(late, line_e), "the ended door's line, written while it held the role"
    assert not _held(late, line_r), "not the revoked door's"
    assert late.warrants.index.refusals.count("chat", "write", "stamp") == 1
    assert (late._claim_of(job_e) or {}).get("holder") == _agent(ended_id), "the ended door's claim, made while live"
    assert late._claim_of(job_r) is None, "not the revoked door's"
    assert late.warrants.index.refusals.count("jobs", "take", "no-grant") == 1

    index, now, person = late.warrants.index, clock.millis, {"subject": "person:ana"}
    assert index.judge(_agent(ended_id), w.WRITE, "chat", None, True, person, now, before).permitted
    assert not index.judge(_agent(ended_id), w.WRITE, "chat", None, True, person, now, ended_at + 1).permitted
    assert not index.judge(_agent(ended_id), w.WRITE, "chat", None, True, person, now).permitted
    assert not index.judge(_agent(revoked_id), w.WRITE, "chat", None, True, person, now, before).permitted


def test_a_person_grant_is_written_renewed_and_looked_up_but_never_hinted():
    """Java's WarrantedSpaceTest.aPersonGrantIsWrittenRenewedAndLookedUpButNeverHinted: the signer writes a person
    grant of a role with no permission, every replica looks it up, the signer refuses a permission-bearing role, and
    a person grant handed to a peer never rides its ``aspace:roles`` hint."""
    ana = w.person_subject("https://idp.example.org", "ana")
    network, clock, (f, m) = _fleet(FOUNDER, MEMBER_ID)
    f.warrants.write_book(spaces={"jobs": "guarded"},
                          roles={"analyst": ("Acknowledges", []), "worker": ("Takes jobs", ["take jobs any"])})
    g = f.warrants.grant(ana, ["analyst"])
    assert m.warrants.index.person_roles(ana, clock.millis) == {"analyst"}
    with pytest.raises(ValueError, match="permission"):
        f.warrants.grant(ana, ["worker"])
    assert m.warrants.index.grant(ana, clock.millis) == g
    renewed = f.warrants.grant(ana, ["analyst"])
    assert renewed.version == g.version + 1 and m.warrants.index.person_roles(ana, clock.millis) == {"analyst"}
    worker = w.new_grant(FOUNDER, GROUP, w.peer_subject(OTHER_ID.peer_id), ["worker"], T0)
    person = w.new_grant(FOUNDER, GROUP, ana, ["analyst"], T0)
    late = _Peer(network, OTHER_ID, clock, FOUNDER.peer_id)
    late.enable_warrants(grants=[person, worker])
    assert w.read_hint(late.resource_hints[w.ROLES_HINT]) == [worker], "the person grant never rides the hint"
    late.introduce()
    assert all(not g.subject.startswith(w.PERSON_PREFIX)
               for g in w.read_hint(late.resource_hints[w.ROLES_HINT]))


def test_a_revocation_is_kept_until_the_revoked_grant_would_have_expired():
    """Task 3fd3cc49 (Java's WarrantedSpaceTest.aRevocationIsKeptUntilTheRevokedGrantWouldHaveExpired): a revocation's
    notAfter and its entry's lease reach the latest notAfter held for the subject, so a fresh replica at day 29 finds
    the revocation beside the 30-day grant it revokes, and at day 31 both have lapsed."""
    from agentspaces.peer import lease_of
    ana = w.person_subject("https://idp.example.org", "ana")
    network, clock, (f, m) = _fleet(FOUNDER, MEMBER_ID)
    f.warrants.write_book(spaces={"jobs": "guarded"}, roles={"analyst": ("Acknowledges", [])})
    subjects = (ana, w.peer_subject(OTHER_ID.peer_id))
    grants = [f.warrants.grant(s, ["analyst"], w.MAX_GRANT_LIFETIME_MILLIS) for s in subjects]
    clock.advance(60_000)
    revocations = [f.warrants.revoke(s) for s in subjects]
    for g, r in zip(grants, revocations):
        assert r.revokes and r.not_after_ms >= g.not_after_ms, "it lives as long as the grant it revokes"
        assert r.not_after_ms - r.not_before_ms <= w.MAX_GRANT_LIFETIME_MILLIS
    short = w.peer_subject(_id("short").peer_id)
    f.warrants.grant(short, ["analyst"], DAY)
    assert f.warrants.revoke(short).not_after_ms - clock.millis == w.DEFAULT_GRANT_LIFETIME_MILLIS, "at least 7 days"

    def fresh(at_ms):
        clock.millis = at_ms
        replica = w.WarrantsIndex(GROUP, FOUNDER.peer_id)
        for d in f.states.values():
            record = d["record"]
            if record["type"] in (w.BOOK_TYPE, w.GRANT_TYPE) and int(lease_of(d).get("expiresAtMillis", 0)) > at_ms:
                value = f.warrants._record_value(d)
                (replica.offer_book if record["type"] == w.BOOK_TYPE else replica.offer_grant)(value, at_ms)
        return replica

    day29 = fresh(T0 + 29 * DAY)
    for s in subjects:
        assert day29.grant(s, clock.millis).revokes, "day 29: the fresh replica counts the revocation"
    assert day29.person_roles(ana, clock.millis) == set()
    day31 = fresh(T0 + 31 * DAY)
    for s in subjects:
        assert day31.grant(s, clock.millis) is None, "day 31: both lapsed"


# ------------------------------------------------------------------ SPEC §7.4 rule two under the warrants

def _store_race(seed: str, revoke: bool, completed_first: bool):
    """SPEC §7.4 rule two (the store race) in a warranted group, as Java's ``ReplicatedSpace.noteOutbidCompletion``
    judges it: the reader's claim on the founder's job keeps the entry over the rival's, stamped later at the same
    epoch and admitted when it merged (both hold ``worker``); the rival never heard of the reader's claim and
    completed. The reader hears the displaced claim, then (when ``revoke``) the founder's revocation of the rival, a
    minute on, then the rival's completion in a frame of its own. When ``completed_first`` the reader already did
    the work. Its own reader and rival: an HLC is per node and process-wide. Returns the reader, the job, the
    completion, and the take refusals the reader counted for that completion."""
    reader_id, rival_id = _id(f"{seed}-r"), _id(f"{seed}-x")
    network, clock, (f, r) = _fleet(FOUNDER, reader_id)
    f.warrants.write_book(spaces={"jobs": "guarded"}, roles={"worker": ("Takes jobs", ["take jobs any"])})
    for who in (reader_id, rival_id):
        f.warrants.grant(w.peer_subject(who.peer_id), ["worker"])
    job = f.write_entry("jobs", "Job#v1", {"n": 1})
    space_id = f.states[job]["record"]["spaceId"]

    def take(identity: Identity, at: int) -> dict:
        return wire.signed_claim(wire.take_claim(job, space_id, 1, f"{at}:0:{_agent(identity)}", _agent(identity),
                                                 0.0, at + 3_600_000), identity)

    r._fold_claim(job, take(reader_id, T0 + 1))
    displaced = take(rival_id, T0 + 2)
    r._fold_claim(job, displaced)  # stamped later: the reader's claim displaces it
    assert r._claim_of(job)["holder"] == _agent(reader_id)
    assert displaced in r._displaced_claims[job], "admitted when it merged, and displaced"
    completion = wire.sign_state({**f.states[job], "completed": True}, rival_id, None, T0 + 3)
    if completed_first:
        r.complete_entry("jobs", job, holder=_agent(reader_id), epoch=1)
    if revoke:
        clock.advance(60_000)
        f.warrants.revoke(w.peer_subject(rival_id.peer_id))
        assert r.warrants.index.grant(w.peer_subject(rival_id.peer_id), clock.millis).revokes
    before = _take_refusals(r)
    r._fold(completion)
    return r, job, completion, _take_refusals(r) - before


def _take_refusals(peer) -> int:
    """The refusals of a take in ``jobs`` a peer counted, for any reason."""
    return sum(n for key, n in peer.warrants.index.refusals.counts().items() if key.startswith("jobs|take|"))


def test_rule_two_under_the_warrants_an_unadmitted_displaced_holders_completion_is_neither_noted_nor_counted():
    """Revoked after its claim merged (an unadmitted claim is refused at fold and never becomes displaced): the
    rival's completion is judged a TAKE at its claim's own stamp (D65), refused and counted, and neither noted for
    the reader's take nor counted as a duplicate once the reader did the work."""
    r, job, completion, refused = _store_race("outbid-unadmitted", revoke=True, completed_first=False)
    assert not r.knows_displaced_completion(job), "a revoked holder's completion is no evidence"
    assert refused == 1, "the holder's take of the entry is refused, at its claim's stamp, and counted"
    assert not r.states[job].get("completed"), "the completion itself stays dropped"
    assert r.complete_entry("jobs", job, holder=r.identity.agent("python"), epoch=1) is False, "the reader does the work"
    assert r.displaced_acknowledged == 0 and r.states[job].get("completed")
    r._fold(completion)  # heard again after the reader completed: still no duplicate
    assert r.duplicate_completions == 0
    assert _take_refusals(r) == 2

    done, _, _, refused = _store_race("outbid-unadmitted-done", revoke=True, completed_first=True)
    assert done.duplicate_completions == 0, "nor counted as a duplicate of the reader's own completion"
    assert refused == 1


def test_rule_two_under_the_warrants_an_admitted_displaced_holders_completion_is_noted_and_acknowledged():
    r, job, _, refused = _store_race("outbid-admitted", revoke=False, completed_first=False)
    assert not r.states[job].get("completed"), "the displaced completion itself stays dropped"
    assert r.knows_displaced_completion(job), "the admitted rival's completion is noted"
    assert refused == 0
    assert r.complete_entry("jobs", job, holder=r.identity.agent("python"), epoch=1) is True, "an acknowledgement"
    assert r.displaced_acknowledged == 1 and r.states[job].get("completed")

    done, _, _, refused = _store_race("outbid-admitted-done", revoke=False, completed_first=True)
    assert done.duplicate_completions == 1, "the reader did the work too: counted once as a duplicate"
    assert refused == 0
