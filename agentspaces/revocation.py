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

"""Revocations in Python (SPEC §5.6, v0.1.13): the ``revocations`` stream's
peer revocations and the ``credential-revocations`` stream's revocations of
agents, agent keys, X.509 leaves, and join credentials, verified exactly as a
Java member verifies them except for the CA-rooted path, which this client
does not carry (a CA-rooted record is ignored, never trusted). A registry
keeps one record per target, chosen by the same total order as Java's:
authority (founder, then the agent's own peer), then the newer ``issued``,
then the larger SHA-256 of the signed bytes."""

import hashlib

from . import records
from .identity import Identity, derive_id, parse_instant_millis

PEER_STREAM = "revocations"
CREDENTIAL_STREAM = "credential-revocations"
STREAMS = (PEER_STREAM, CREDENTIAL_STREAM)
# The advertisement record each stream carries.
_AD_RECORDS = {PEER_STREAM: "RevocationAdvertisement", CREDENTIAL_STREAM: "CredentialRevocation"}

KEY_COMPROMISE = "key-compromise"
REASONS = (KEY_COMPROMISE, "retired", "superseded", "privilege-withdrawn", "unspecified")
KINDS = ("AGENT", "AGENT_KEY", "X509_LEAF", "JOIN_CREDENTIAL")

FOUNDER, OWN_PEER = 3, 1
MAX_ISSUED_SKEW_MILLIS = 10 * 60 * 1000
MAX_RETAINED = 4096


def canonical_target(target: dict) -> str:
    """CredentialRevocation.Target.canonical: the target's text within its kind."""
    kind = target.get("kind")
    if kind == "AGENT":
        return target["agent"]
    if kind == "AGENT_KEY":
        return target["agent"] + "#" + bytes(target["keyFingerprint"]).hex()
    if kind == "X509_LEAF":
        return bytes(target["certificateFingerprint"]).hex()
    return bytes(target["credentialHash"]).hex()


def revocation_id(group: str, target: dict) -> str:
    """CredentialRevocation.idFor: aspace://<group>/revocation/<kind>/<canonical>."""
    return f"aspace://{group}/revocation/{target['kind'].lower()}/{canonical_target(target)}"


def _valid_target(target) -> bool:
    if not isinstance(target, dict) or target.get("kind") not in KINDS:
        return False
    def sized(key):
        value = target.get(key)
        return isinstance(value, (bytes, bytearray)) and len(value) == 32
    kind = target["kind"]
    if kind == "AGENT":
        return isinstance(target.get("agent"), str)
    if kind == "AGENT_KEY":
        return isinstance(target.get("agent"), str) and sized("keyFingerprint")
    if kind == "X509_LEAF":
        return sized("certificateFingerprint")
    return sized("credentialHash")


class Registry:
    """One group's accepted revocations as a client holds and applies them."""

    def __init__(self, founder, group=None):
        self._founder = founder  # callable returning the founder's PeerID, or None
        self._group = group      # callable returning the group id, or None (any)
        self.peers = {}          # revoked PeerID -> (rank, issued, hash, ad)
        self.credentials = {}    # "kind:canonical" -> (rank, issued, hash, ad)

    # ----------------------------------------------------------- acceptance

    def accept(self, stream: str, payload, now_ms: int) -> bool:
        """Verifies and accepts one rumor payload (a CBOR SignedRevocation)."""
        signed = records.load_canonical(payload)
        return signed is not None and self.accept_signed(stream, signed, now_ms)

    def accept_delta(self, stream: str, delta, now_ms: int) -> None:
        """Verifies and accepts each SignedRevocation of an anti-entropy delta (Java's
        ``SignedRevocation[]``); a delta outside the wire encoding accepts nothing (HLC round
        six, 2026-11-08, owner ruling F3)."""
        signed_list = records.load_canonical(delta)
        for signed in signed_list if isinstance(signed_list, list) else []:
            self.accept_signed(stream, signed, now_ms)

    def accept_signed(self, stream: str, signed, now_ms: int) -> bool:
        """Verifies and accepts one decoded SignedRevocation {adBytes,
        publicKey, signature}; returns whether it newly revoked its target. The
        record and its advertisement each obey the record rules, the
        advertisement as the record its stream carries, in the wire encoding
        (HLC round six, 2026-11-08, owner rulings F1 and F3)."""
        if stream not in _AD_RECORDS or not records.conforms(signed, "RevocationRegistry.SignedRevocation"):
            return False
        ad_bytes, key, signature = signed["adBytes"], signed["publicKey"], signed["signature"]
        if ad_bytes is None or key is None or len(key) != 32 or signature is None:
            return False
        ad = records.decode(ad_bytes, _AD_RECORDS[stream])
        if ad is None:
            return False
        issued = parse_instant_millis(ad["issued"])
        if (derive_id(key) != ad["issuer"]
                or not Identity.verify(key, ad_bytes, signature)
                or issued > now_ms + MAX_ISSUED_SKEW_MILLIS
                or (self._group is not None and self._group() not in (None, ad.get("group")))):
            return False
        digest = hashlib.sha256(ad_bytes).hexdigest()
        if stream == PEER_STREAM:
            return self._accept_peer(ad, issued, digest)
        return self._accept_credential(ad, issued, digest)

    def _accept_peer(self, ad: dict, issued: int, digest: str) -> bool:
        founder = self._founder()
        revoked = ad.get("revoked")
        # Founder-rooted only: a CA-rooted record (evidence) is not trusted here,
        # and only the founder may name a successor.
        if not founder or ad.get("issuer") != founder or not isinstance(revoked, str):
            return False
        return _keep(self.peers, revoked, (FOUNDER, issued, digest, ad))

    def _accept_credential(self, ad: dict, issued: int, digest: str) -> bool:
        target = ad.get("target")
        if (not _valid_target(target) or ad.get("reason") not in REASONS
                or ad.get("id") != revocation_id(ad.get("group"), target)):
            return False
        effective = ad.get("effectiveFrom")
        try:
            if effective is not None and parse_instant_millis(effective) > issued:
                return False
        except (ValueError, TypeError):
            return False
        issuer = ad.get("issuer")
        if issuer == self._founder():
            rank = FOUNDER
        elif (target["kind"] in ("AGENT", "AGENT_KEY")
              and str(target.get("agent", "")).startswith(issuer + "/")):
            rank = OWN_PEER
        else:
            return False
        key = target["kind"] + ":" + canonical_target(target)
        return _keep(self.credentials, key, (rank, issued, digest, ad))

    # ---------------------------------------------------------- anti-entropy

    def digest(self, stream: str) -> bytes:
        """This registry's text digest of one revocation stream, as Java's ``RevocationRegistry.digest``
        (``r:<revoked peer>=<sha-256 hex of the advertisement>``) and ``CredentialRevocationRegistry.digest``
        (``c:<kind>:<canonical target>=<hash>``), one line per held revocation in key order: what a periodic
        anti-entropy round offers, so a partner answers only the revocations this peer lacks. An unknown
        stream digests as empty (the partner sends everything)."""
        if stream == PEER_STREAM:
            prefix, table = "r:", self.peers
        elif stream == CREDENTIAL_STREAM:
            prefix, table = "c:", self.credentials
        else:
            return b""
        return "".join(f"{prefix}{key}={held[2]}\n"
                       for key, held in sorted(list(table.items()))).encode("utf-8")

    # ---------------------------------------------------------- enforcement

    def peer_revoked(self, peer_id: str) -> bool:
        return peer_id in self.peers

    def join_credential_revoked(self, credential_hash: bytes) -> bool:
        """CredentialRevocationRegistry.joinCredentialRevoked: the group revoked the credential, or the
        delegation, with this SHA-256 (a JOIN_CREDENTIAL target)."""
        return ("JOIN_CREDENTIAL:" + bytes(credential_hash).hex()) in self.credentials

    def refuses(self, agent_id, agent_key, signing_ms) -> bool:
        """RevocationView.refuses: a newly arriving signature by ``agent_id``
        is refused when its peer is revoked, or its agent-wide or (given the
        key) key revocation refuses ``signing_ms`` under the freeze rule:
        always under key-compromise or an unknown time, else at or after the
        revocation's effective instant."""
        if not isinstance(agent_id, str) or "/" not in agent_id:
            return False
        if self.peer_revoked(agent_id.split("/", 1)[0]):
            return True
        whole = self.credentials.get("AGENT:" + agent_id)
        if whole is not None and _refuses_at(whole[3], signing_ms):
            return True
        if isinstance(agent_key, (bytes, bytearray)):
            fingerprint = hashlib.sha256(bytes(agent_key)).hexdigest()
            one = self.credentials.get(f"AGENT_KEY:{agent_id}#{fingerprint}")
            if one is not None and _refuses_at(one[3], signing_ms):
                return True
        return False


def _refuses_at(ad: dict, signing_ms) -> bool:
    if ad.get("reason") == KEY_COMPROMISE or signing_ms is None:
        return True
    since = ad.get("effectiveFrom") or ad.get("issued")
    return int(signing_ms) >= parse_instant_millis(since)


def _keep(table: dict, key: str, candidate: tuple) -> bool:
    """One record per target under the total order (rank, issued, hash);
    returns whether the target is newly revoked."""
    held = table.get(key)
    if held is None:
        if len(table) >= MAX_RETAINED:
            return False
        table[key] = candidate
        return True
    if candidate[:3] > held[:3]:
        table[key] = candidate
    return False
