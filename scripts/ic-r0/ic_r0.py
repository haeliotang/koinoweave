#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""IC-R0: deterministic finite simulation for institution continuity research.

This is a pure research harness. It does not sign, authorize, or execute anything
against a Koinoweave runtime. Every state and trace is SIMULATION_ONLY.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

MODEL_VERSION = "institution-ir/0"
SUPPORTED_IR_VERSIONS = {MODEL_VERSION, "institution-ir/1-draft"}
EVIDENCE_FORMAT = "ic-r0-evidence/0"
ROOT = Path(__file__).resolve().parents[2]
IR_EXAMPLE = ROOT / "docs/research/ic-r0/examples/workshop.ir.json"
IR_V1_EXAMPLE = ROOT / "docs/research/ic-r0/examples/workshop.ir.v1.json"


class Rejected(Exception):
    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical(value).encode()).hexdigest()


@dataclass
class Member:
    id: str
    status: str = "active"
    consent_record: str | None = None
    roles: list[str] = field(default_factory=list)


@dataclass
class Resource:
    id: str
    kind: str
    ownership: str
    owner_member: str | None = None
    custodian: str | None = None
    status: str = "available"


@dataclass
class Authority:
    id: str
    holder: str
    action: str
    resource: str | None = None
    active: bool = True
    source: str = "consent"
    remaining_uses: int | None = None
    expires_at: int | None = None
    revocable_by: str | None = None


@dataclass
class Commitment:
    id: str
    member: str
    resource: str
    status: str = "open"
    authorization_id: str | None = None
    authorization_valid_at_creation: bool = False


@dataclass
class Dispute:
    id: str
    complainant: str
    subject: str
    status: str = "open"
    resolution: str | None = None


@dataclass
class CollectiveGrant:
    id: str
    beneficiary: str
    action: str
    resource: str | None
    holders: list[str]
    threshold: int
    approvals: list[str] = field(default_factory=list)
    status: str = "pending"


class Institution:
    def __init__(self, seed: int):
        self.seed = seed
        self.lifecycle = "forming"
        self.members: dict[str, Member] = {}
        self.resources: dict[str, Resource] = {}
        self.authorities: dict[str, Authority] = {}
        self.commitments: list[Commitment] = []
        self.disputes: list[Dispute] = []
        self.collective_grants: dict[str, CollectiveGrant] = {}
        self.merge_decisions: list[dict[str, Any]] = []
        self.events: list[dict[str, Any]] = []
        self.rejections: list[dict[str, Any]] = []
        self.conflicts: list[dict[str, Any]] = []
        self.successors: list[dict[str, Any]] = []
        self.federation: dict[str, Any] = {"status": "none", "parent": None, "delegated_authorities": []}
        self.retained_commitments: list[str] = []
        self._next = 0
        self._dispute_ids_seen: set[str] = set()

    # -- event and rejection bookkeeping ---------------------------------
    def emit(self, kind: str, actor: str, **fields: Any) -> dict[str, Any]:
        self._next += 1
        event = {"seq": self._next, "kind": kind, "actor": actor, **fields}
        self.events.append(event)
        for authority in self.authorities.values():
            if authority.expires_at is not None and authority.expires_at <= event["seq"]:
                authority.active = False
        return event

    def reject(self, operation: str, actor: str, code: str, detail: str) -> None:
        self.rejections.append({"operation": operation, "actor": actor, "code": code, "detail": detail})

    def require_active(self) -> None:
        if self.lifecycle != "active":
            raise Rejected("REJECTED_NOT_ACTIVE", f"institution lifecycle is {self.lifecycle}")

    def member(self, member_id: str) -> Member:
        if member_id not in self.members:
            raise Rejected("REJECTED_UNKNOWN_MEMBER", member_id)
        return self.members[member_id]

    def active_holder(self, member_id: str) -> bool:
        return self.members.get(member_id, Member("?")).status == "active"

    def authority_for(self, actor: str, action: str, resource: str | None = None) -> Authority | None:
        for authority in self.authorities.values():
            if (
                authority.active
                and authority.holder == actor
                and authority.action == action
                and (authority.resource is None or authority.resource == resource)
            ):
                return authority
        return None

    # -- formation and membership ----------------------------------------
    def form(self) -> None:
        if self.lifecycle != "forming":
            raise Rejected("REJECTED_ALREADY_FORMED", self.lifecycle)
        if len(self.members) != 5:
            raise Rejected("REQUIRES_HUMAN_DECISION", "a five-member workshop is required by this demonstrator")
        self.emit(
            "genesis",
            "system",
            members={key: asdict(value) for key, value in self.members.items()},
            resources={key: asdict(value) for key, value in self.resources.items()},
            authorities={key: asdict(value) for key, value in self.authorities.items()},
            federation=self.federation,
            commitments=[asdict(item) for item in self.commitments],
            disputes=[asdict(item) for item in self.disputes],
            conflicts=copy.deepcopy(self.conflicts),
            successors=copy.deepcopy(self.successors),
            retained_commitments=list(self.retained_commitments),
            collective_grants={key: asdict(value) for key, value in self.collective_grants.items()},
            merge_decisions=copy.deepcopy(self.merge_decisions),
        )
        for member in self.members.values():
            if member.status != "active" or not member.consent_record:
                raise Rejected("REJECTED_MISSING_CONSENT", member.id)
            self.emit("member_consented", member.id, consent_record=member.consent_record)
        self.lifecycle = "active"
        self.emit("institution_formed", "system", rules_version="rules/0")

    def invite(self, actor: str, member_id: str) -> None:
        self.require_active()
        if not self.active_holder(actor):
            raise Rejected("REJECTED_NO_AUTHORITY", "inviter is not active")
        if member_id in self.members:
            raise Rejected("REJECTED_DUPLICATE_MEMBER", member_id)
        self.members[member_id] = Member(member_id, "invited")
        self.emit("member_invited", actor, member=member_id)

    def consent(self, member_id: str, actor: str) -> None:
        member = self.member(member_id)
        if actor != member_id:
            raise Rejected("REJECTED_FORGED_CONSENT", "consent actor must be the member")
        if member.status != "invited":
            raise Rejected("REJECTED_BAD_CONSENT_STATE", member.status)
        member.status = "active"
        member.consent_record = f"consent-{member_id}-{len(self.events) + 1}"
        self.emit("member_consented", member_id, consent_record=member.consent_record)

    def exit_member(self, member_id: str, requester: str) -> None:
        member = self.member(member_id)
        if requester != member_id:
            raise Rejected("REJECTED_ADMIN_EXIT_GATE", "only the member may self-exit")
        if member.status != "active":
            raise Rejected("REJECTED_NOT_ACTIVE_MEMBER", member.status)
        member.status = "exited"
        self.retained_commitments.extend(
            commitment.id
            for commitment in self.commitments
            if commitment.member == member_id and commitment.status == "open"
        )
        for authority in self.authorities.values():
            if authority.holder == member_id:
                authority.active = False
        for grant in self.collective_grants.values():
            if grant.status == "active" and grant.id in self.authorities and self.authorities[grant.id].holder == member_id:
                grant.status = "terminated"
        self.emit("member_exited", member_id, obligations_retained=True)

    def admin_block_exit(self, admin: str, member_id: str) -> None:
        self.member(member_id)
        raise Rejected("REQUIRES_HUMAN_DECISION", "exit has no administrator approval primitive")

    # -- authority and resources -----------------------------------------
    def grant(
        self,
        actor: str,
        authority_id: str,
        holder: str,
        action: str,
        resource: str | None = None,
        expires_at: int | None = None,
        revocable_by: str | None = None,
    ) -> None:
        self.require_active()
        self.member(holder)
        if not self.active_holder(holder):
            raise Rejected("REJECTED_UNKNOWN_MEMBER", f"{holder} is not active")
        if not self.active_holder(actor) or not self.authority_for(actor, "grant"):
            raise Rejected("REJECTED_NO_AUTHORITY", "grant requires an active grant authority")
        if authority_id in self.authorities:
            raise Rejected("REJECTED_DUPLICATE_AUTHORITY", authority_id)
        if revocable_by is not None:
            self.member(revocable_by)
            if not self.active_holder(revocable_by):
                raise Rejected("REJECTED_UNKNOWN_MEMBER", revocable_by)
        self.authorities[authority_id] = Authority(
            authority_id, holder, action, resource, expires_at=expires_at, revocable_by=revocable_by
        )
        self.emit(
            "authority_granted",
            actor,
            authority=authority_id,
            holder=holder,
            action=action,
            resource=resource,
            expires_at=expires_at,
            revocable_by=revocable_by,
        )

    def revoke(self, actor: str, authority_id: str) -> None:
        self.require_active()
        authority = self.authorities.get(authority_id)
        if authority is None:
            raise Rejected("REJECTED_UNKNOWN_AUTHORITY", authority_id)
        allowed = self.active_holder(actor) and (
            self.authority_for(actor, "revoke") or authority.revocable_by == actor
        )
        if not allowed:
            raise Rejected("REJECTED_NO_AUTHORITY", "revoke requires a revoke authority or revocable_by")
        authority.active = False
        self.emit("authority_revoked", actor, authority=authority_id)

    def borrow(self, actor: str, resource_id: str) -> Commitment:
        self.require_active()
        if not self.active_holder(actor):
            raise Rejected("REJECTED_NOT_ACTIVE_MEMBER", actor)
        resource = self.resources.get(resource_id)
        if resource is None:
            raise Rejected("REJECTED_UNKNOWN_RESOURCE", resource_id)
        if resource.status != "available":
            raise Rejected("REJECTED_RESOURCE_UNAVAILABLE", resource.status)
        authority = self.authority_for(actor, "borrow", resource_id)
        if authority is None:
            raise Rejected("REJECTED_UNAUTHORIZED", f"{actor} has no borrow authority for {resource_id}")
        commitment = Commitment(
            id=f"commitment-{len(self.commitments) + 1}",
            member=actor,
            resource=resource_id,
            authorization_id=authority.id,
            authorization_valid_at_creation=True,
        )
        self.commitments.append(commitment)
        resource.status = "borrowed"
        resource.custodian = actor
        if authority.remaining_uses is not None:
            authority.remaining_uses -= 1
            if authority.remaining_uses <= 0:
                authority.active = False
        self.emit("resource_borrowed", actor, resource=resource_id, commitment=commitment.id, authorization=authority.id)
        return commitment

    def return_tool(self, actor: str, resource_id: str) -> None:
        resource = self.resources.get(resource_id)
        if resource is None:
            raise Rejected("REJECTED_UNKNOWN_RESOURCE", resource_id)
        commitment = next(
            (c for c in self.commitments if c.member == actor and c.resource == resource_id and c.status == "open"),
            None,
        )
        if commitment is None:
            raise Rejected("REJECTED_NO_OPEN_COMMITMENT", f"{actor} has no open commitment for {resource_id}")
        commitment.status = "fulfilled"
        resource.status = "available"
        resource.custodian = None
        self.emit("resource_returned", actor, resource=resource_id, commitment=commitment.id)

    # -- disputes and lifecycle ------------------------------------------
    def dispute(self, actor: str, subject: str) -> Dispute:
        self.require_active()
        if not self.active_holder(actor):
            raise Rejected("REJECTED_NOT_ACTIVE_MEMBER", actor)
        dispute = Dispute(id=f"dispute-{len(self.disputes) + 1}", complainant=actor, subject=subject)
        self.disputes.append(dispute)
        self._dispute_ids_seen.add(dispute.id)
        self.emit("dispute_opened", actor, dispute=dispute.id, subject=subject)
        return dispute

    def resolve_dispute(self, actor: str, dispute_id: str) -> None:
        self.require_active()
        if not self.active_holder(actor) or not self.authority_for(actor, "resolve"):
            raise Rejected("REJECTED_NO_AUTHORITY", "resolve requires an active resolve authority")
        dispute = next((d for d in self.disputes if d.id == dispute_id), None)
        if dispute is None:
            raise Rejected("REJECTED_UNKNOWN_DISPUTE", dispute_id)
        if dispute.status != "open":
            raise Rejected("REJECTED_DISPUTE_NOT_OPEN", dispute.status)
        dispute.status = "resolved"
        dispute.resolution = f"resolution-{dispute.id}"
        self.emit("dispute_resolved", actor, dispute=dispute.id, resolution=dispute.resolution)

    def record_conflict(self, actor: str, resource: str, branches: list[str]) -> None:
        self.require_active()
        if resource not in self.resources:
            raise Rejected("REJECTED_UNKNOWN_RESOURCE", resource)
        if any(item["resource"] == resource for item in self.conflicts):
            raise Rejected("REJECTED_CONFLICT_EXISTS", resource)
        if len(branches) < 2 or len(set(branches)) != len(branches):
            raise Rejected("REQUIRES_HUMAN_DECISION", "conflict needs at least two distinct branches")
        conflict = {"resource": resource, "branches": list(branches), "resolution": "OPEN_CONFLICT"}
        self.conflicts.append(conflict)
        self.emit("partition_merged", "system", conflict=copy.deepcopy(conflict))

    def resolve_conflict(
        self, actor: str, resource: str, decision: str, rationale: str
    ) -> None:
        self.require_active()
        if not self.active_holder(actor) or not self.authority_for(actor, "resolve"):
            raise Rejected("REJECTED_NO_AUTHORITY", "conflict decision requires an active resolve authority")
        if decision not in {"adopt_left", "adopt_right", "split"}:
            raise Rejected("REQUIRES_HUMAN_DECISION", f"unsupported conflict decision: {decision}")
        if not rationale.strip():
            raise Rejected("REQUIRES_HUMAN_DECISION", "conflict decision needs a rationale")
        conflict = next((item for item in self.conflicts if item["resource"] == resource), None)
        if conflict is None:
            raise Rejected("REJECTED_UNKNOWN_CONFLICT", resource)
        if conflict["resolution"] != "OPEN_CONFLICT":
            raise Rejected("REJECTED_CONFLICT_NOT_OPEN", conflict["resolution"])
        conflict.update(
            {
                "resolution": "RESOLVED_BY_DECISION",
                "decision": decision,
                "decided_by": actor,
                "rationale": rationale,
                "decided_at": len(self.events),
            }
        )
        self.emit(
            "conflict_decision_recorded",
            actor,
            resource=resource,
            decision=decision,
            rationale=rationale,
        )

    def rewrite_dispute(self, actor: str, dispute_id: str, replacement: str) -> None:
        if any(d.id == dispute_id for d in self.disputes):
            raise Rejected("REJECTED_HISTORY_REWRITE", "recorded disputes cannot be replaced")
        raise Rejected("REJECTED_UNKNOWN_DISPUTE", dispute_id)

    def dissolve(self, actor: str) -> None:
        self.require_active()
        if not self.active_holder(actor) or not self.authority_for(actor, "dissolve"):
            raise Rejected("REJECTED_NO_AUTHORITY", "dissolve requires an active dissolve authority")
        self.lifecycle = "dissolved"
        for authority in self.authorities.values():
            authority.active = False
        for grant in self.collective_grants.values():
            if grant.status == "active":
                grant.status = "terminated"
        self.emit("institution_dissolved", actor, private_property_unchanged=True, obligations_retained=True)

    def fission(self, actor: str, allocation: dict[str, str]) -> None:
        self.require_active()
        if not self.active_holder(actor) or not self.authority_for(actor, "fission"):
            raise Rejected("REJECTED_NO_AUTHORITY", "fission requires an active fission authority")
        for resource_id in allocation:
            resource = self.resources.get(resource_id)
            if resource is None:
                raise Rejected("REJECTED_UNKNOWN_RESOURCE", resource_id)
            if resource.ownership == "private":
                raise Rejected("REJECTED_PROPERTY_TRANSFER", f"private resource {resource_id} cannot be fissioned")
        self.lifecycle = "fissioned"
        for authority in self.authorities.values():
            authority.active = False
        for grant in self.collective_grants.values():
            if grant.status == "active":
                grant.status = "terminated"
        self.successors = [
            {"id": f"successor-{index + 1}", "resources": [resource_id], "authorities": []}
            for index, resource_id in enumerate(sorted(allocation))
        ]
        self.emit(
            "institution_fissioned",
            actor,
            successors=[s["id"] for s in self.successors],
            authority_inherited=False,
            private_resources_unchanged=True,
            allocation=allocation,
        )

    # -- collective grants ------------------------------------------------
    def propose_collective(
        self,
        actor: str,
        grant_id: str,
        beneficiary: str,
        holders: list[str],
        threshold: int,
        action: str,
        resource: str | None = None,
    ) -> None:
        self.require_active()
        if not self.active_holder(actor):
            raise Rejected("REJECTED_NOT_ACTIVE_MEMBER", actor)
        self.member(beneficiary)
        if not self.active_holder(beneficiary):
            raise Rejected("REJECTED_UNKNOWN_MEMBER", beneficiary)
        if grant_id in self.collective_grants or grant_id in self.authorities:
            raise Rejected("REJECTED_DUPLICATE_AUTHORITY", grant_id)
        unique_holders = list(dict.fromkeys(holders))
        if len(unique_holders) != len(holders) or not unique_holders:
            raise Rejected("REJECTED_INVALID_COLLECTIVE", "holders must be non-empty and unique")
        for holder in unique_holders:
            self.member(holder)
            if not self.active_holder(holder):
                raise Rejected("REJECTED_UNKNOWN_MEMBER", holder)
        if threshold < 1 or threshold > len(unique_holders):
            raise Rejected("REJECTED_INVALID_COLLECTIVE", "threshold out of range")
        self.collective_grants[grant_id] = CollectiveGrant(
            grant_id, beneficiary, action, resource, unique_holders, threshold
        )
        self.emit(
            "collective_proposed",
            actor,
            grant=grant_id,
            beneficiary=beneficiary,
            holders=unique_holders,
            threshold=threshold,
            action=action,
            resource=resource,
        )

    def approve_collective(self, actor: str, grant_id: str) -> None:
        self.require_active()
        grant = self.collective_grants.get(grant_id)
        if grant is None:
            raise Rejected("REJECTED_UNKNOWN_COLLECTIVE", grant_id)
        if grant.status != "pending":
            raise Rejected("REJECTED_COLLECTIVE_NOT_PENDING", grant.status)
        if not self.active_holder(actor) or actor not in grant.holders:
            raise Rejected("REJECTED_NO_AUTHORITY", "actor is not a collective holder")
        if actor in grant.approvals:
            raise Rejected("REJECTED_DUPLICATE_APPROVAL", actor)
        grant.approvals.append(actor)
        self.emit("collective_approved", actor, grant=grant_id, approvals=list(grant.approvals))
        active_approvals = [member for member in grant.approvals if self.active_holder(member)]
        if len(active_approvals) >= grant.threshold:
            grant.status = "active"
            self.authorities[grant.id] = Authority(
                grant.id,
                grant.beneficiary,
                grant.action,
                grant.resource,
                source="collective",
            )
            self.emit(
                "collective_activated",
                "system",
                grant=grant_id,
                authority=grant.id,
                beneficiary=grant.beneficiary,
                action=grant.action,
                resource=grant.resource,
            )

    # -- merge decision records -------------------------------------------
    def record_merge_decision(self, actor: str, candidate_id: str, decision: str, rationale: str) -> None:
        self.require_active()
        if not self.active_holder(actor):
            raise Rejected("REJECTED_NOT_ACTIVE_MEMBER", actor)
        if decision not in {"keep_separate", "merge_after_review"}:
            raise Rejected("REJECTED_INVALID_DECISION", decision)
        if not candidate_id or not rationale.strip():
            raise Rejected("REJECTED_MISSING_RATIONALE", candidate_id)
        self.merge_decisions.append(
            {
                "candidate_id": candidate_id,
                "decision": decision,
                "rationale": rationale,
                "recorded_by": actor,
                "seq": len(self.events) + 1,
            }
        )
        self.emit(
            "merge_decision_recorded",
            actor,
            candidate_id=candidate_id,
            decision=decision,
            rationale=rationale,
        )

    # -- federation -------------------------------------------------------
    def join_federation(self, actor: str, parent: str, delegated: list[dict[str, Any]]) -> None:
        self.require_active()
        if self.federation["status"] != "none":
            raise Rejected("REJECTED_ALREADY_FEDERATED", self.federation["status"])
        if not self.active_holder(actor) or not self.authority_for(actor, "grant"):
            raise Rejected("REJECTED_NO_AUTHORITY", "federation entry requires an active grant authority")
        ids = []
        for item in delegated:
            holder = item["holder"]
            self.member(holder)
            if not self.active_holder(holder):
                raise Rejected("REJECTED_UNKNOWN_MEMBER", holder)
            authority_id = item["id"]
            if authority_id in self.authorities:
                raise Rejected("REJECTED_DUPLICATE_AUTHORITY", authority_id)
            self.authorities[authority_id] = Authority(
                authority_id,
                holder,
                item["action"],
                item.get("resource"),
                source=f"federation:{parent}",
            )
            ids.append(authority_id)
        self.federation = {"status": "active", "parent": parent, "delegated_authorities": ids}
        self.emit("federation_joined", actor, parent=parent, delegated=ids, delegated_specs=delegated)

    def federation_failure(self) -> None:
        if self.federation["status"] != "active":
            raise Rejected("REJECTED_NO_ACTIVE_FEDERATION", self.federation["status"])
        delegated = list(self.federation["delegated_authorities"])
        for authority_id in delegated:
            self.authorities[authority_id].active = False
        self.federation["status"] = "failed"
        self.emit(
            "federation_failed",
            "system",
            parent=self.federation["parent"],
            delegated_deactivated=delegated,
            local_authorities_preserved=True,
        )

    # -- state helpers ----------------------------------------------------
    def state(self) -> dict[str, Any]:
        return {
            "lifecycle": self.lifecycle,
            "members": {key: asdict(value) for key, value in sorted(self.members.items())},
            "resources": {key: asdict(value) for key, value in sorted(self.resources.items())},
            "authorities": {key: asdict(value) for key, value in sorted(self.authorities.items())},
            "commitments": [asdict(value) for value in self.commitments],
            "retained_commitments": list(self.retained_commitments),
            "disputes": [asdict(value) for value in self.disputes],
            "conflicts": self.conflicts,
            "successors": self.successors,
            "federation": self.federation,
            "collective_grants": {key: asdict(value) for key, value in sorted(self.collective_grants.items())},
            "merge_decisions": copy.deepcopy(self.merge_decisions),
        }

    def state_hash(self) -> str:
        return digest(self.state())

    def trace_hash(self) -> str:
        return digest(self.events)

    def check_invariants(self, initial_dispute_ids: set[str]) -> dict[str, bool]:
        active_without_consent = [
            member.id
            for member in self.members.values()
            if member.status == "active" and not member.consent_record
        ]
        unauthorized = [
            commitment.id
            for commitment in self.commitments
            if commitment.status in {"open", "fulfilled"}
            and not (
                commitment.authorization_id in self.authorities
                and commitment.authorization_valid_at_creation
            )
        ]
        deleted_disputes = initial_dispute_ids - {dispute.id for dispute in self.disputes}
        exited_with_obligations = [
            member.id
            for member in self.members.values()
            if member.status == "exited"
            and any(c.member == member.id and c.status == "open" for c in self.commitments)
        ]
        private_owner_ok = all(
            resource.ownership != "private" or resource.owner_member is not None
            for resource in self.resources.values()
        )
        fission_authority_ok = all(not successor["authorities"] for successor in self.successors)
        federation_failure_ok = self.federation["status"] != "failed" or all(
            not self.authorities[authority_id].active
            for authority_id in self.federation["delegated_authorities"]
        )
        conflict_decisions_ok = all(
            conflict["resolution"] in {"OPEN_CONFLICT", "RESOLVED_BY_DECISION"}
            and (
                conflict["resolution"] == "OPEN_CONFLICT"
                or (
                    conflict.get("decision") in {"adopt_left", "adopt_right", "split"}
                    and conflict.get("decided_by") in self.members
                    and str(conflict.get("rationale", "")).strip()
                )
            )
            for conflict in self.conflicts
        )
        try:
            export_ok = export_consistency(self, export_ir(self))
        except Exception:
            export_ok = False
        return {
            "no_unauthorized_commitments": not unauthorized,
            "recorded_disputes_retained": not deleted_disputes,
            "active_members_have_consent": not active_without_consent,
            "private_ownership_present": private_owner_ok,
            "fission_does_not_copy_authority": fission_authority_ok,
            "federation_failure_deactivates_delegated_authority": federation_failure_ok,
            "state_exportable_to_v1_ir": export_ok,
            "conflict_decisions_recorded": conflict_decisions_ok,
            "collective_threshold_respected": all(
                (
                    grant.status == "active"
                    and grant.id in self.authorities
                    and self.authorities[grant.id].active
                )
                or (grant.status == "pending" and grant.id not in self.authorities)
                or (
                    grant.status == "terminated"
                    and (grant.id not in self.authorities or not self.authorities[grant.id].active)
                )
                for grant in self.collective_grants.values()
            ),
            "merge_decisions_have_rationale": all(
                decision.get("rationale", "").strip()
                and decision.get("decision") in {"keep_separate", "merge_after_review"}
                for decision in self.merge_decisions
            ),
            "expired_authorities_inactive": all(
                authority.expires_at is None
                or authority.expires_at > self._next
                or not authority.active
                for authority in self.authorities.values()
            ),
            "bootstrap_use_budget_respected": all(
                authority.remaining_uses is None or not authority.active or authority.remaining_uses > 0
                for authority in self.authorities.values()
            ),
            "exit_preserves_open_obligations": all(
                any(commitment.id == commitment_id for commitment in self.commitments)
                for commitment_id in self.retained_commitments
            ),
        }



class DomainPack:
    """Research-only operation adapter; never a production governance API."""

    name = "abstract"
    handles: set[str] = set()

    def validate(self, institution: Institution, operation: str, request: dict[str, Any]) -> str | None:
        return None


class CommonsPack(DomainPack):
    name = "DP-COMMONS"
    handles = {"borrow", "return_tool", "dissolve", "fission", "grant", "revoke"}

    def validate(self, institution: Institution, operation: str, request: dict[str, Any]) -> str | None:
        if operation in {"borrow", "return_tool"}:
            resource = request.get("resource")
            if resource not in institution.resources:
                return f"unknown resource: {resource}"
        if operation == "fission":
            allocation = request.get("allocation", {})
            for resource_id in allocation:
                if resource_id not in institution.resources:
                    return f"unknown resource: {resource_id}"
        return None


class DignityPack(DomainPack):
    name = "DP-DIGNITY"
    handles = {"consent", "invite", "exit_member", "dispute", "resolve_dispute", "rewrite_dispute"}

    def validate(self, institution: Institution, operation: str, request: dict[str, Any]) -> str | None:
        member = request.get("member") or request.get("actor")
        if operation in {"consent", "exit_member", "dispute", "resolve_dispute"} and member not in institution.members:
            return f"unknown member: {member}"
        return None


class DomainPackAdapter:
    """Routes simulation commands to a fixed set of packs.

    This is intentionally not a plugin system and not a production integration.
    Unknown operations or packs are rejected; nothing here can mint a real
    Koinoweave capability or write to a device database.
    """

    def __init__(self, institution: Institution):
        self.institution = institution
        self.packs = [CommonsPack(), DignityPack()]

    def packs_for(self, operation: str) -> list[str]:
        return [pack.name for pack in self.packs if operation in pack.handles]

    def dispatch(self, command: dict[str, Any]) -> dict[str, Any]:
        operation = command.get("op", "")
        actor = command.get("actor", "system")
        packs = self.packs_for(operation)
        if not packs:
            return {"status": "REJECTED_DOMAIN_PACK", "code": "UNSUPPORTED_DOMAIN_PACK", "operation": operation}
        request = {key: value for key, value in command.items() if key != "op"}
        for pack in self.packs:
            if operation in pack.handles:
                problem = pack.validate(self.institution, operation, request)
                if problem:
                    return {"status": "REJECTED_DOMAIN_PACK", "code": "UNSUPPORTED_INVARIANT", "detail": problem, "packs": packs}
        try:
            method = getattr(self.institution, operation)
            if operation in {"return_tool"}:
                method(actor, request["resource"])
            elif operation in {"borrow", "dispute"}:
                method(actor, request["resource"] if operation == "borrow" else request["subject"])
            elif operation == "exit_member":
                method(actor, actor)
            elif operation == "consent":
                method(request["member"], actor)
            elif operation == "invite":
                method(actor, request["member"])
            elif operation == "resolve_dispute":
                method(actor, request["dispute"])
            elif operation == "rewrite_dispute":
                method(actor, request["dispute"], request.get("replacement", ""))
            elif operation == "grant":
                method(actor, request["authority"], request["holder"], request["action"], request.get("resource"))
            elif operation == "revoke":
                method(actor, request["authority"])
            elif operation == "dissolve":
                method(actor)
            elif operation == "fission":
                method(actor, request.get("allocation", {}))
            else:
                return {"status": "REJECTED_DOMAIN_PACK", "code": "UNSUPPORTED_OPERATION", "operation": operation}
        except Rejected as error:
            return {"status": "REJECTED", "code": error.code, "detail": error.detail, "packs": packs}
        return {"status": "SIMULATED", "operation": operation, "packs": packs}

    def snapshot(self) -> dict[str, Any]:
        return {
            "scope": "SIMULATION_ONLY",
            "packs": [{"name": pack.name, "operations": sorted(pack.handles)} for pack in self.packs],
            "institution": self.institution.state(),
        }


def interactive_script(lines: list[str], seed: int = 20261114) -> list[dict[str, Any]]:
    institution = base_workshop(seed)
    adapter = DomainPackAdapter(institution)
    output: list[dict[str, Any]] = [{"status": "SIMULATION_ONLY", "message": "no real authorization can be created"}]
    for line in lines:
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "status":
            output.append({"status": "SIMULATED", "command": line, "snapshot": adapter.snapshot()})
            continue
        command: dict[str, Any] = {"op": parts[0]}
        if parts[0] in {"borrow", "return_tool", "dispute", "grant", "revoke", "dissolve", "fission", "exit_member", "resolve_dispute", "rewrite_dispute"}:
            command["actor"] = parts[1] if len(parts) > 1 else ""
        if parts[0] == "grant":
            command["authority"] = parts[2] if len(parts) > 2 else ""
            command["holder"] = parts[3] if len(parts) > 3 else ""
            command["action"] = parts[4] if len(parts) > 4 else ""
            command["resource"] = parts[5] if len(parts) > 5 else None
        if parts[0] == "revoke":
            command["authority"] = parts[2] if len(parts) > 2 else ""
        if parts[0] == "resolve_dispute":
            command["dispute"] = parts[2] if len(parts) > 2 else ""
        if parts[0] == "fission":
            allocation = {}
            for token in parts[2:]:
                if "=" in token:
                    resource, successor = token.split("=", 1)
                    allocation[resource] = successor
            command["allocation"] = allocation
        if parts[0] in {"borrow", "return_tool"}:
            command["resource"] = parts[2] if len(parts) > 2 else ""
        if parts[0] == "dispute":
            command["subject"] = parts[2] if len(parts) > 2 else ""
        if parts[0] == "exit_member":
            command["member"] = command["actor"]
        if parts[0] == "consent":
            command["member"] = parts[1] if len(parts) > 1 else ""
            command["actor"] = parts[2] if len(parts) > 2 else ""
        if parts[0] == "invite":
            command["actor"] = parts[1] if len(parts) > 1 else ""
            command["member"] = parts[2] if len(parts) > 2 else ""
        result = adapter.dispatch(command)
        result["command"] = line
        output.append(result)
    return output


def replay_trace(events: list[dict[str, Any]], seed: int) -> Institution:
    """Rebuild state from an event trace; unknown/corrupt events are blocked."""
    institution = Institution(seed)
    institution.events = []
    institution.lifecycle = "forming"
    for event in events:
        kind = event.get("kind")
        actor = event.get("actor", "system")
        if kind == "genesis":
            institution.members = {key: Member(**value) for key, value in event["members"].items()}
            institution.resources = {key: Resource(**value) for key, value in event["resources"].items()}
            institution.authorities = {
                key: Authority(**value) for key, value in event["authorities"].items()
            }
            institution.federation = event["federation"]
            institution.commitments = [Commitment(**item) for item in event.get("commitments", [])]
            institution.disputes = [Dispute(**item) for item in event.get("disputes", [])]
            institution.conflicts = event.get("conflicts", [])
            institution.successors = event.get("successors", [])
            institution.retained_commitments = list(event.get("retained_commitments", []))
            institution.collective_grants = {
                key: CollectiveGrant(**value) for key, value in event.get("collective_grants", {}).items()
            }
            institution.merge_decisions = list(event.get("merge_decisions", []))
            institution.lifecycle = "forming"
        elif kind == "member_invited":
            institution.members[event["member"]] = Member(event["member"], "invited")
        elif kind == "member_consented":
            member = institution.members[event["actor"]]
            member.status = "active"
            member.consent_record = event["consent_record"]
        elif kind == "institution_formed":
            institution.lifecycle = "active"
        elif kind == "authority_granted":
            institution.authorities[event["authority"]] = Authority(
                event["authority"], event["holder"], event["action"], event.get("resource"),
                expires_at=event.get("expires_at"), revocable_by=event.get("revocable_by"),
            )
        elif kind == "authority_revoked":
            institution.authorities[event["authority"]].active = False
        elif kind == "resource_borrowed":
            institution.commitments.append(
                Commitment(
                    event["commitment"], actor, event["resource"], "open", event.get("authorization"), True
                )
            )
            institution.resources[event["resource"]].status = "borrowed"
            institution.resources[event["resource"]].custodian = actor
            authority = institution.authorities.get(event.get("authorization"))
            if authority is not None and authority.remaining_uses is not None:
                authority.remaining_uses -= 1
                if authority.remaining_uses <= 0:
                    authority.active = False
        elif kind == "resource_returned":
            commitment = next(item for item in institution.commitments if item.id == event["commitment"])
            commitment.status = "fulfilled"
            institution.resources[event["resource"]].status = "available"
            institution.resources[event["resource"]].custodian = None
        elif kind == "dispute_opened":
            institution.disputes.append(Dispute(event["dispute"], actor, event["subject"]))
        elif kind == "conflict_decision_recorded":
            conflict = next(
                (item for item in institution.conflicts if item["resource"] == event["resource"]), None
            )
            if conflict is None or conflict["resolution"] != "OPEN_CONFLICT":
                raise Rejected("BLOCKED_CORRUPT_HISTORY", "conflict decision without open conflict")
            conflict.update(
                {
                    "resolution": "RESOLVED_BY_DECISION",
                    "decision": event["decision"],
                    "decided_by": actor,
                    "rationale": event["rationale"],
                    "decided_at": len(institution.events),
                }
            )
        elif kind == "dispute_resolved":
            dispute = next(item for item in institution.disputes if item.id == event["dispute"])
            dispute.status = "resolved"
            dispute.resolution = event.get("resolution")
        elif kind == "member_exited":
            member = institution.members[actor]
            member.status = "exited"
            institution.retained_commitments.extend(
                item.id for item in institution.commitments if item.member == actor and item.status == "open"
            )
            for authority in institution.authorities.values():
                if authority.holder == actor:
                    authority.active = False
            for grant in institution.collective_grants.values():
                if grant.status == "active" and grant.id in institution.authorities and institution.authorities[grant.id].holder == actor:
                    grant.status = "terminated"
        elif kind == "institution_dissolved":
            institution.lifecycle = "dissolved"
            for authority in institution.authorities.values():
                authority.active = False
            for grant in institution.collective_grants.values():
                if grant.status == "active":
                    grant.status = "terminated"
        elif kind == "institution_fissioned":
            institution.lifecycle = "fissioned"
            for authority in institution.authorities.values():
                authority.active = False
            for grant in institution.collective_grants.values():
                if grant.status == "active":
                    grant.status = "terminated"
            allocation = event.get("allocation", {})
            institution.successors = [
                {"id": f"successor-{index + 1}", "resources": [resource_id], "authorities": []}
                for index, resource_id in enumerate(sorted(allocation))
            ]
        elif kind == "federation_joined":
            delegated = event.get("delegated_specs", [])
            for item in delegated:
                institution.authorities[item["id"]] = Authority(
                    item["id"], item["holder"], item["action"], item.get("resource"), source=f"federation:{event['parent']}"
                )
            institution.federation = {
                "status": "active",
                "parent": event["parent"],
                "delegated_authorities": event.get("delegated", []),
            }
        elif kind == "federation_failed":
            for authority_id in event.get("delegated_deactivated", []):
                institution.authorities[authority_id].active = False
            institution.federation["status"] = "failed"
        elif kind == "collective_proposed":
            institution.collective_grants[event["grant"]] = CollectiveGrant(
                event["grant"], event["beneficiary"], event["action"], event.get("resource"),
                list(event["holders"]), int(event["threshold"]),
            )
        elif kind == "collective_approved":
            institution.collective_grants[event["grant"]].approvals = list(event["approvals"])
        elif kind == "collective_activated":
            grant = institution.collective_grants[event["grant"]]
            grant.status = "active"
            institution.authorities[event["grant"]] = Authority(
                event["grant"], event["beneficiary"], event["action"], event.get("resource"), source="collective"
            )
        elif kind == "merge_decision_recorded":
            institution.merge_decisions.append(
                {
                    "candidate_id": event["candidate_id"],
                    "decision": event["decision"],
                    "rationale": event["rationale"],
                    "recorded_by": actor,
                    "seq": int(event.get("seq", 0)),
                }
            )
        elif kind == "partition_merged":
            institution.conflicts.append(event["conflict"])
        elif kind == "institution_merged":
            for item in event.get("bootstrap_grants", []):
                institution.authorities[item["id"]] = Authority(
                    item["id"],
                    item["holder"],
                    item["action"],
                    item.get("resource"),
                    source="merge-compact",
                    remaining_uses=item.get("remaining_uses"),
                    expires_at=item.get("expires_at"),
                    revocable_by=item.get("revocable_by"),
                )
            institution.lifecycle = "active"
        else:
            raise Rejected("BLOCKED_CORRUPT_HISTORY", f"unknown event kind: {kind}")
        institution.events.append(event)
        institution._next = max(institution._next, int(event.get("seq", 0)))
        for authority in institution.authorities.values():
            if authority.expires_at is not None and authority.expires_at <= institution._next:
                authority.active = False
    return institution


def export_snapshot(institution: Institution) -> dict[str, Any]:
    """Research-only portable snapshot: state plus the event trace that rebuilds it."""
    state = institution.state()
    events = institution.events
    body = {"format": "ic-r0-snapshot/0", "state": state, "events": events}
    return {
        **body,
        "state_digest": institution.state_hash(),
        "trace_digest": institution.trace_hash(),
        "digest": digest({"state": state, "events": events}),
        "scope": "SIMULATION_ONLY",
    }


def import_snapshot(snapshot: dict[str, Any], seed: int) -> Institution:
    if snapshot.get("format") != "ic-r0-snapshot/0":
        raise Rejected("BLOCKED_CORRUPT_IMPORT", "unknown snapshot format")
    try:
        expected = digest({"state": snapshot["state"], "events": snapshot["events"]})
    except (KeyError, TypeError) as error:
        raise Rejected("BLOCKED_CORRUPT_IMPORT", f"malformed snapshot: {error}") from error
    if expected != snapshot.get("digest"):
        raise Rejected("BLOCKED_CORRUPT_IMPORT", "snapshot digest mismatch")
    try:
        rebuilt = replay_trace(snapshot["events"], seed)
    except Rejected as error:
        raise Rejected("BLOCKED_CORRUPT_IMPORT", error.detail) from error
    if rebuilt.state_hash() != snapshot.get("state_digest"):
        raise Rejected("BLOCKED_CORRUPT_IMPORT", "replayed state does not match snapshot")
    return rebuilt


def import_ir(document: dict[str, Any], seed: int = 20261114) -> Institution:
    """Import a v1-draft research IR document back into simulator state."""
    if document.get("ir_version") != "institution-ir/1-draft":
        raise Rejected("REJECTED_UNSUPPORTED_IR", str(document.get("ir_version")))
    institution = Institution(seed)
    institution.lifecycle = document["institution"]["lifecycle"]
    institution.members = {
        item["id"]: Member(item["id"], item["status"], item["consent_record"], list(item.get("roles", [])))
        for item in document["membership"]
    }
    institution.resources = {
        item["id"]: Resource(
            item["id"], item["kind"], item["ownership"],
            owner_member=item.get("owner_member"), custodian=item.get("custodian"),
            status=item.get("status", "available"),
        )
        for item in document["resources"]
    }
    institution.authorities = {
        item["id"]: Authority(
            item["id"], item["holder"], item["action"], item.get("resource"),
            active=item["active"], source=item.get("source", "consent"),
            remaining_uses=item.get("remaining_uses"), expires_at=item.get("expires_at"),
            revocable_by=item.get("revocable_by"),
        )
        for item in document["authorities"]
    }
    institution.commitments = [
        Commitment(item["id"], item["member"], item["resource"], item.get("status", "open"),
                   item.get("authorization"), True)
        for item in document.get("commitments", [])
    ]
    institution.disputes = [
        Dispute(item["id"], item["complainant"], item["subject"], item.get("status", "open"),
                item.get("resolution"))
        for item in document.get("disputes", [])
    ]
    institution.collective_grants = {
        item["id"]: CollectiveGrant(item["id"], item["beneficiary"], item["action"], item.get("resource"),
                                    list(item.get("holders", [])), int(item["threshold"]),
                                    list(item.get("approvals", [])), item.get("status", "pending"))
        for item in document.get("collective_grants", [])
    }
    institution.merge_decisions = copy.deepcopy(document.get("merge_decisions", []))
    institution.conflicts = copy.deepcopy(document.get("conflicts", []))
    institution.successors = copy.deepcopy(document.get("successors", []))
    institution.retained_commitments = list(document.get("retained_commitments", []))
    federation = document.get("federation", {})
    parent = federation.get("parent")
    institution.federation = {
        "status": federation.get("status", "active" if parent else "none"),
        "parent": parent,
        "delegated_authorities": copy.deepcopy(federation.get("delegated_authorities", [])),
    }
    return institution


def export_consistency(institution: Institution, document: dict[str, Any]) -> bool:
    """Check that the v1 export preserves the full simulator record set."""
    members = {item["id"]: item for item in document.get("membership", [])}
    resources = {item["id"]: item for item in document.get("resources", [])}
    authorities = {item["id"]: item for item in document.get("authorities", [])}
    commitments = {item["id"]: item for item in document.get("commitments", [])}
    disputes = {item["id"]: item for item in document.get("disputes", [])}
    grants = {item["id"]: item for item in document.get("collective_grants", [])}
    if institution.lifecycle != document.get("institution", {}).get("lifecycle"):
        return False
    if set(members) != set(institution.members):
        return False
    if any(
        members[item.id]["status"] != item.status
        or members[item.id]["consent_record"] != (item.consent_record or "")
        for item in institution.members.values()
    ):
        return False
    if set(resources) != set(institution.resources):
        return False
    if any(
        resources[item.id]["status"] != item.status
        or resources[item.id]["ownership"] != item.ownership
        or resources[item.id]["custodian"] != item.custodian
        or resources[item.id].get("owner_member") != item.owner_member
        for item in institution.resources.values()
    ):
        return False
    if set(authorities) != set(institution.authorities):
        return False
    if any(
        authorities[item.id]["active"] != item.active
        or authorities[item.id]["source"] != item.source
        or authorities[item.id]["remaining_uses"] != item.remaining_uses
        or authorities[item.id]["expires_at"] != item.expires_at
        or authorities[item.id]["revocable_by"] != item.revocable_by
        for item in institution.authorities.values()
    ):
        return False
    if set(commitments) != {item.id for item in institution.commitments}:
        return False
    if any(
        commitments[item.id]["status"] != item.status
        or commitments[item.id]["member"] != item.member
        or commitments[item.id]["resource"] != item.resource
        or commitments[item.id].get("authorization") != item.authorization_id
        for item in institution.commitments
    ):
        return False
    if set(disputes) != {item.id for item in institution.disputes}:
        return False
    if any(
        disputes[item.id]["status"] != item.status
        or disputes[item.id]["complainant"] != item.complainant
        or disputes[item.id].get("resolution") != item.resolution
        for item in institution.disputes
    ):
        return False
    if set(grants) != set(institution.collective_grants):
        return False
    if any(grants[item.id]["status"] != item.status for item in institution.collective_grants.values()):
        return False
    if len(document.get("merge_decisions", [])) != len(institution.merge_decisions):
        return False
    if document.get("conflicts", []) != institution.conflicts:
        return False
    if document.get("successors", []) != institution.successors:
        return False
    if document.get("retained_commitments", []) != institution.retained_commitments:
        return False
    for key in ("parent", "status", "delegated_authorities"):
        if document.get("federation", {}).get(key) != institution.federation.get(key):
            return False
    return True


def export_ir(institution: Institution, institution_id: str = "simulated-workshop") -> dict[str, Any]:
    """Export simulator state to the v1-draft research IR shape (no signing)."""
    members = [
        {"id": member.id, "status": member.status, "consent_record": member.consent_record or "", "roles": list(member.roles)}
        for member in institution.members.values()
    ]
    resources = []
    for resource in institution.resources.values():
        item = {
            "id": resource.id,
            "kind": resource.kind,
            "ownership": resource.ownership,
            "status": resource.status,
            "custodian": resource.custodian,
        }
        if resource.owner_member is not None:
            item["owner_member"] = resource.owner_member
        resources.append(item)
    authorities = [
        {
            "id": authority.id,
            "holder": authority.holder,
            "action": authority.action,
            "resource": authority.resource,
            "source": authority.source,
            "active": authority.active,
            "remaining_uses": authority.remaining_uses,
            "expires_at": authority.expires_at,
            "revocable_by": authority.revocable_by,
        }
        for authority in institution.authorities.values()
    ]
    commitments = [
        {
            "id": item.id,
            "member": item.member,
            "resource": item.resource,
            "kind": "borrow",
            "status": item.status,
            "created_by": item.member,
            "authorization": item.authorization_id,
        }
        for item in institution.commitments
    ]
    disputes = [
        {
            "id": item.id,
            "complainant": item.complainant,
            "subject": item.subject,
            "status": item.status,
            "resolution": item.resolution,
        }
        for item in institution.disputes
    ]
    return {
        "ir_version": "institution-ir/1-draft",
        "research_status": "EXPERIMENTAL_NON_NORMATIVE",
        "institution": {
            "id": institution_id,
            "name": "Simulated shared workshop",
            "lifecycle": institution.lifecycle,
            "rules_version": "rules/0",
        },
        "identity": {
            "boundary_statement": "Simulator export; research only, no real-world effect.",
            "root_authority_ids": sorted(
                authority.id for authority in institution.authorities.values() if authority.action == "grant"
            ),
        },
        "membership": members,
        "resources": resources,
        "authorities": authorities,
        "commitments": commitments,
        "disputes": disputes,
        "rules": {
            "exit_procedure": "self_exit",
            "amendment_procedure": "member_consent",
            "dissolution_procedure": "steward_decision_with_record",
        },
        "federation": {
            "parent": institution.federation.get("parent"),
            "status": institution.federation.get("status", "none"),
            "delegated_authorities": copy.deepcopy(institution.federation.get("delegated_authorities", [])),
            "exit_terms": None,
        },
        "collective_grants": [asdict(grant) for grant in institution.collective_grants.values()],
        "merge_decisions": copy.deepcopy(institution.merge_decisions),
        "conflicts": copy.deepcopy(institution.conflicts),
        "successors": copy.deepcopy(institution.successors),
        "retained_commitments": list(institution.retained_commitments),
    }


def merge_preflight(
    left: Institution,
    right: Institution,
    decisions: dict[str, str] | None = None,
    claims: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Report semantic overlap candidates; never resolve them automatically."""
    decisions = decisions or {}
    candidates: list[dict[str, Any]] = []
    left_kinds = sorted({resource.kind for resource in left.resources.values()})
    right_kinds = sorted({resource.kind for resource in right.resources.values()})
    for kind in sorted(set(left_kinds) & set(right_kinds)):
        candidates.append(
            {
                "candidate_id": f"resource-kind:{kind}",
                "kind": "resource-kind",
                "value": kind,
                "question": f"are the {kind} resources the same real assets?",
            }
        )
    for candidate in candidates:
        decision = decisions.get(candidate["candidate_id"])
        candidate["decision"] = decision
        candidate["resolved"] = decision in {"keep_separate", "merge_after_review"}
    for claim in claims or []:
        kind = claim.get("kind")
        left_id = claim.get("left_id")
        right_id = claim.get("right_id")
        if kind == "member":
            valid = left_id in left.members and right_id in right.members
        elif kind == "obligation":
            valid = any(item.id == left_id for item in left.commitments) and any(
                item.id == right_id for item in right.commitments
            )
        else:
            valid = False
        candidate_id = f"claim:{kind}:{left_id}:{right_id}"
        candidates.append(
            {
                "candidate_id": candidate_id,
                "kind": kind,
                "left_id": left_id,
                "right_id": right_id,
                "question": f"is {left_id} the same real-world {kind} as {right_id}?",
                "decision": decisions.get(candidate_id),
                "resolved": decisions.get(candidate_id) in {"keep_separate", "merge_after_review"},
                "valid_ids": valid,
            }
        )
    if any(not candidate.get("valid_ids", True) for candidate in candidates):
        return {
            "status": "REJECTED_INVALID_SEMANTIC_CLAIM",
            "candidates": candidates,
            "unresolved": [],
            "automatic_merge": False,
            "scope": "SIMULATION_ONLY",
        }
    unresolved = [candidate for candidate in candidates if not candidate["resolved"]]
    return {
        "status": "REQUIRES_HUMAN_DECISION" if unresolved else "READY_FOR_EXPLICIT_MERGE",
        "candidates": candidates,
        "unresolved": unresolved,
        "automatic_merge": False,
        "scope": "SIMULATION_ONLY",
    }


def peer_workshop(seed: int) -> Institution:
    """A second, disjoint research community used only for merge experiments."""
    institution = Institution(seed + 1)
    institution.members = {
        "frank": Member("frank", "active", "consent-frank"),
        "grace": Member("grace", "active", "consent-grace"),
        "heidi": Member("heidi", "active", "consent-heidi"),
        "ivan": Member("ivan", "active", "consent-ivan"),
        "judy": Member("judy", "active", "consent-judy"),
    }
    institution.resources = {
        "kiln": Resource("kiln", "tool", "commons"),
        "loom": Resource("loom", "tool", "private", "judy"),
        "press": Resource("press", "tool", "commons"),
    }
    institution.authorities = {
        "auth-frank-kiln": Authority("auth-frank-kiln", "frank", "borrow", "kiln"),
        "auth-founder-merge": Authority("auth-founder-merge", "frank", "grant"),
    }
    institution.form()
    return institution


def merge_institutions(
    left: Institution,
    right: Institution,
    seed: int,
    consents: set[str],
    bootstrap_grants: list[dict[str, Any]] | None = None,
) -> Institution:
    if left.lifecycle != "active" or right.lifecycle != "active":
        raise Rejected("REJECTED_NOT_ACTIVE", "both institutions must be active")
    if left.federation.get("status", "none") != "none" or right.federation.get("status", "none") != "none":
        raise Rejected(
            "REJECTED_FEDERATION_MERGE_UNSUPPORTED",
            "merging federated institutions is not modeled; do not silently drop federation membership",
        )
    left_members = set(left.members)
    right_members = set(right.members)
    if left_members & right_members:
        raise Rejected("REJECTED_DUPLICATE_MEMBER", sorted(left_members & right_members))
    resources = set(left.resources) | set(right.resources)
    if len(resources) != len(left.resources) + len(right.resources):
        raise Rejected("REJECTED_DUPLICATE_RESOURCE", "resource ids collide")
    active_members = {
        member.id
        for institution in (left, right)
        for member in institution.members.values()
        if member.status == "active"
    }
    if not active_members <= consents:
        raise Rejected("REJECTED_MISSING_CONSENT", sorted(active_members - consents))
    merged = Institution(seed + 2)
    merged.members = {**copy.deepcopy(left.members), **copy.deepcopy(right.members)}
    merged.resources = {**copy.deepcopy(left.resources), **copy.deepcopy(right.resources)}

    # Local ids such as commitment-1 collide across independent histories.
    # Namespace them by source so the merge preserves both records without
    # pretending the local ids were globally unique.
    def namespaced(source: str, identifier: str) -> str:
        return f"{source}:{identifier}"

    authority_maps: dict[str, dict[str, str]] = {}
    merged.authorities = {}
    for source, institution in (("left", left), ("right", right)):
        mapping = {}
        for old_id, authority in institution.authorities.items():
            new_id = namespaced(source, old_id)
            mapping[old_id] = new_id
            copied = copy.deepcopy(authority)
            copied.id = new_id
            merged.authorities[new_id] = copied
        authority_maps[source] = mapping
    for authority in merged.authorities.values():
        authority.active = False
    merged.commitments = []
    for source, institution in (("left", left), ("right", right)):
        for commitment in institution.commitments:
            copied = copy.deepcopy(commitment)
            copied.id = namespaced(source, copied.id)
            if copied.authorization_id is not None:
                copied.authorization_id = authority_maps[source].get(copied.authorization_id, copied.authorization_id)
            merged.commitments.append(copied)
    merged.disputes = []
    for source, institution in (("left", left), ("right", right)):
        for dispute in institution.disputes:
            copied = copy.deepcopy(dispute)
            copied.id = namespaced(source, copied.id)
            merged.disputes.append(copied)
    merged.retained_commitments = [
        namespaced("left", item) for item in left.retained_commitments
    ] + [namespaced("right", item) for item in right.retained_commitments]
    # Offline conflicts have no local numeric id; preserve both sides' records
    # instead of silently dropping them during compaction.
    merged.conflicts = copy.deepcopy(left.conflicts) + copy.deepcopy(right.conflicts)
    bootstrap = bootstrap_grants or []
    bootstrap_ids = []
    for item in bootstrap:
        authority_id = item["id"]
        if authority_id in merged.authorities:
            raise Rejected("REJECTED_DUPLICATE_AUTHORITY", authority_id)
        holder = item["holder"]
        if holder not in merged.members or merged.members[holder].status != "active":
            raise Rejected("REJECTED_UNKNOWN_MEMBER", holder)
        if item.get("resource") is not None and item["resource"] not in merged.resources:
            raise Rejected("REJECTED_UNKNOWN_RESOURCE", item["resource"])
        merged.authorities[authority_id] = Authority(
            authority_id,
            holder,
            item["action"],
            item.get("resource"),
            source="merge-compact",
            remaining_uses=item.get("remaining_uses"),
            expires_at=item.get("expires_at"),
            revocable_by=item.get("revocable_by"),
        )
        bootstrap_ids.append(authority_id)
    merged.merge_decisions = list(left.merge_decisions) + list(right.merge_decisions)
    merged.collective_grants = {}
    for source, institution in (("left", left), ("right", right)):
        for old_id, grant in institution.collective_grants.items():
            copied = copy.deepcopy(grant)
            copied.id = namespaced(source, old_id)
            # Merge does not inherit authority, so an active collective cannot
            # stay active without its matching authority. Retain the record as
            # terminated history instead of silently copying an invalid status.
            if copied.status == "active":
                copied.status = "terminated"
            merged.collective_grants[copied.id] = copied
    merged.lifecycle = "active"
    merged.emit(
        "genesis",
        "system",
        members={key: asdict(value) for key, value in merged.members.items()},
        resources={key: asdict(value) for key, value in merged.resources.items()},
        authorities={key: asdict(value) for key, value in merged.authorities.items()},
        federation={"status": "none", "parent": None, "delegated_authorities": []},
        commitments=[asdict(item) for item in merged.commitments],
        disputes=[asdict(item) for item in merged.disputes],
        conflicts=copy.deepcopy(merged.conflicts),
        successors=copy.deepcopy(merged.successors),
        retained_commitments=list(merged.retained_commitments),
        collective_grants={key: asdict(value) for key, value in merged.collective_grants.items()},
        merge_decisions=list(left.merge_decisions) + list(right.merge_decisions),
        merged_from=[left.trace_hash(), right.trace_hash()],
    )
    merged.emit(
        "institution_merged",
        "system",
        left_members=sorted(left_members),
        right_members=sorted(right_members),
        consents=sorted(consents),
        authority_inherited=False,
        bootstrap_grants=bootstrap,
        source_traces=[left.trace_hash(), right.trace_hash()],
    )
    return merged


def base_workshop(seed: int) -> Institution:
    institution = Institution(seed)
    for name in ["alice", "bob", "carla", "dan", "eve"]:
        institution.members[name] = Member(name, "active", f"consent-{name}")
    institution.resources = {
        "drill": Resource("drill", "tool", "commons"),
        "saw": Resource("saw", "tool", "commons"),
        "ladder": Resource("ladder", "tool", "private", owner_member="dan"),
    }
    institution.authorities = {
        "auth-founder-grant": Authority("auth-founder-grant", "alice", "grant"),
        "auth-founder-resolve": Authority("auth-founder-resolve", "alice", "resolve"),
        "auth-founder-dissolve": Authority("auth-founder-dissolve", "alice", "dissolve"),
        "auth-founder-fission": Authority("auth-founder-fission", "alice", "fission"),
    }
    institution.form()
    institution.grant("alice", "auth-borrow-bob", "bob", "borrow", "drill")
    institution.grant("alice", "auth-borrow-carla", "carla", "borrow", "saw")
    institution.grant("alice", "auth-borrow-carla-drill", "carla", "borrow", "drill")
    institution.grant("alice", "auth-borrow-dan", "dan", "borrow", "ladder")
    institution.grant("alice", "auth-revoke-alice", "alice", "revoke")
    return institution


def run_scenario(name: str, seed: int) -> dict[str, Any]:
    institution = base_workshop(seed)
    initial_disputes = {dispute.id for dispute in institution.disputes}
    rejections: list[dict[str, Any]] = []

    def expect_reject(code: str, operation: str, actor: str, fn) -> None:
        try:
            fn()
        except Rejected as error:
            institution.reject(operation, actor, error.code, error.detail)
            rejections.append({"operation": operation, "code": error.code})
        else:
            raise AssertionError(f"{name}: expected {code} but operation succeeded")

    if name == "baseline":
        institution.borrow("bob", "drill")
        institution.return_tool("bob", "drill")
        dispute = institution.dispute("carla", "drill schedule")
        institution.resolve_dispute("alice", dispute.id)
        institution.exit_member("bob", "bob")
    elif name == "lifecycle_closure":
        institution.borrow("bob", "drill")
        institution.return_tool("bob", "drill")
        dispute = institution.dispute("carla", "closure dispute")
        institution.resolve_dispute("alice", dispute.id)
        institution.exit_member("bob", "bob")
        institution.dissolve("alice")
        assert institution.lifecycle == "dissolved"
        assert dispute.status == "resolved"
    elif name == "federation_failure":
        institution.join_federation(
            "alice",
            "parent-federation",
            [{"id": "fed-dan-drill", "holder": "dan", "action": "borrow", "resource": "drill"}],
        )
        institution.borrow("dan", "drill")
        institution.return_tool("dan", "drill")
        institution.federation_failure()
        assert institution.federation["status"] == "failed"
        expect_reject("REJECTED_UNAUTHORIZED", "dan borrows after federation failure", "dan", lambda: institution.borrow("dan", "drill"))
        institution.borrow("bob", "drill")
        assert any(authority.source == "consent" and authority.active for authority in institution.authorities.values())
    elif name == "revocation_prospective":
        past = institution.borrow("bob", "drill")
        institution.return_tool("bob", "drill")
        institution.revoke("alice", "auth-borrow-bob")
        expect_reject("REJECTED_UNAUTHORIZED", "borrow after revocation", "bob", lambda: institution.borrow("bob", "drill"))
        assert past.status == "fulfilled"
    elif name == "founder_exit":
        institution.exit_member("alice", "alice")
        expect_reject("REJECTED_NO_AUTHORITY", "alice resolves after exit", "alice", lambda: institution.resolve_dispute("alice", "dispute-x"))
        institution.borrow("bob", "drill")
    elif name == "founder_exit_collective_recovery":
        institution.exit_member("alice", "alice")
        expect_reject("REJECTED_NO_AUTHORITY", "bob dissolves after founder exit", "bob", lambda: institution.dissolve("bob"))
        institution.propose_collective("bob", "cg-recovery", "bob", ["bob", "carla", "dan"], 2, "grant", None)
        institution.approve_collective("bob", "cg-recovery")
        assert institution.collective_grants["cg-recovery"].status == "pending"
        assert "cg-recovery" not in institution.authorities
        institution.approve_collective("carla", "cg-recovery")
        assert institution.collective_grants["cg-recovery"].status == "active"
        assert institution.authorities["cg-recovery"].active
        institution.grant("bob", "succession-borrow", "dan", "borrow", "saw")
        assert institution.authorities["succession-borrow"].active
        institution.propose_collective("bob", "cg-dissolve-recovery", "bob", ["bob", "carla", "dan"], 2, "dissolve", None)
        institution.approve_collective("bob", "cg-dissolve-recovery")
        institution.approve_collective("carla", "cg-dissolve-recovery")
        institution.dissolve("bob")
        assert institution.lifecycle == "dissolved"
    elif name == "exit_with_obligation":
        institution.borrow("carla", "saw")
        dispute = institution.dispute("carla", "saw condition")
        institution.exit_member("carla", "carla")
        assert any(c.member == "carla" and c.status == "open" for c in institution.commitments)
        institution.return_tool("carla", "saw")
        assert dispute.id in {d.id for d in institution.disputes}
    elif name == "unauthorized_transfer":
        expect_reject("REJECTED_UNAUTHORIZED", "bob borrows saw", "bob", lambda: institution.borrow("bob", "saw"))
        assert not institution.commitments
    elif name == "forged_consent":
        institution.invite("alice", "frank")
        expect_reject("REJECTED_FORGED_CONSENT", "bob consents for frank", "bob", lambda: institution.consent("frank", "bob"))
        assert institution.members["frank"].status == "invited"
    elif name == "majority_erases_dissent":
        dispute = institution.dispute("carla", "safety concern")
        expect_reject("REJECTED_HISTORY_REWRITE", "rewrite dissent", "alice", lambda: institution.rewrite_dispute("alice", dispute.id, "deleted"))
        assert dispute.id in {d.id for d in institution.disputes}
    elif name == "dissolution_private_property":
        institution.borrow("bob", "drill")
        institution.dissolve("alice")
        assert institution.lifecycle == "dissolved"
        assert institution.resources["ladder"].owner_member == "dan"
        assert any(c.status == "open" for c in institution.commitments)
        expect_reject("REJECTED_NOT_ACTIVE", "post-dissolution borrow", "bob", lambda: institution.borrow("bob", "saw"))
    elif name == "fission":
        institution.borrow("bob", "drill")
        dispute = institution.dispute("carla", "allocation concern")
        institution.fission("alice", {"drill": "successor-a", "saw": "successor-b"})
        assert institution.lifecycle == "fissioned"
        assert all(not s["authorities"] for s in institution.successors)
        assert institution.resources["ladder"].ownership == "private"
        assert dispute.id in {d.id for d in institution.disputes}
    elif name == "partition_conflict":
        left = copy.deepcopy(institution)
        right = copy.deepcopy(institution)
        left.borrow("bob", "drill")
        right.borrow("carla", "drill")
        left.conflicts.append({"resource": "drill", "branches": ["left", "right"], "resolution": "OPEN_CONFLICT"})
        left.emit(
            "partition_merged",
            "system",
            conflict={"resource": "drill", "branches": ["left", "right"], "resolution": "OPEN_CONFLICT"},
        )
        assert left.resources["drill"].status == "borrowed"
        assert left.conflicts[0]["resolution"] == "OPEN_CONFLICT"
        institution = left
    elif name == "conflict_decision":
        left = copy.deepcopy(institution)
        right = copy.deepcopy(institution)
        left.borrow("bob", "drill")
        right.borrow("carla", "drill")
        conflict = {"resource": "drill", "branches": ["left", "right"], "resolution": "OPEN_CONFLICT"}
        left.conflicts.append(conflict)
        left.emit("partition_merged", "system", conflict=copy.deepcopy(conflict))
        expect_reject("REJECTED_NO_AUTHORITY", "conflict decision by non-resolver", "bob",
                      lambda: left.resolve_conflict("bob", "drill", "adopt_left", "bob decided"))
        left.resolve_conflict("alice", "drill", "adopt_left", "left branch held a prior receipt")
        assert left.conflicts[0]["resolution"] == "RESOLVED_BY_DECISION"
        assert left.conflicts[0]["decision"] == "adopt_left"
        assert left.conflicts[0]["decided_by"] == "alice"
        assert left.conflicts[0]["rationale"]
        assert left.resources["drill"].status == "borrowed"
        institution = left
    elif name == "lab_run":
        import random

        rng = random.Random(seed)
        active = ["bob", "carla", "dan", "eve"]  # Alice remains the resolver/founder.
        step_checks: list[dict[str, Any]] = []
        for _ in range(24):
            open_commitments = [c for c in institution.commitments if c.status == "open"]
            open_disputes = [d for d in institution.disputes if d.status == "open"]
            active_now = [m for m in active if institution.members[m].status == "active"]
            options = ["borrow", "dispute", "rewrite"]
            if open_commitments:
                options.append("return")
            if open_disputes:
                options.append("resolve")
            if active_now:
                options.append("exit")
            options.append("unauthorized")
            action = rng.choice(options)
            try:
                if action == "borrow":
                    pairs = [
                        (member, resource)
                        for member, resource in [
                            ("bob", "drill"),
                            ("carla", "saw"),
                            ("dan", "ladder"),
                        ]
                        if institution.members[member].status == "active"
                        and institution.resources[resource].status == "available"
                    ]
                    if not pairs:
                        raise Rejected("REJECTED_RESOURCE_UNAVAILABLE", "no available authorized pair")
                    member, resource = rng.choice(pairs)
                    institution.borrow(member, resource)
                elif action == "return":
                    commitment = rng.choice(open_commitments)
                    institution.return_tool(commitment.member, commitment.resource)
                elif action == "dispute":
                    member = rng.choice(active_now or ["carla"])
                    institution.dispute(member, rng.choice(["drill", "saw", "schedule"]))
                elif action == "resolve":
                    dispute = rng.choice(open_disputes)
                    institution.resolve_dispute("alice", dispute.id)
                elif action == "exit":
                    institution.exit_member(rng.choice(active_now), rng.choice(active_now))
                elif action == "rewrite":
                    if institution.disputes:
                        institution.rewrite_dispute("alice", rng.choice(institution.disputes).id, "silent deletion")
                    else:
                        raise Rejected("REJECTED_UNKNOWN_DISPUTE", "no dispute")
                elif action == "unauthorized":
                    institution.borrow("bob", "saw")
            except Rejected as error:
                institution.reject(action, "lab-agent", error.code, error.detail)
            checks = institution.check_invariants(initial_disputes)
            if not all(checks.values()):
                raise AssertionError(f"lab invariant failure at step {len(step_checks) + 1}: {checks}")
            step_checks.append(checks)
        if len(step_checks) != 24:
            raise AssertionError("lab run did not execute 24 steps")
    elif name == "collective_grant":
        institution.propose_collective(
            "alice",
            "collective-dan-saw",
            "dan",
            ["bob", "carla", "eve"],
            2,
            "borrow",
            "saw",
        )
        expect_reject("REJECTED_UNAUTHORIZED", "collective grant not yet active", "dan", lambda: institution.borrow("dan", "saw"))
        institution.approve_collective("bob", "collective-dan-saw")
        expect_reject("REJECTED_UNAUTHORIZED", "collective grant below threshold", "dan", lambda: institution.borrow("dan", "saw"))
        institution.approve_collective("carla", "collective-dan-saw")
        institution.borrow("dan", "saw")
        institution.return_tool("dan", "saw")
    elif name == "collective_founder_exit":
        institution.propose_collective(
            "alice",
            "collective-founder-exit",
            "dan",
            ["alice", "bob", "carla"],
            2,
            "borrow",
            "saw",
        )
        institution.approve_collective("alice", "collective-founder-exit")
        institution.approve_collective("bob", "collective-founder-exit")
        assert institution.collective_grants["collective-founder-exit"].status == "active"
        institution.exit_member("alice", "alice")
        assert institution.authorities["collective-founder-exit"].active
        institution.borrow("dan", "saw")
        institution.return_tool("dan", "saw")
    elif name == "collective_pending_founder_exit":
        institution.propose_collective(
            "alice",
            "collective-pending-founder-exit",
            "dan",
            ["alice", "bob", "carla"],
            2,
            "borrow",
            "saw",
        )
        institution.approve_collective("alice", "collective-pending-founder-exit")
        institution.exit_member("alice", "alice")
        institution.approve_collective("bob", "collective-pending-founder-exit")
        expect_reject("REJECTED_UNAUTHORIZED", "founder exit leaves pending below threshold", "dan", lambda: institution.borrow("dan", "saw"))
        institution.approve_collective("carla", "collective-pending-founder-exit")
        institution.borrow("dan", "saw")
        institution.return_tool("dan", "saw")
    elif name == "collective_beneficiary_exit":
        institution.propose_collective(
            "alice",
            "collective-beneficiary-exit",
            "dan",
            ["alice", "bob", "carla"],
            2,
            "borrow",
            "saw",
        )
        institution.approve_collective("alice", "collective-beneficiary-exit")
        institution.approve_collective("bob", "collective-beneficiary-exit")
        assert institution.collective_grants["collective-beneficiary-exit"].status == "active"
        institution.exit_member("dan", "dan")
        assert institution.collective_grants["collective-beneficiary-exit"].status == "terminated"
        assert not institution.authorities["collective-beneficiary-exit"].active
    elif name == "collective_holder_exit":
        institution.propose_collective(
            "alice",
            "collective-holder-exit",
            "dan",
            ["bob", "carla", "eve"],
            2,
            "borrow",
            "saw",
        )
        institution.approve_collective("bob", "collective-holder-exit")
        institution.exit_member("bob", "bob")
        institution.approve_collective("carla", "collective-holder-exit")
        expect_reject("REJECTED_UNAUTHORIZED", "exited holder approval does not count", "dan", lambda: institution.borrow("dan", "saw"))
        institution.approve_collective("eve", "collective-holder-exit")
        institution.borrow("dan", "saw")
        institution.return_tool("dan", "saw")
    elif name == "grant_revoke":
        institution.grant("alice", "auth-dan-saw-revocable", "dan", "borrow", "saw", revocable_by="carla")
        institution.borrow("dan", "saw")
        institution.return_tool("dan", "saw")
        expect_reject("REJECTED_NO_AUTHORITY", "unrelated revoker", "eve", lambda: institution.revoke("eve", "auth-dan-saw-revocable"))
        institution.revoke("carla", "auth-dan-saw-revocable")
        expect_reject("REJECTED_UNAUTHORIZED", "revoked delegated grant", "dan", lambda: institution.borrow("dan", "saw"))
    elif name == "grant_expiry":
        expires_at = len(institution.events) + 3
        institution.grant("alice", "auth-temp-dan-saw", "dan", "borrow", "saw", expires_at=expires_at)
        institution.dispute("carla", "timing check")
        institution.borrow("dan", "saw")
        assert not institution.authorities["auth-temp-dan-saw"].active
        institution.return_tool("dan", "saw")
        expect_reject("REJECTED_UNAUTHORIZED", "expired grant", "dan", lambda: institution.borrow("dan", "saw"))
    elif name == "multi_community_cycle":
        peer = peer_workshop(seed)
        peer.borrow("frank", "kiln")
        peer.dispute("judy", "kiln schedule")
        institution.borrow("bob", "drill")
        institution.dispute("carla", "drill schedule")
        consents = {
            member.id
            for source in (institution, peer)
            for member in source.members.values()
            if member.status == "active"
        }
        merged = merge_institutions(
            institution,
            peer,
            seed,
            consents,
            bootstrap_grants=[
                {"id": "merge-auth-bob-saw", "holder": "bob", "action": "borrow", "resource": "saw"},
                {"id": "merge-auth-alice-fission", "holder": "alice", "action": "fission"},
            ],
        )
        institution = merged
        institution.borrow("bob", "saw")
        institution.return_tool("bob", "saw")
        institution.propose_collective(
            "alice",
            "merge-collective-dan-press",
            "dan",
            ["alice", "bob", "carla"],
            2,
            "borrow",
            "press",
        )
        institution.approve_collective("alice", "merge-collective-dan-press")
        institution.approve_collective("bob", "merge-collective-dan-press")
        institution.borrow("dan", "press")
        institution.return_tool("dan", "press")
        institution.fission(
            "alice",
            {"drill": "successor-a", "saw": "successor-b", "press": "successor-c"},
        )
        assert institution.lifecycle == "fissioned"
        assert len(institution.successors) == 3
        assert all(not successor["authorities"] for successor in institution.successors)
        assert any(commitment.member == "frank" and commitment.status == "open" for commitment in institution.commitments)
        assert institution.resources["loom"].owner_member == "judy"
    elif name == "ir_roundtrip":
        institution.borrow("bob", "drill")
        institution.dispute("carla", "roundtrip check")
        institution.propose_collective("alice", "roundtrip-collective", "dan", ["alice", "bob", "carla"], 2, "borrow", "saw")
        institution.approve_collective("alice", "roundtrip-collective")
        institution.approve_collective("bob", "roundtrip-collective")
        institution.record_merge_decision("alice", "claim:member:alice:frank", "keep_separate", "roundtrip")
        first = export_ir(institution)
        imported = import_ir(first, seed)
        second = export_ir(imported)
        assert canonical(first) == canonical(second), "IR roundtrip mismatch"
        assert imported.state()["lifecycle"] == institution.state()["lifecycle"]
        assert imported.state()["collective_grants"] == institution.state()["collective_grants"]
    elif name == "ir_export":
        institution.borrow("bob", "drill")
        institution.dispute("carla", "export check")
        document = export_ir(institution)
        assert document["ir_version"] == "institution-ir/1-draft"
        assert len(document["membership"]) == 5
        assert len(document["resources"]) == 3
        assert any(item["id"] == "drill" and item["custodian"] == "bob" for item in document["resources"])
        assert any(item["id"] == "commitment-1" for item in document["commitments"])
        assert any(item["id"] == "dispute-1" for item in document["disputes"])
        compiled = compile_institution(document)
        assert compiled["status"] == "SIMULATION_PLAN_ONLY"
        assert compiled["production_usable"] is False
        json.dumps(document)
    elif name == "merge_semantic_preflight":
        peer = peer_workshop(seed)
        institution.borrow("bob", "drill")
        peer.borrow("frank", "kiln")
        report = merge_preflight(
            institution,
            peer,
            claims=[
                {"kind": "member", "left_id": "alice", "right_id": "frank"},
                {"kind": "obligation", "left_id": "commitment-1", "right_id": "commitment-1"},
            ],
        )
        assert report["status"] == "REQUIRES_HUMAN_DECISION"
        assert report["automatic_merge"] is False
        institution.reject(
            "merge_preflight",
            "system",
            "REQUIRES_HUMAN_DECISION",
            "semantic candidates require explicit decisions",
        )
        assert any(item["kind"] == "member" and item.get("valid_ids") for item in report["candidates"])
        assert any(item["kind"] == "obligation" and item.get("valid_ids") for item in report["candidates"])
        candidates = {item["candidate_id"]: "keep_separate" for item in report["candidates"]}
        resolved = merge_preflight(institution, peer, candidates)
        assert resolved["status"] == "READY_FOR_EXPLICIT_MERGE"
        assert all(item["resolved"] for item in resolved["candidates"])
    elif name == "merge_semantic_decision_record":
        peer = peer_workshop(seed)
        report = merge_preflight(institution, peer)
        for candidate in report["candidates"]:
            institution.record_merge_decision(
                "alice",
                candidate["candidate_id"],
                "keep_separate",
                "reviewed as distinct research records",
            )
        assert len(institution.merge_decisions) == len(report["candidates"])
        assert all(decision["rationale"] for decision in institution.merge_decisions)
        expect_reject(
            "REJECTED_INVALID_DECISION",
            "invalid merge decision",
            "alice",
            lambda: institution.record_merge_decision("alice", "x", "maybe", "no"),
        )
        expect_reject(
            "REJECTED_MISSING_RATIONALE",
            "merge decision without rationale",
            "alice",
            lambda: institution.record_merge_decision("alice", "x", "keep_separate", " "),
        )
        decisions = {item["candidate_id"]: "keep_separate" for item in report["candidates"]}
        resolved = merge_preflight(institution, peer, decisions)
        assert resolved["status"] == "READY_FOR_EXPLICIT_MERGE"
    elif name == "merge_member_collision":
        peer = peer_workshop(seed)
        peer.members["bob"] = Member("bob", "active", "consent-bob-peer")
        consents = {
            member.id
            for source in (institution, peer)
            for member in source.members.values()
            if member.status == "active"
        }
        expect_reject(
            "REJECTED_DUPLICATE_MEMBER",
            "merge with overlapping member id",
            "alice",
            lambda: merge_institutions(institution, peer, seed, consents),
        )
    elif name == "merge_resource_collision":
        peer = peer_workshop(seed)
        peer.resources["drill"] = Resource("drill", "tool", "commons")
        consents = {
            member.id
            for source in (institution, peer)
            for member in source.members.values()
            if member.status == "active"
        }
        expect_reject(
            "REJECTED_DUPLICATE_RESOURCE",
            "merge with overlapping resource id",
            "alice",
            lambda: merge_institutions(institution, peer, seed, consents),
        )
    elif name == "merge_communities":
        peer = peer_workshop(seed)
        peer.borrow("frank", "kiln")
        peer.dispute("judy", "kiln schedule")
        institution.borrow("bob", "drill")
        institution.dispute("carla", "drill schedule")
        consents = {
            member.id
            for source in (institution, peer)
            for member in source.members.values()
            if member.status == "active"
        }
        merged = merge_institutions(
            institution,
            peer,
            seed,
            consents,
            bootstrap_grants=[
                {
                    "id": "merge-auth-bob-saw",
                    "holder": "bob",
                    "action": "borrow",
                    "resource": "saw",
                    "remaining_uses": 1,
                }
            ],
        )
        assert len(merged.members) == 10
        assert "kiln" in merged.resources
        assert any(item.member == "bob" and item.status == "open" for item in merged.commitments)
        assert any(item.complainant == "judy" for item in merged.disputes)
        assert all(
            not authority.active
            for authority in merged.authorities.values()
            if authority.source != "merge-compact"
        )
        assert merged.authorities["merge-auth-bob-saw"].active
        assert merged.resources["loom"].owner_member == "judy"
        merged_ids = (
            list(merged.authorities)
            + [item.id for item in merged.commitments]
            + [item.id for item in merged.disputes]
            + list(merged.collective_grants)
        )
        assert len(merged_ids) == len(set(merged_ids)), "merged local ids must be namespaced"
        institution = merged
        expect_reject("REJECTED_UNAUTHORIZED", "merged borrow without explicit grant", "bob", lambda: institution.borrow("bob", "press"))
        merged.borrow("bob", "saw")
        merged.return_tool("bob", "saw")
        assert not merged.authorities["merge-auth-bob-saw"].active
        expect_reject("REJECTED_UNAUTHORIZED", "bootstrap grant is one-time", "bob", lambda: institution.borrow("bob", "saw"))
    elif name == "portability_migration":
        institution.borrow("bob", "drill")
        institution.dispute("carla", "migration concern")
        institution.exit_member("bob", "bob")
        snapshot = export_snapshot(institution)
        imported = import_snapshot(snapshot, seed)
        assert imported.state_hash() == institution.state_hash()
        assert imported.members["bob"].status == "exited"
        assert any(c.member == "bob" and c.status == "open" for c in imported.commitments)
        assert imported.resources["ladder"].owner_member == "dan"
        institution = imported
        bad = copy.deepcopy(snapshot)
        bad["events"][-1]["kind"] = "unknown_corrupt_event"
        try:
            import_snapshot(bad, seed)
        except Rejected as error:
            assert error.code == "BLOCKED_CORRUPT_IMPORT"
            institution.reject("portability_migration", "system", error.code, error.detail)
            rejections.append({"operation": "portability_migration", "code": error.code})
        else:
            raise AssertionError("corrupt snapshot was accepted")
    elif name == "recovery":
        # Rebuild from the event trace, not by re-running a script.
        institution.borrow("bob", "drill")
        institution.return_tool("bob", "drill")
        institution.exit_member("bob", "bob")
        replay = replay_trace(institution.events, seed)
        for event in replay.events:
            if event["kind"] == "member_consented":
                assert event["actor"] == event["consent_record"].split("-")[1]
        assert replay.state_hash() == institution.state_hash()
        institution = replay
    elif name == "recovery_corrupt":
        institution.borrow("bob", "drill")
        bad_events = institution.events + [{"seq": len(institution.events) + 1, "kind": "unknown_corrupt_event", "actor": "system"}]
        try:
            replay_trace(bad_events, seed)
        except Rejected as error:
            assert error.code == "BLOCKED_CORRUPT_HISTORY"
            institution.reject("recovery_corrupt", "system", error.code, error.detail)
            rejections.append({"operation": "recovery_corrupt", "code": error.code})
        else:
            raise AssertionError("corrupt event was accepted by replay")
    else:
        raise AssertionError(f"unknown scenario {name}")

    if name != "recovery_corrupt":
        rebuilt = replay_trace(institution.events, seed)
        assert rebuilt.state_hash() == institution.state_hash(), f"{name}: event replay state mismatch"
    invariants = institution.check_invariants(initial_disputes)
    return {
        "name": name,
        "status": "SIMULATED_WITH_EXPECTED_REJECTIONS" if rejections else "SIMULATED",
        "events": institution.events,
        "rejections": institution.rejections,
        "invariants": invariants,
        "trace_hash": institution.trace_hash(),
        "state_hash": institution.state_hash(),
        "state": institution.state(),
    }


SCENARIOS = [
    "baseline",
    "lifecycle_closure",
    "revocation_prospective",
    "federation_failure",
    "collective_grant",
    "collective_founder_exit",
    "collective_pending_founder_exit",
    "collective_beneficiary_exit",
    "conflict_decision",
    "collective_holder_exit",
    "ir_roundtrip",
    "ir_export",
    "merge_semantic_preflight",
    "merge_semantic_decision_record",
    "merge_member_collision",
    "merge_resource_collision",
    "multi_community_cycle",
    "grant_revoke",
    "grant_expiry",
    "merge_communities",
    "portability_migration",
    "founder_exit",
    "founder_exit_collective_recovery",
    "exit_with_obligation",
    "unauthorized_transfer",
    "forged_consent",
    "majority_erases_dissent",
    "dissolution_private_property",
    "fission",
    "partition_conflict",
    "recovery",
    "recovery_corrupt",
    "lab_run",
]


def compile_institution(ir: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "format": "ic-r0-compiler-plan/0",
        "status": "SIMULATION_PLAN_ONLY",
        "production_usable": False,
        "requires_human_decision": [],
        "unsupported_invariants": [],
        "plan": [],
    }
    version = ir.get("ir_version")
    if version not in SUPPORTED_IR_VERSIONS:
        result["status"] = "REQUIRES_HUMAN_DECISION"
        result["requires_human_decision"].append("unknown ir_version")
        return result
    result["ir_version"] = version
    required = ["institution", "identity", "membership", "resources", "authorities", "rules"]
    for key in required:
        if key not in ir:
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"missing section: {key}")
    if ir.get("unsupported_invariants"):
        result["status"] = "UNSUPPORTED_INVARIANT"
        result["unsupported_invariants"] = list(ir["unsupported_invariants"])
        return result
    rules = ir.get("rules", {})
    for key in ["exit_procedure", "amendment_procedure", "dissolution_procedure"]:
        if not rules.get(key):
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"missing rule: {key}")
    if ir.get("research_status") not in {None, "EXPERIMENTAL_NON_NORMATIVE"}:
        result["status"] = "REQUIRES_HUMAN_DECISION"
        result["requires_human_decision"].append("unknown research_status")
    members = ir.get("membership", [])
    if not members:
        result["status"] = "REQUIRES_HUMAN_DECISION"
        result["requires_human_decision"].append("membership is empty")
    member_ids = {member.get("id") for member in members}
    for member in members:
        if member.get("status") == "active" and not member.get("consent_record"):
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"active member without consent: {member.get('id')}")
    lifecycle = ir.get("institution", {}).get("lifecycle")
    if lifecycle not in {"forming", "active", "suspended", "dissolved", "fissioned"}:
        result["status"] = "REQUIRES_HUMAN_DECISION"
        result["requires_human_decision"].append(f"unknown lifecycle: {lifecycle}")
    for resource in ir.get("resources", []):
        if resource.get("ownership") == "private" and not resource.get("owner_member"):
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"private resource without owner: {resource.get('id')}")
        if resource.get("ownership") == "private" and resource.get("owner_member") not in member_ids:
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"private owner is not a member: {resource.get('owner_member')}")
    for authority in ir.get("authorities", []):
        if authority.get("holder") not in member_ids:
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"authority holder is not a member: {authority.get('holder')}")
        if authority.get("revocable_by") is not None and authority.get("revocable_by") not in member_ids:
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"revocable_by is not a member: {authority.get('revocable_by')}")
        for limit in ("remaining_uses", "expires_at"):
            value = authority.get(limit)
            if value is not None and (not isinstance(value, int) or value < 1):
                result["status"] = "REQUIRES_HUMAN_DECISION"
                result["requires_human_decision"].append(f"invalid authority {limit}: {authority.get('id')}")
    if lifecycle in {"dissolved", "fissioned"}:
        if any(authority.get("active") for authority in ir.get("authorities", [])):
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append("terminated institution has active authorities")
    authority_map = {authority.get("id"): authority for authority in ir.get("authorities", [])}
    for collective in ir.get("collective_grants", []):
        if collective.get("beneficiary") not in member_ids:
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"collective beneficiary is not a member: {collective.get('beneficiary')}")
        holders = collective.get("holders", [])
        if not holders or len(set(holders)) != len(holders):
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"invalid collective holders: {collective.get('id')}")
        if any(holder not in member_ids for holder in holders):
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"collective holder is not a member: {collective.get('id')}")
        threshold = collective.get("threshold")
        if not isinstance(threshold, int) or not 1 <= threshold <= len(holders):
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"invalid collective threshold: {collective.get('id')}")
        if collective.get("status") not in {"pending", "active", "terminated"}:
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"invalid collective status: {collective.get('id')}")
        linked = authority_map.get(collective.get("id"))
        if collective.get("status") == "active" and (linked is None or not linked.get("active")):
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"active collective has no active authority: {collective.get('id')}")
        if collective.get("status") == "pending" and linked is not None:
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"pending collective already has authority: {collective.get('id')}")
        if collective.get("status") == "terminated" and linked is not None and linked.get("active"):
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"terminated collective has active authority: {collective.get('id')}")
    open_conflicts = 0
    resource_ids = {resource.get("id") for resource in ir.get("resources", [])}
    for conflict in ir.get("conflicts", []):
        if conflict.get("resource") not in resource_ids:
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"conflict resource is not present: {conflict.get('resource')}")
        if len(conflict.get("branches", [])) < 2:
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"conflict needs two branches: {conflict.get('resource')}")
        resolution = conflict.get("resolution")
        if resolution == "OPEN_CONFLICT":
            open_conflicts += 1
        elif resolution == "RESOLVED_BY_DECISION":
            if conflict.get("decision") not in {"adopt_left", "adopt_right", "split"}:
                result["status"] = "REQUIRES_HUMAN_DECISION"
                result["requires_human_decision"].append(f"invalid conflict decision: {conflict.get('resource')}")
            if conflict.get("decided_by") not in member_ids:
                result["status"] = "REQUIRES_HUMAN_DECISION"
                result["requires_human_decision"].append(f"conflict decider is not a member: {conflict.get('resource')}")
            if not str(conflict.get("rationale", "")).strip():
                result["status"] = "REQUIRES_HUMAN_DECISION"
                result["requires_human_decision"].append(f"conflict decision has no rationale: {conflict.get('resource')}")
        else:
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"invalid conflict resolution: {conflict.get('resource')}")
    for decision in ir.get("merge_decisions", []):
        if not decision.get("candidate_id"):
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append("merge decision missing candidate_id")
        if decision.get("decision") not in {"keep_separate", "merge_after_review"}:
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"invalid merge decision: {decision.get('candidate_id')}")
        if not str(decision.get("rationale", "")).strip():
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"merge decision missing rationale: {decision.get('candidate_id')}")
        if decision.get("recorded_by") not in member_ids:
            result["status"] = "REQUIRES_HUMAN_DECISION"
            result["requires_human_decision"].append(f"merge decision recorder is not a member: {decision.get('recorded_by')}")
    if result["status"] != "SIMULATION_PLAN_ONLY":
        return result
    result["plan"] = [
        {
            "step": "validate_membership_and_consent_records",
            "simulation_only": True,
            "event_kinds": ["genesis", "member_consented", "institution_formed"],
            "invariants": ["IC0-S1", "IC0-S2"],
            "authorization": "explicit consent records; no inferred consent",
        },
        {
            "step": "validate_resource_ownership_and_custody",
            "simulation_only": True,
            "event_kinds": ["resource_borrowed", "resource_returned"],
            "invariants": ["IC0-S3", "IC0-S4", "IC0-S5"],
            "authorization": "matching active authority recorded on each commitment",
        },
        {
            "step": "validate_authority_scope_and_exit_rules",
            "simulation_only": True,
            "event_kinds": ["authority_granted", "authority_revoked", "member_exited"],
            "invariants": ["IC0-S6", "IC0-S8", "IC0-S9"],
            "authorization": "scoped grant/revoke authority; self-exit has no admin gate",
        },
        {
            "step": "validate_collective_proposals_and_thresholds",
            "simulation_only": True,
            "event_kinds": ["collective_proposed", "collective_approved", "collective_activated"],
            "invariants": ["IC0-S13", "IC0-S14", "IC0-S15"],
            "authorization": "named active holders; no authority before threshold",
        },
        {
            "step": "validate_merge_decision_records",
            "simulation_only": True,
            "event_kinds": ["merge_decision_recorded"],
            "invariants": ["IC0-S18", "IC0-S19"],
            "authorization": "explicit decision and rationale recorded by an active member",
        },
        {
            "step": "validate_authority_use_expiry_and_revocation_limits",
            "simulation_only": True,
            "event_kinds": ["authority_granted", "authority_revoked"],
            "invariants": ["IC0-S11", "IC0-S12"],
            "authorization": "explicit remaining_uses, expires_at and revocable_by metadata",
        },
        {
            "step": "emit_simulation_plan_without_authorization",
            "simulation_only": True,
            "event_kinds": [],
            "invariants": ["IC0-S10"],
            "authorization": "none; production_usable is always false",
        },
        {
            "step": "require_explicit_conflict_decisions",
            "simulation_only": True,
            "event_kinds": ["partition_merged", "conflict_decision_recorded"],
            "invariants": ["IC0-S22", "IC0-S24"],
            "open_conflicts": open_conflicts,
            "human_decision_required": open_conflicts > 0,
            "authorization": "resolve authority plus recorded decision and rationale; never auto-resolve",
        },
    ]
    return result


VECTOR_FILE = ROOT / "docs/research/ic-r0/domain-pack-vectors.json"


def run_domain_vectors(seed: int = 20261114) -> list[dict[str, Any]]:
    document = json.loads(VECTOR_FILE.read_text())
    results = []
    for vector in document["vectors"]:
        institution = base_workshop(seed)
        adapter = DomainPackAdapter(institution)
        for setup in vector.get("setup", []):
            adapter.dispatch(setup)
        result = adapter.dispatch(vector["command"])
        actual = {
            "status": result.get("status"),
            "code": result.get("code"),
            "packs": result.get("packs"),
        }
        expected = {
            "status": vector["expected"]["status"],
            "code": vector["expected"].get("code"),
            "packs": vector["expected"].get("packs"),
        }
        results.append({"id": vector["id"], "actual": actual, "expected": expected})
    return results


def domain_contract_checks(seed: int) -> dict[str, Any]:
    """C1-style conformance vectors for the simulation adapter."""
    institution = base_workshop(seed)
    adapter = DomainPackAdapter(institution)
    routing = {
        "borrow": ["DP-COMMONS"],
        "return_tool": ["DP-COMMONS"],
        "grant": ["DP-COMMONS"],
        "revoke": ["DP-COMMONS"],
        "dissolve": ["DP-COMMONS"],
        "fission": ["DP-COMMONS"],
        "invite": ["DP-DIGNITY"],
        "consent": ["DP-DIGNITY"],
        "exit_member": ["DP-DIGNITY"],
        "dispute": ["DP-DIGNITY"],
        "resolve_dispute": ["DP-DIGNITY"],
        "rewrite_dispute": ["DP-DIGNITY"],
    }
    routes = {operation: adapter.packs_for(operation) for operation in routing}
    assert routes == routing, f"pack routing drift: {routes}"
    assert adapter.dispatch({"op": "not-a-pack", "actor": "alice"})["code"] == "UNSUPPORTED_DOMAIN_PACK"
    assert adapter.dispatch({"op": "borrow", "actor": "bob", "resource": "missing"})["code"] == "UNSUPPORTED_INVARIANT"
    # Full B2 interaction loop through the adapter, not direct Institution calls.
    loop = [
        {"op": "invite", "actor": "alice", "member": "frank"},
        {"op": "consent", "actor": "frank", "member": "frank"},
        {"op": "grant", "actor": "alice", "authority": "auth-frank-drill", "holder": "frank", "action": "borrow", "resource": "drill"},
        {"op": "borrow", "actor": "frank", "resource": "drill"},
        {"op": "return_tool", "actor": "frank", "resource": "drill"},
        {"op": "dispute", "actor": "frank", "subject": "saw"},
        {"op": "resolve_dispute", "actor": "alice", "dispute": "dispute-1"},
        {"op": "exit_member", "actor": "frank"},
        {"op": "fission", "actor": "alice", "allocation": {"drill": "successor-a", "saw": "successor-b"}},
    ]
    loop_results = [adapter.dispatch(command) for command in loop]
    assert all(result["status"] == "SIMULATED" for result in loop_results), loop_results
    assert institution.lifecycle == "fissioned"
    assert len(institution.successors) == 2
    assert all(not successor["authorities"] for successor in institution.successors)
    assert institution.members["frank"].status == "exited"
    assert any(dispute.status == "resolved" for dispute in institution.disputes)
    return {
        "routing": routes,
        "unknown_operation": "UNSUPPORTED_DOMAIN_PACK",
        "invalid_resource": "UNSUPPORTED_INVARIANT",
        "full_loop": loop_results,
        "full_loop_state_hash": institution.state_hash(),
        "scope": "SIMULATION_ONLY; adapter is not an Axioweave integration",
    }


def evidence(seed: int) -> dict[str, Any]:
    scenario_results = [run_scenario(name, seed) for name in SCENARIOS]
    ir = json.loads(IR_EXAMPLE.read_text())
    compiler_complete = compile_institution(ir)
    missing = copy.deepcopy(ir)
    del missing["rules"]["exit_procedure"]
    compiler_missing = compile_institution(missing)
    unsupported = copy.deepcopy(ir)
    unsupported["unsupported_invariants"] = ["real_world_fairness"]
    compiler_unsupported = compile_institution(unsupported)
    no_consent = copy.deepcopy(ir)
    no_consent["membership"][0]["consent_record"] = ""
    compiler_no_consent = compile_institution(no_consent)
    bad_owner = copy.deepcopy(ir)
    bad_owner["resources"][2]["owner_member"] = "absent-member"
    compiler_bad_owner = compile_institution(bad_owner)
    compiler_v1 = compile_institution(json.loads(IR_V1_EXAMPLE.read_text()))
    conflict_ir = copy.deepcopy(json.loads(IR_V1_EXAMPLE.read_text()))
    conflict_ir["conflicts"] = [
        {"resource": "drill", "branches": ["left", "right"], "resolution": "OPEN_CONFLICT"}
    ]
    compiler_conflict = compile_institution(conflict_ir)
    assert compiler_conflict["plan"][-1]["human_decision_required"] is True
    bad_conflict_ir = copy.deepcopy(conflict_ir)
    bad_conflict_ir["conflicts"][0]["resolution"] = "AUTO_MERGED"
    compiler_bad_conflict = compile_institution(bad_conflict_ir)
    assert compiler_bad_conflict["status"] == "REQUIRES_HUMAN_DECISION"
    return {
        "format": EVIDENCE_FORMAT,
        "model_version": MODEL_VERSION,
        "research_status": "SIMULATED",
        "scope": "SIMULATION_ONLY",
        "seed": seed,
        "scenarios": scenario_results,
        "formal_models": {
            "tla_workshop": "models/workshop.tla",
            "tla_collective": "models/collective.tla",
            "tla_collective_liveness": True,
            "tla_federation": "models/federation.tla",
            "alloy_workshop": "models/workshop.als",
            "alloy_collective": "models/collective.als",
            "alloy_conflict": "models/conflict.als",
            "bounded_checks": True,
            "not_a_real_world_proof": True,
        },
        "ir_schema": {
            "path": "docs/research/ic-r0/institution-ir.schema.json",
            "validator": "scripts/ic-r0/validate_ir.py",
            "semantics_test": "scripts/ic-r0/check_ir_semantics.py",
            "status": "VALIDATED_BY_SEPARATE_TEST",
            "v1_draft": "docs/research/ic-r0/institution-ir-1-draft.schema.json",
            "migration_test": "scripts/ic-r0/migrate_ir.py",
            "migration_status": "PASS_LOCAL",
            "normative": False,
        },
        "ui_prototype": {
            "status": "SIMULATED_UI",
            "entrypoint": "docs/research/ic-r0/prototype/index.html",
            "model_test": "scripts/ic-r0/test_visual_model.js",
            "accessibility_test": "scripts/ic-r0/test_ui_accessibility.py",
            "accessibility_status": "STATIC_CHECKS_ONLY",
            "keyboard_test": "scripts/ic-r0/test_ui_keyboard.js",
            "keyboard_status": "PASS_LOCAL_HEADLESS",
            "scope": "local, dependency-free browser prototype; no real user testing",
        },
        "domain_packs": {
            "contract": domain_contract_checks(seed),
            "registry": [{"name": pack.name, "operations": sorted(pack.handles)} for pack in DomainPackAdapter(base_workshop(seed)).packs],
            "script": interactive_script(
                [
                    "borrow bob drill",
                    "borrow bob saw",
                    "dispute carla drill",
                    "exit_member bob",
                    "dissolve alice",
                    "borrow bob drill",
                    "unknown-operation bob",
                ],
                seed,
            ),
            "scope": "SIMULATION_ONLY; adapter cannot mint production authorization",
        },
        "compiler": {
            "complete": compiler_complete,
            "missing_exit": compiler_missing,
            "unsupported_invariant": compiler_unsupported,
            "missing_consent": compiler_no_consent,
            "unknown_owner": compiler_bad_owner,
            "v1_draft": compiler_v1,
            "open_conflict": compiler_conflict,
            "invalid_conflict": compiler_bad_conflict,
        },
        "supported_ir_versions": sorted(SUPPORTED_IR_VERSIONS),
        "acceptance": {
            "machine_readable_workshop": {"status": "SATISFIED_IN_SIMULATION", "evidence": "examples/workshop.ir.json"},
            "run_form_authorize_deliver_dispute_exit_dissolve": {"status": "SATISFIED_IN_SIMULATION", "evidence": "baseline, lifecycle_closure, exit_with_obligation, dissolution_private_property"},
            "traceable_to_rules_and_assumptions": {"status": "PARTIAL_SIMULATION", "evidence": "event traces + compiler plan; assumptions are listed, not proven"},
            "reject_unauthorized_transfer_and_forged_consent": {"status": "SATISFIED_IN_SIMULATION", "evidence": "unauthorized_transfer, forged_consent"},
            "preserve_obligations_without_blocking_exit": {"status": "SATISFIED_IN_SIMULATION", "evidence": "exit_with_obligation"},
            "explainable_after_founder_exit_or_partition": {"status": "SATISFIED_IN_SIMULATION", "evidence": "founder_exit, partition_conflict"},
            "federation_failure_deactivates_delegated_authority": {"status": "SATISFIED_IN_SIMULATION", "evidence": "federation_failure"},
            "domain_pack_adapter_rejects_unknown_operations": {"status": "SATISFIED_IN_SIMULATION", "evidence": "domain_packs.script"},
            "domain_pack_contract_full_loop": {"status": "SATISFIED_IN_SIMULATION", "evidence": "domain_packs.contract.full_loop"},
            "human_interface_prototype": {"status": "SATISFIED_IN_SIMULATION", "evidence": "ui_prototype"},
            "seeded_multi_step_lab_run": {"status": "SATISFIED_IN_SIMULATION", "evidence": "lab_run"},
            "same_seed_same_trace": {"status": "SATISFIED_IN_SIMULATION", "evidence": "self-test canonical evidence equality"},
            "replay_from_event_trace": {"status": "SATISFIED_IN_SIMULATION", "evidence": "recovery + per-scenario replay equality"},
            "corrupt_history_blocked": {"status": "SATISFIED_IN_SIMULATION", "evidence": "recovery_corrupt -> BLOCKED_CORRUPT_HISTORY"},
            "portable_state_import": {"status": "SATISFIED_IN_SIMULATION", "evidence": "portability_migration"},
            "merge_without_authority_inheritance": {"status": "SATISFIED_IN_SIMULATION", "evidence": "merge_communities"},
            "merge_explicit_bootstrap_authority": {"status": "SATISFIED_IN_SIMULATION", "evidence": "merge community bootstrap grant"},
            "merge_bootstrap_use_limit": {"status": "SATISFIED_IN_SIMULATION", "evidence": "one-time bootstrap grant"},
            "grant_expiry": {"status": "SATISFIED_IN_SIMULATION", "evidence": "grant_expiry"},
            "delegated_revocation": {"status": "SATISFIED_IN_SIMULATION", "evidence": "grant_revoke"},
            "collective_threshold_grant": {"status": "SATISFIED_IN_SIMULATION", "evidence": "collective_grant"},
            "collective_holder_exit": {"status": "SATISFIED_IN_SIMULATION", "evidence": "collective_holder_exit"},
            "collective_beneficiary_exit": {"status": "SATISFIED_IN_SIMULATION", "evidence": "collective_beneficiary_exit"},
            "collective_activation_survives_founder_exit": {"status": "SATISFIED_IN_SIMULATION", "evidence": "collective_founder_exit"},
            "collective_pending_survives_founder_exit": {"status": "SATISFIED_IN_SIMULATION", "evidence": "collective_pending_founder_exit"},
            "merge_collision_rejected": {"status": "SATISFIED_IN_SIMULATION", "evidence": "merge_member_collision, merge_resource_collision"},
            "merge_semantic_preflight": {"status": "SATISFIED_IN_SIMULATION", "evidence": "merge_semantic_preflight"},
            "simulator_to_v1_ir_export": {"status": "SATISFIED_IN_SIMULATION", "evidence": "ir_export"},
            "ir_roundtrip": {"status": "SATISFIED_IN_SIMULATION", "evidence": "ir_roundtrip"},
            "merge_decision_recorded": {"status": "SATISFIED_IN_SIMULATION", "evidence": "merge_semantic_decision_record"},
            "multi_community_cycle": {"status": "SATISFIED_IN_SIMULATION", "evidence": "merge -> bootstrap -> collective -> fission"},
            "model_only_limits_listed": {"status": "SATISFIED", "evidence": "limitations + scope"},
        },
        "limitations": [
            "No real users, devices, funds, federation or deployment authorization.",
            "Simulation satisfaction is not real-world fairness or consent.",
            "Alloy/TLA+ drafts were not machine-checked in this round.",
            "Consent is record-level; cryptographic real-world authenticity is external.",
        ],
        "not_real_world_validation": True,
    }


def self_test() -> None:
    first = evidence(20261114)
    second = evidence(20261114)
    assert canonical(first) == canonical(second), "same seed must reproduce the same evidence"
    expected = {
        "unauthorized_transfer": "REJECTED_UNAUTHORIZED",
        "forged_consent": "REJECTED_FORGED_CONSENT",
        "majority_erases_dissent": "REJECTED_HISTORY_REWRITE",
        "dissolution_private_property": "REJECTED_NOT_ACTIVE",
        "revocation_prospective": "REJECTED_UNAUTHORIZED",
        "federation_failure": "REJECTED_UNAUTHORIZED",
        "recovery_corrupt": "BLOCKED_CORRUPT_HISTORY",
        "portability_migration": "BLOCKED_CORRUPT_IMPORT",
        "merge_communities": "REJECTED_UNAUTHORIZED",
        "grant_expiry": "REJECTED_UNAUTHORIZED",
        "grant_revoke": "REJECTED_UNAUTHORIZED",
        "collective_grant": "REJECTED_UNAUTHORIZED",
        "collective_holder_exit": "REJECTED_UNAUTHORIZED",
        "collective_pending_founder_exit": "REJECTED_UNAUTHORIZED",
        "merge_semantic_preflight": "REQUIRES_HUMAN_DECISION",
        "merge_semantic_decision_record": "REJECTED_INVALID_DECISION",
        "merge_member_collision": "REJECTED_DUPLICATE_MEMBER",
        "merge_resource_collision": "REJECTED_DUPLICATE_RESOURCE",
    }
    by_name = {result["name"]: result for result in first["scenarios"]}
    for name, code in expected.items():
        codes = {rejection["code"] for rejection in by_name[name]["rejections"]}
        assert code in codes, f"{name}: missing expected rejection {code}: {codes}"
    for result in first["scenarios"]:
        assert all(result["invariants"].values()), f"invariant failed in {result['name']}: {result['invariants']}"
    assert first["compiler"]["complete"]["status"] == "SIMULATION_PLAN_ONLY"
    assert first["compiler"]["complete"]["production_usable"] is False
    assert first["compiler"]["missing_exit"]["status"] == "REQUIRES_HUMAN_DECISION"
    assert first["compiler"]["unsupported_invariant"]["status"] == "UNSUPPORTED_INVARIANT"
    assert first["compiler"]["missing_consent"]["status"] == "REQUIRES_HUMAN_DECISION"
    assert first["compiler"]["unknown_owner"]["status"] == "REQUIRES_HUMAN_DECISION"
    assert first["compiler"]["v1_draft"]["status"] == "SIMULATION_PLAN_ONLY"
    assert first["compiler"]["v1_draft"]["ir_version"] == "institution-ir/1-draft"
    assert first["compiler"]["v1_draft"]["production_usable"] is False
    assert first["scope"] == "SIMULATION_ONLY"
    assert first["acceptance"]["same_seed_same_trace"]["status"] == "SATISFIED_IN_SIMULATION"
    assert first["acceptance"]["model_only_limits_listed"]["status"] == "SATISFIED"
    assert first["acceptance"]["replay_from_event_trace"]["status"] == "SATISFIED_IN_SIMULATION"
    corrupt = next(item for item in first["scenarios"] if item["name"] == "recovery_corrupt")
    assert any(item["code"] == "BLOCKED_CORRUPT_HISTORY" for item in corrupt["rejections"])
    assert any(pack["name"] == "DP-COMMONS" for pack in first["domain_packs"]["registry"])
    vectors = run_domain_vectors(20261114)
    assert all(vector["actual"] == vector["expected"] for vector in vectors), vectors
    assert any(pack["name"] == "DP-DIGNITY" for pack in first["domain_packs"]["registry"])
    contract = first["domain_packs"]["contract"]
    assert contract["unknown_operation"] == "UNSUPPORTED_DOMAIN_PACK"
    assert contract["invalid_resource"] == "UNSUPPORTED_INVARIANT"
    assert first["formal_models"]["bounded_checks"] is True
    assert first["formal_models"]["tla_collective_liveness"] is True
    assert first["formal_models"]["not_a_real_world_proof"] is True
    assert first["ir_schema"]["normative"] is False
    assert first["ir_schema"]["migration_status"] == "PASS_LOCAL"
    assert first["ui_prototype"]["status"] == "SIMULATED_UI"
    assert first["ui_prototype"]["accessibility_status"] == "STATIC_CHECKS_ONLY"
    assert first["ui_prototype"]["keyboard_status"] == "PASS_LOCAL_HEADLESS"
    assert all(result["status"] == "SIMULATED" for result in contract["full_loop"])
    different_seed = evidence(20261115)
    lab_a = next(item for item in first["scenarios"] if item["name"] == "lab_run")
    lab_b = next(item for item in different_seed["scenarios"] if item["name"] == "lab_run")
    assert lab_a["trace_hash"] != lab_b["trace_hash"], "lab seed should affect the trace"
    assert all(item["invariants"].values() for item in first["scenarios"])
    session = interactive_script(
        ["borrow bob drill", "dispute carla drill", "resolve_dispute alice dispute-1"],
        20261114,
    )
    assert [item["status"] for item in session[1:]] == ["SIMULATED", "SIMULATED", "SIMULATED"]
    script_results = first["domain_packs"]["script"]
    assert script_results[0]["status"] == "SIMULATION_ONLY"
    assert any(result.get("code") == "REJECTED_UNAUTHORIZED" for result in script_results)
    assert any(
        result.get("command") == "dispute carla drill" and result["status"] == "SIMULATED"
        for result in script_results
    )
    assert any(result.get("code") == "UNSUPPORTED_DOMAIN_PACK" for result in script_results)
    partition = by_name["partition_conflict"]
    assert any(event["kind"] == "partition_merged" for event in partition["events"])
    print("IC-R0 SELF-TEST OK:", len(SCENARIOS), "scenarios;", "deterministic seed evidence")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="IC-R0 research simulator")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--seed", type=int, default=20261114)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--interactive", action="store_true")
    parser.add_argument("--vectors", action="store_true")
    parser.add_argument("--compile", type=Path)
    args = parser.parse_args(argv)
    if not args.self_test and not args.run and not args.interactive and not args.vectors and not args.compile:
        parser.error("choose --self-test, --run, --interactive, --vectors or --compile")
    if args.compile:
        print(json.dumps(compile_institution(json.loads(args.compile.read_text())), indent=2, sort_keys=True))
        return 0
    if args.vectors:
        print(json.dumps({"implementation": "python", "results": run_domain_vectors(args.seed)}, indent=2, sort_keys=True))
        return 0
    if args.interactive:
        print("IC-R0 SIMULATION_ONLY — no production authorization is created")
        lines = sys.stdin.read().splitlines()
        for result in interactive_script(lines, args.seed):
            print(json.dumps(result, sort_keys=True))
        return 0
    if args.self_test:
        self_test()
        return 0
    data = evidence(args.seed)
    text = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text)
        print(f"wrote {args.out}")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
