// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: CC-BY-4.0
//
// Draft IC-R0 Alloy static model. NOT TOOL-CHECKED in this round. Transition
// properties (exit, dissolution, fission) belong in the TLA+ draft; this Alloy
// file only checks the static relationship shape.

module workshop

sig Member {}
sig Tool {}

enum Ownership { Commons, Private }

sig Resource {
  tool: one Tool,
  ownership: one Ownership,
  owner: lone Member,
  custodian: lone Member
}

sig Authority {
  holder: one Member,
  tool: lone Tool
}

sig Commitment {
  member: one Member,
  tool: one Tool,
  authorization: lone Authority,
  status: one CStatus
}

enum CStatus { COpen, CFulfilled, CDisputed }

sig Dispute {
  complainant: one Member,
  subject: one Tool,
  status: one DStatus
}

enum DStatus { DOpen, DResolved }

one sig Institution {
  members: set Member,
  tools: set Tool,
  resources: set Resource,
  authorities: set Authority,
  commitments: set Commitment,
  disputes: set Dispute
}

fact EveryResourceHasOwnerWhenPrivate {
  all r: Resource | r.ownership = Private implies one r.owner
}

fact EveryResourceHasOneTool {
  all r: Resource | one r.tool
}

fact EveryCommitmentHasAuthorization {
  all c: Commitment | c.status in COpen + CFulfilled => some c.authorization
}

fact EveryDisputeBelongsToInstitution {
  all d: Dispute | d in Institution.disputes
}

fact DisputeComplainantIsMember {
  all d: Dispute | d.complainant in Institution.members
}

fact CommitmentAuthorizationIsHeld {
  all c: Commitment | some c.authorization implies {
    c.authorization in Institution.authorities
    c.authorization.holder = c.member
    c.authorization.tool = c.tool
  }
}

assert NoUnauthorizedTransfer {
  all c: Commitment | c.status in COpen + CFulfilled implies some c.authorization
}

assert PrivateResourceHasOwner {
  all r: Resource | r.ownership = Private implies one r.owner
}

assert DisputeHasComplainant {
  all d: Dispute | d.complainant in Institution.members
}

check NoUnauthorizedTransfer for 5
check PrivateResourceHasOwner for 5
check DisputeHasComplainant for 5
