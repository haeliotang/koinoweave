// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: CC-BY-4.0
//
// IC-R0 collective-grant static model. Research only; no execution or signature.
module collective

abstract sig Member {}

enum Action { Borrow }

sig Authority {
  holder: one Member,
  action: one Action
}

sig CollectiveGrant {
  holders: set Member,
  beneficiary: one Member,
  threshold: one Int,
  approvals: set Member,
  active: lone Authority
}

fact StructuralValidity {
  all g: CollectiveGrant |
    some g.holders
    and g.threshold >= 1
    and g.threshold <= #g.holders
    and g.approvals in g.holders
    and g.beneficiary in Member
}

fact AuthorityMatchesBeneficiary {
  all g: CollectiveGrant |
    some g.active implies g.active.holder = g.beneficiary
}

fact ActivationRequiresThreshold {
  all g: CollectiveGrant |
    some g.active implies #g.approvals >= g.threshold
}

assert NoActiveWithoutThreshold {
  all g: CollectiveGrant |
    some g.active implies #g.approvals >= g.threshold
}

assert NoApprovalOutsideHolders {
  all g: CollectiveGrant | g.approvals in g.holders
}

assert NoAuthorityForOtherBeneficiary {
  all g: CollectiveGrant |
    some g.active implies g.active.holder = g.beneficiary
}

check NoActiveWithoutThreshold for 5 but 4 Int
check NoApprovalOutsideHolders for 5 but 4 Int
check NoAuthorityForOtherBeneficiary for 5 but 4 Int
