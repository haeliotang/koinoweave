// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: CC-BY-4.0
//
// IC-R0 static conflict-decision model. Bounded relational check only.

module conflict

abstract sig Resolution {}
one sig Open, Resolved extends Resolution {}

sig Member, Decision, Rationale {}

sig Conflict {
  resolution: one Resolution,
  decision: lone Decision,
  decider: lone Member,
  rationale: lone Rationale
}

fact OpenHasNoDecision {
  all c: Conflict |
    c.resolution = Open => (no c.decision and no c.decider and no c.rationale)
}

fact ResolvedHasDecision {
  all c: Conflict |
    c.resolution = Resolved => (one c.decision and one c.decider and one c.rationale)
}

pred ResolvedWithoutDecision {
  some c: Conflict | c.resolution = Resolved and no c.decision
}

check NoResolvedWithoutDecision {
  not ResolvedWithoutDecision
} for 4

pred OpenWithDecision {
  some c: Conflict | c.resolution = Open and some c.decision
}

check NoOpenWithDecision {
  not OpenWithDecision
} for 4
