<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Model drafts

`workshop.tla` is a bounded TLA+ model and **was checked with TLC** at this revision:
see `../evidence/tlc-workshop.log`. It uses `Len(history) <= 5` as the state
constraint and checks `Inv_NoUnauthorizedTransfer`,
`Inv_ActiveOpenObligationAuthorized`, `Inv_DisputesRetained`, and the
`Inv_ExitPreservesObligations` action property, plus `ExitLiveness` under
`WF_vars(ExitAction)` fairness. Result: 10,192 states generated, 427 distinct, no
error; temporal properties checked for the complete bounded state space. `Dissolve`
clears `authorities` while leaving `obligations` unchanged;
`Inv_DissolvedNoAuthorities` and `Inv_DissolvePreservesObligations` cover termination
semantics.

`collective.tla` adds a small TLA+ transition model (Propose, Approve, Activate,
stutter) with invariants `Inv_ActiveThreshold`, `Inv_AuthorityMatchesActive` and
`Inv_NoAuthorityBeforeProposal`, plus `EventualActivation == proposed => <>active`
under per-member and activation weak fairness. TLC checked 31 states / 13 distinct
and the temporal property with no error. A temporary mutation removing the threshold
precondition produces a violation. Liveness is conditional on the fairness
assumptions, not a claim about real members.
Logs: `../evidence/tlc-collective.log` and
`../evidence/tlc-collective-counterexample.log`.

`collective.als` adds a static collective/threshold model checked with Alloy 6.2.0:
`NoActiveWithoutThreshold`, `NoApprovalOutsideHolders` and
`NoAuthorityForOtherBeneficiary` are UNSAT within bounds; a temporary mutation removing
the threshold fact produces SAT. Logs: `../evidence/alloy-collective.log` and
`../evidence/alloy-collective-counterexample.log`.

A separate temporary mutation removed the Borrow authority precondition;
`../evidence/tlc-counterexample.log` records TLC finding
`Inv_ActiveOpenObligationAuthorized` violated. The checked-in model was not changed.

`conflict.als` adds a static conflict-decision check with Alloy 6.2.0:
`NoResolvedWithoutDecision` and `NoOpenWithDecision` are UNSAT within bounds; a
temporary mutation removing `one c.decision` produces SAT. Logs:
`../evidence/alloy-conflict.log` and
`../evidence/alloy-conflict-counterexample.log`.

`workshop.als` **was checked with Alloy 6.2.0**: see
`../evidence/alloy-workshop.log` (all three `check ... for 5` commands are UNSAT).
A temporary mutation without `EveryCommitmentHasAuthorization` produced SAT and a
one-commitment counterexample, recorded in
`../evidence/alloy-counterexample.log`. The Python finite checker in
`scripts/ic-r0/ic_r0.py` remains the executable evidence for the richer
32-scenario IC-R0 run.

`check_formal_evidence.py` checks that the 14 model/log pairs and the
`formal_models` metadata still agree; it does not rerun TLC or Alloy.

Both the TLA+ and Alloy checks are bounded and cover their models only. They are not
proofs of real-world fairness, legality or institutional correctness.

## Recorded log/model hashes

`../evidence/formal-evidence.json` records a SHA-256 for every model file and its
corresponding TLC/Alloy log. `check_formal_evidence.py` verifies the expected markers
and metadata pairing; it does not rerun TLC or Alloy.
