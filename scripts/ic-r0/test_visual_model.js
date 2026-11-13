// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
"use strict";
const assert = require("node:assert/strict");
const model = require("../../docs/research/ic-r0/prototype/model.js");

let state = model.initial();
assert.deepEqual(model.packFor("borrow"), "DP-COMMONS");
assert.deepEqual(model.packFor("exit_member"), "DP-DIGNITY");
assert.equal(model.packFor("unknown"), null);

let result = model.dispatch(state, { op: "borrow", actor: "bob", resource: "drill" });
assert.equal(result.status, "SIMULATED");
assert.equal(state.commitments.length, 1);
assert.equal(state.resources.drill.status, "borrowed");

result = model.dispatch(state, { op: "borrow", actor: "bob", resource: "saw" });
assert.equal(result.status, "REJECTED");
assert.equal(result.code, "REJECTED_UNAUTHORIZED");

result = model.dispatch(state, { op: "dispute", actor: "carla", subject: "drill" });
assert.equal(result.status, "SIMULATED");
result = model.dispatch(state, { op: "resolve_dispute", actor: "alice", dispute: "dispute-1" });
assert.equal(result.status, "SIMULATED");
assert.equal(state.disputes[0].status, "resolved");

result = model.dispatch(state, { op: "exit_member", actor: "bob" });
assert.equal(result.status, "SIMULATED");
assert.equal(state.members.bob.status, "exited");
assert.equal(state.commitments[0].status, "open");

result = model.dispatch(state, { op: "rewrite_dispute", actor: "alice", dispute: "dispute-1" });
assert.equal(result.status, "REJECTED");
assert.equal(result.code, "REJECTED_HISTORY_REWRITE");

result = model.dispatch(state, { op: "decide_conflict", actor: "carla", resource: "drill", decision: "adopt_left", rationale: "no" });
assert.equal(result.status, "REJECTED");
assert.equal(result.code, "REJECTED_NO_AUTHORITY");
result = model.dispatch(state, {
  op: "decide_conflict", actor: "alice", resource: "drill",
  decision: "adopt_left", rationale: "left branch held a prior receipt",
});
assert.equal(result.status, "SIMULATED");
assert.equal(state.conflicts[0].resolution, "RESOLVED_BY_DECISION");
assert.equal(state.conflicts[0].decided_by, "alice");

result = model.dispatch(state, { op: "dissolve", actor: "alice" });
assert.equal(result.status, "SIMULATED");
assert.equal(state.lifecycle, "dissolved");
result = model.dispatch(state, { op: "borrow", actor: "bob", resource: "drill" });
assert.equal(result.status, "REJECTED");
assert.equal(result.code, "REJECTED_NOT_ACTIVE");

assert.deepEqual(model.checkInvariants(state), {
  no_unauthorized_commitments: true,
  disputes_retained: true,
  private_owner_present: true,
  exit_does_not_erase_obligations: true,
  successors_have_no_authority: true,
  federation_failure_has_no_active_delegated: true,
  conflict_decisions_recorded: true,
});

const federation = model.initial();
assert.equal(model.dispatch(federation, { op: "join_federation", actor: "alice" }).status, "SIMULATED");
assert.equal(federation.federation.status, "active");
assert.equal(federation.authorities["fed-borrow-bob"].active, true);
assert.equal(model.dispatch(federation, { op: "federation_failure", actor: "system" }).status, "SIMULATED");
assert.equal(federation.federation.status, "failed");
assert.equal(federation.authorities["fed-borrow-bob"].active, false);
assert.equal(federation.authorities["auth-borrow-bob"].active, true);

const fresh = model.initial();
const fission = model.dispatch(fresh, { op: "fission", actor: "alice" });
assert.equal(fission.status, "SIMULATED");
assert.equal(fresh.lifecycle, "fissioned");
assert.equal(fresh.successors.length, 2);
assert.ok(fresh.successors.every((item) => item.authorities.length === 0));
assert.equal(fresh.resources.ladder.ownership, "private");
assert.equal(model.packFor("fission"), "DP-COMMONS");
assert.equal(model.dispatch(fresh, { op: "not-a-pack", actor: "alice" }).code, "UNSUPPORTED_DOMAIN_PACK");

console.log("IC-R0 visual model test OK");
