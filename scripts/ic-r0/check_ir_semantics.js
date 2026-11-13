// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
"use strict";
const fs = require("node:fs");
const path = require("node:path");

const DEFAULT = path.resolve(__dirname, "../../docs/research/ic-r0/evidence/exported-workshop.ir.json");
const file = process.argv[2] && !process.argv[2].startsWith("--") ? path.resolve(process.argv[2]) : DEFAULT;
const doc = JSON.parse(fs.readFileSync(file, "utf8"));
const asMap = (items) => Object.fromEntries(items.map((item) => [item.id, item]));
const errors = [];

function unique(items) {
  return new Set(items.map((item) => item.id)).size === items.length;
}

const members = asMap(doc.membership || []);
const resources = asMap(doc.resources || []);
const authorities = asMap(doc.authorities || []);
const commitments = asMap(doc.commitments || []);
const disputes = asMap(doc.disputes || []);
const grants = asMap(doc.collective_grants || []);

for (const [name, items] of Object.entries({membership: doc.membership || [], resources: doc.resources || [], authorities: doc.authorities || [], commitments: doc.commitments || [], disputes: doc.disputes || [], collective_grants: doc.collective_grants || []})) {
  if (!unique(items)) errors.push(`duplicate ${name} ids`);
}
for (const member of Object.values(members)) {
  if (member.status === "active" && !member.consent_record.trim()) errors.push(`active member without consent: ${member.id}`);
}
for (const resource of Object.values(resources)) {
  if (resource.ownership === "private" && !members[resource.owner_member]) errors.push(`private resource owner missing: ${resource.id}`);
  if (resource.custodian != null && !members[resource.custodian]) errors.push(`resource custodian is not a member: ${resource.id}`);
}
for (const authority of Object.values(authorities)) {
  if (!members[authority.holder]) errors.push(`authority holder is not a member: ${authority.id}`);
  if (authority.active && members[authority.holder] && members[authority.holder].status !== "active") errors.push(`active authority held by non-active member: ${authority.id}`);
  if (authority.revocable_by != null && !members[authority.revocable_by]) errors.push(`authority revocable_by is not a member: ${authority.id}`);
}
if (doc.institution && doc.institution.lifecycle && doc.institution.lifecycle !== "active") {
  for (const authority of Object.values(authorities)) {
    if (authority.active) errors.push(`non-active institution has active authority: ${authority.id}`);
  }
}
for (const commitment of Object.values(commitments)) {
  if (!members[commitment.member]) errors.push(`commitment member missing: ${commitment.id}`);
  if (!resources[commitment.resource]) errors.push(`commitment resource missing: ${commitment.id}`);
  if (commitment.authorization != null && !authorities[commitment.authorization]) errors.push(`commitment authorization missing: ${commitment.id}`);
}
for (const dispute of Object.values(disputes)) {
  if (!members[dispute.complainant]) errors.push(`dispute complainant missing: ${dispute.id}`);
}
for (const grant of Object.values(grants)) {
  if (!members[grant.beneficiary]) errors.push(`collective beneficiary missing: ${grant.id}`);
  if (!grant.holders.length || grant.holders.some((holder) => !members[holder])) errors.push(`collective holder missing: ${grant.id}`);
  if (grant.threshold < 1 || grant.threshold > grant.holders.length) errors.push(`collective threshold invalid: ${grant.id}`);
  if (grant.approvals.some((approval) => !grant.holders.includes(approval))) errors.push(`collective approval outside holders: ${grant.id}`);
  const authority = authorities[grant.id];
  if (grant.status === "active" && (!authority || !authority.active)) errors.push(`active collective has no active authority: ${grant.id}`);
  if (grant.status === "pending" && authority) errors.push(`pending collective already has authority: ${grant.id}`);
  if (grant.status === "terminated" && authority && authority.active) errors.push(`terminated collective has active authority: ${grant.id}`);
}
for (const commitmentId of doc.retained_commitments || []) {
  if (!commitments[commitmentId]) errors.push(`retained commitment missing: ${commitmentId}`);
}
const successorIds = new Set();
for (const successor of doc.successors || []) {
  if (successorIds.has(successor.id)) errors.push(`duplicate successor id: ${successor.id}`);
  successorIds.add(successor.id);
  if ((successor.resources || []).some((resource) => !resources[resource])) errors.push(`successor resource missing: ${successor.id}`);
  if ((successor.authorities || []).length) errors.push(`successor inherited authority: ${successor.id}`);
}
const federation = doc.federation || {};
for (const authorityId of federation.delegated_authorities || []) {
  if (!authorities[authorityId]) errors.push(`federation delegated authority missing: ${authorityId}`);
  if (federation.status === "failed" && authorities[authorityId] && authorities[authorityId].active) {
    errors.push(`failed federation has active delegated authority: ${authorityId}`);
  }
}
if (federation.status === "active" && !federation.parent) errors.push("active federation has no parent");
for (const conflict of doc.conflicts || []) {
  if (!resources[conflict.resource]) errors.push(`conflict resource missing: ${conflict.resource}`);
  if (!conflict.branches || conflict.branches.length < 2) errors.push(`conflict needs two branches: ${conflict.resource}`);
  if (!["OPEN_CONFLICT", "RESOLVED_BY_DECISION"].includes(conflict.resolution)) errors.push(`invalid conflict resolution: ${conflict.resource}`);
  if (conflict.resolution === "RESOLVED_BY_DECISION") {
    if (!members[conflict.decided_by]) errors.push(`conflict decision needs a member: ${conflict.resource}`);
    if (!String(conflict.rationale || "").trim()) errors.push(`conflict decision needs a rationale: ${conflict.resource}`);
    if (!["adopt_left", "adopt_right", "split"].includes(conflict.decision)) errors.push(`conflict decision invalid: ${conflict.resource}`);
  }
}
for (const decision of doc.merge_decisions || []) {
  if (!["keep_separate", "merge_after_review"].includes(decision.decision)) errors.push(`invalid merge decision: ${decision.candidate_id}`);
  if (!String(decision.rationale || "").trim()) errors.push(`merge decision missing rationale: ${decision.candidate_id}`);
  if (!members[decision.recorded_by]) errors.push(`merge decision recorder missing: ${decision.candidate_id}`);
}

const result = {implementation: "javascript", status: errors.length ? "ERROR" : "OK", errors};
if (process.argv.includes("--json")) {
  process.stdout.write(JSON.stringify(result, null, 2) + "\n");
} else {
  if (errors.length) {
    console.error(JSON.stringify(result, null, 2));
    process.exit(1);
  }
  console.log("IC-R0 JS IR semantics OK:", path.basename(file));
}
