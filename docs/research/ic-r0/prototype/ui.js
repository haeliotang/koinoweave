// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: CC-BY-4.0
(function () {
  "use strict";
  const M = window.ICR0Model;
  let state = M.initial();

  const $ = (id) => document.getElementById(id);
  const esc = (value) => String(value).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

  function render() {
    $("lifecycle").textContent = "lifecycle: " + state.lifecycle;
    $("members-list").innerHTML = Object.entries(state.members)
      .map(([name, member]) => `<div class="card ${member.status}" data-member="${esc(name)}"><strong>${esc(name)}</strong><div class="meta">${esc(member.status)} · consent ${member.consent ? "recorded" : "missing"}</div></div>`)
      .join("");
    $("resources-list").innerHTML = Object.entries(state.resources)
      .map(([name, resource]) => `<div class="card ${resource.status}" data-resource="${esc(name)}"><strong>${esc(name)}</strong><div class="meta">${esc(resource.ownership)} · ${esc(resource.status)}${resource.custodian ? " · " + esc(resource.custodian) : ""}</div></div>`)
      .join("");
    $("obligations").innerHTML = state.commitments.length
      ? state.commitments.map((item) => `<div class="card ${item.status}"><strong>${esc(item.id)}</strong><div class="meta">${esc(item.member)} · ${esc(item.resource)} · ${esc(item.status)}</div></div>`).join("")
      : `<div class="hint">No obligations recorded.</div>`;
    $("disputes").innerHTML = state.disputes.length
      ? state.disputes.map((item) => `<div class="card ${item.status}"><strong>${esc(item.id)}</strong><div class="meta">${esc(item.complainant)} · ${esc(item.subject)} · ${esc(item.status)}</div></div>`).join("")
      : `<div class="hint">No disputes recorded.</div>`;
    $("federation-status").innerHTML = `<div class="card ${esc(state.federation.status)}"><strong>${esc(state.federation.status)}</strong><div class="meta">parent ${esc(state.federation.parent || "none")} · delegated ${esc(state.federation.delegated.join(", ") || "none")}</div></div>`;
    $("successors-list").innerHTML = state.successors.length
      ? state.successors.map((item) => `<div class="card" data-successor="${esc(item.id)}"><strong>${esc(item.id)}</strong><div class="meta">${esc(item.resources.join(", ") || "no resources")} · no inherited authority</div></div>`).join("")
      : `<div class="hint">No successors recorded.</div>`;
    $("conflicts-list").innerHTML = state.conflicts.length
      ? state.conflicts.map((item) => `<div class="card ${item.resolution === "OPEN_CONFLICT" ? "open" : "resolved"}" data-conflict="${esc(item.resource)}"><strong>${esc(item.resource)}</strong><div class="meta">${esc(item.branches.join(" vs "))} · ${esc(item.resolution)}${item.decision ? " · " + esc(item.decision) + " · " + esc(item.rationale) : ""}</div></div>`).join("")
      : `<div class="hint">No conflicts recorded.</div>`;
    $("event-log").innerHTML = state.events.slice(-10).reverse()
      .map((event) => `<li><strong>${esc(event.kind)}</strong> ${esc(event.actor)}${event.detail ? " · " + esc(event.detail) : ""}</li>`).join("");
    const invariants = M.checkInvariants(state);
    $("invariants").innerHTML = "invariants: " + Object.entries(invariants).map(([key, ok]) => `<code>${ok ? "✓" : "✗"} ${esc(key)}</code>`).join(" · ");
    $("pack-routing").innerHTML = "routing: <code>DP-COMMONS</code> = borrow/return/dissolve/fission; <code>DP-DIGNITY</code> = dispute/exit/resolve";
    syncSelects();
  }

  function syncSelects() {
    const actors = Object.keys(state.members);
    const resources = Object.keys(state.resources);
    const disputes = state.disputes.map((item) => item.id);
    const conflicts = state.conflicts.filter((item) => item.resolution === "OPEN_CONFLICT").map((item) => item.resource);
    const selectedActor = $("actor").value || "bob";
    const selectedResource = $("resource").value || "drill";
    $("actor").innerHTML = actors.map((name) => `<option value="${esc(name)}">${esc(name)}</option>`).join("");
    $("resource").innerHTML = resources.map((name) => `<option value="${esc(name)}">${esc(name)}</option>`).join("");
    $("conflict-select").innerHTML = conflicts.length
      ? conflicts.map((resource) => `<option value="${esc(resource)}">${esc(resource)}</option>`).join("")
      : `<option value="">none</option>`;
    $("dispute-select").innerHTML = disputes.length
      ? disputes.map((id) => `<option value="${esc(id)}">${esc(id)}</option>`).join("")
      : `<option value="">none</option>`;
    $("actor").value = actors.includes(selectedActor) ? selectedActor : actors[0];
    $("resource").value = resources.includes(selectedResource) ? selectedResource : resources[0];
  }

  function run(command) {
    const result = M.dispatch(state, command);
    const node = $("result");
    node.textContent = JSON.stringify(result, null, 2);
    node.className = "result " + (result.status === "SIMULATED" ? "ok" : "bad");
    render();
    return result;
  }

  $("borrow").addEventListener("click", () => run({ op: "borrow", actor: $("actor").value, resource: $("resource").value }));
  $("return").addEventListener("click", () => run({ op: "return_tool", actor: $("actor").value, resource: $("resource").value }));
  $("dispute").addEventListener("click", () => run({ op: "dispute", actor: $("actor").value, subject: $("resource").value }));
  $("resolve").addEventListener("click", () => run({ op: "resolve_dispute", actor: "alice", dispute: $("dispute-select").value }));
  $("join-federation").addEventListener("click", () => run({ op: "join_federation", actor: "alice" }));
  $("fail-federation").addEventListener("click", () => run({ op: "federation_failure", actor: "system" }));
  $("decide-conflict").addEventListener("click", () => run({
    op: "decide_conflict",
    actor: "alice",
    resource: $("conflict-select").value,
    decision: document.querySelector('input[name="conflict-decision"]:checked').value,
    rationale: "left branch held a prior receipt",
  }));
  $("exit").addEventListener("click", () => run({ op: "exit_member", actor: $("actor").value }));
  $("dissolve").addEventListener("click", () => run({ op: "dissolve", actor: "alice" }));
  $("fission").addEventListener("click", () => run({ op: "fission", actor: "alice" }));
  $("rewrite").addEventListener("click", () => run({ op: "rewrite_dispute", actor: "alice", dispute: $("dispute-select").value || "none" }));
  $("reset").addEventListener("click", () => { state = M.initial(); $("result").className = "result"; $("result").textContent = "Simulation reset."; render(); });

  render();
})();
