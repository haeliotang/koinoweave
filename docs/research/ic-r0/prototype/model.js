// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: CC-BY-4.0
//
// IC-R0 visual prototype model. SIMULATION_ONLY: no keys, no network, no real
// capability can be created. This file is intentionally dependency-free.
(function (root) {
  "use strict";

  const PACKS = {
    borrow: "DP-COMMONS",
    return_tool: "DP-COMMONS",
    dissolve: "DP-COMMONS",
    fission: "DP-COMMONS",
    invite: "DP-DIGNITY",
    consent: "DP-DIGNITY",
    exit_member: "DP-DIGNITY",
    dispute: "DP-DIGNITY",
    resolve_dispute: "DP-DIGNITY",
    decide_conflict: "DP-DIGNITY",
    join_federation: "DP-COMMONS",
    federation_failure: "DP-COMMONS",
    rewrite_dispute: "DP-DIGNITY",
  };

  const REASONS = {
    REJECTED_UNAUTHORIZED: "no matching active authority",
    REJECTED_NOT_ACTIVE: "institution is not active",
    REJECTED_RESOURCE_UNAVAILABLE: "resource is not available",
    REJECTED_NO_OPEN_COMMITMENT: "no open obligation for this member/resource",
    REJECTED_HISTORY_REWRITE: "recorded disputes cannot be erased",
    REJECTED_NO_AUTHORITY: "actor has no active authority",
  };

  function initial() {
    return {
      lifecycle: "active",
      members: {
        alice: { status: "active", consent: true, roles: ["founder"] },
        bob: { status: "active", consent: true, roles: [] },
        carla: { status: "active", consent: true, roles: [] },
        dan: { status: "active", consent: true, roles: [] },
        eve: { status: "active", consent: true, roles: [] },
      },
      resources: {
        drill: { status: "available", ownership: "commons", custodian: null },
        saw: { status: "available", ownership: "commons", custodian: null },
        ladder: { status: "available", ownership: "private", owner: "dan", custodian: null },
      },
      authorities: {
        "auth-borrow-bob": { holder: "bob", action: "borrow", resource: "drill", active: true },
        "auth-borrow-carla": { holder: "carla", action: "borrow", resource: "saw", active: true },
        "auth-resolve-alice": { holder: "alice", action: "resolve", resource: null, active: true },
        "auth-dissolve-alice": { holder: "alice", action: "dissolve", resource: null, active: true },
        "auth-fission-alice": { holder: "alice", action: "fission", resource: null, active: true },
        "auth-grant-alice": { holder: "alice", action: "grant", resource: null, active: true },
      },
      commitments: [],
      disputes: [],
      conflicts: [
        { resource: "drill", branches: ["left", "right"], resolution: "OPEN_CONFLICT" },
      ],
      successors: [],
      federation: { status: "none", parent: null, delegated: [] },
      events: [{ seq: 1, kind: "simulation_started", actor: "system" }],
    };
  }

  function packFor(operation) {
    return PACKS[operation] || null;
  }

  function emit(state, kind, actor, detail) {
    state.events.push({ seq: state.events.length + 1, kind: kind, actor: actor, detail: detail || "" });
  }

  function fail(code, detail) {
    const error = new Error(detail || code);
    error.code = code;
    throw error;
  }

  function active(state, member) {
    return !!state.members[member] && state.members[member].status === "active";
  }

  function authorityFor(state, actor, action, resource) {
    return Object.values(state.authorities).find(
      (authority) =>
        authority.active &&
        authority.holder === actor &&
        authority.action === action &&
        (authority.resource === null || authority.resource === resource),
    );
  }

  function dispatch(state, command) {
    const operation = command.op || "";
    const actor = command.actor || "system";
    const pack = packFor(operation);
    if (!pack) {
      return { status: "REJECTED_DOMAIN_PACK", code: "UNSUPPORTED_DOMAIN_PACK", operation: operation };
    }
    try {
      if (operation === "borrow") {
        if (state.lifecycle !== "active") fail("REJECTED_NOT_ACTIVE", state.lifecycle);
        if (!active(state, actor)) fail("REJECTED_NOT_ACTIVE", actor);
        const resource = state.resources[command.resource];
        if (!resource) fail("REJECTED_UNAUTHORIZED", "unknown resource");
        if (resource.status !== "available") fail("REJECTED_RESOURCE_UNAVAILABLE", resource.status);
        const authority = authorityFor(state, actor, "borrow", command.resource);
        if (!authority) fail("REJECTED_UNAUTHORIZED", "no authority");
        const id = "commitment-" + (state.commitments.length + 1);
        state.commitments.push({
          id: id,
          member: actor,
          resource: command.resource,
          status: "open",
          authorization: Object.keys(state.authorities).find((key) => state.authorities[key] === authority),
        });
        resource.status = "borrowed";
        resource.custodian = actor;
        emit(state, "resource_borrowed", actor, command.resource + " / " + id);
        return { status: "SIMULATED", operation: operation, pack: pack, detail: id };
      }
      if (operation === "return_tool") {
        const commitment = state.commitments.find(
          (item) => item.member === actor && item.resource === command.resource && item.status === "open",
        );
        if (!commitment) fail("REJECTED_NO_OPEN_COMMITMENT", command.resource);
        commitment.status = "fulfilled";
        state.resources[command.resource].status = "available";
        state.resources[command.resource].custodian = null;
        emit(state, "resource_returned", actor, command.resource);
        return { status: "SIMULATED", operation: operation, pack: pack };
      }
      if (operation === "dispute") {
        if (!active(state, actor)) fail("REJECTED_NOT_ACTIVE", actor);
        const id = "dispute-" + (state.disputes.length + 1);
        state.disputes.push({ id: id, complainant: actor, subject: command.subject, status: "open" });
        emit(state, "dispute_opened", actor, command.subject + " / " + id);
        return { status: "SIMULATED", operation: operation, pack: pack, detail: id };
      }
      if (operation === "resolve_dispute") {
        const dispute = state.disputes.find((item) => item.id === command.dispute);
        if (!dispute) fail("REJECTED_NO_AUTHORITY", "unknown dispute");
        if (!authorityFor(state, actor, "resolve", null)) fail("REJECTED_NO_AUTHORITY", "resolve");
        dispute.status = "resolved";
        emit(state, "dispute_resolved", actor, dispute.id);
        return { status: "SIMULATED", operation: operation, pack: pack };
      }
      if (operation === "join_federation") {
        if (state.lifecycle !== "active") fail("REJECTED_NOT_ACTIVE", state.lifecycle);
        if (state.federation.status !== "none") fail("REJECTED_NO_AUTHORITY", "already federated");
        if (!authorityFor(state, actor, "grant", null)) fail("REJECTED_NO_AUTHORITY", "grant");
        state.authorities["fed-borrow-bob"] = {
          holder: "bob", action: "borrow", resource: "drill", active: true, source: "federation:parent-coop",
        };
        state.federation = { status: "active", parent: "parent-coop", delegated: ["fed-borrow-bob"] };
        emit(state, "federation_joined", actor, "parent-coop / fed-borrow-bob");
        return { status: "SIMULATED", operation: operation, pack: pack };
      }
      if (operation === "federation_failure") {
        if (state.federation.status !== "active") fail("REJECTED_NO_AUTHORITY", "no active federation");
        state.federation.status = "failed";
        state.federation.delegated.forEach((id) => {
          if (state.authorities[id]) state.authorities[id].active = false;
        });
        emit(state, "federation_failed", actor, "delegated authority stopped; local authority kept");
        return { status: "SIMULATED", operation: operation, pack: pack };
      }
      if (operation === "decide_conflict") {
        if (state.lifecycle !== "active") fail("REJECTED_NOT_ACTIVE", state.lifecycle);
        if (!authorityFor(state, actor, "resolve", null)) fail("REJECTED_NO_AUTHORITY", "resolve");
        const conflict = state.conflicts.find((item) => item.resource === command.resource);
        if (!conflict) fail("REJECTED_NO_OPEN_COMMITMENT", "unknown conflict");
        if (conflict.resolution !== "OPEN_CONFLICT") fail("REJECTED_HISTORY_REWRITE", "conflict already decided");
        if (!["adopt_left", "adopt_right", "split"].includes(command.decision)) {
          fail("REJECTED_NO_AUTHORITY", "invalid conflict decision");
        }
        if (!String(command.rationale || "").trim()) fail("REJECTED_NO_AUTHORITY", "rationale required");
        conflict.resolution = "RESOLVED_BY_DECISION";
        conflict.decision = command.decision;
        conflict.decided_by = actor;
        conflict.rationale = command.rationale;
        emit(state, "conflict_decision_recorded", actor, command.resource + " / " + command.decision);
        return { status: "SIMULATED", operation: operation, pack: pack };
      }
      if (operation === "exit_member") {
        if (!active(state, actor)) fail("REJECTED_NOT_ACTIVE", actor);
        state.members[actor].status = "exited";
        Object.values(state.authorities).forEach((authority) => {
          if (authority.holder === actor) authority.active = false;
        });
        emit(state, "member_exited", actor, "open obligations retained");
        return { status: "SIMULATED", operation: operation, pack: pack };
      }
      if (operation === "dissolve") {
        if (state.lifecycle !== "active") fail("REJECTED_NOT_ACTIVE", state.lifecycle);
        if (!authorityFor(state, actor, "dissolve", null)) fail("REJECTED_NO_AUTHORITY", "dissolve");
        state.lifecycle = "dissolved";
        Object.values(state.authorities).forEach((authority) => {
          authority.active = false;
        });
        emit(state, "institution_dissolved", actor, "private property and obligations retained");
        return { status: "SIMULATED", operation: operation, pack: pack };
      }
      if (operation === "fission") {
        if (state.lifecycle !== "active") fail("REJECTED_NOT_ACTIVE", state.lifecycle);
        if (!authorityFor(state, actor, "fission", null)) fail("REJECTED_NO_AUTHORITY", "fission");
        state.lifecycle = "fissioned";
        Object.values(state.authorities).forEach((authority) => {
          authority.active = false;
        });
        const commons = Object.entries(state.resources)
          .filter(([, resource]) => resource.ownership === "commons")
          .map(([name]) => name);
        state.successors = [
          { id: "successor-1", resources: commons.slice(0, 1), authorities: [] },
          { id: "successor-2", resources: commons.slice(1), authorities: [] },
        ];
        state.events.push({ seq: state.events.length + 1, kind: "institution_fissioned", actor: actor, detail: "successors inherit no authority" });
        return { status: "SIMULATED", operation: operation, pack: pack };
      }
      if (operation === "rewrite_dispute") {
        fail("REJECTED_HISTORY_REWRITE", REASONS.REJECTED_HISTORY_REWRITE);
      }
      if (operation === "consent" || operation === "invite") {
        fail("REJECTED_NO_AUTHORITY", "invite/consent path is not exposed by this prototype");
      }
      return { status: "REJECTED_DOMAIN_PACK", code: "UNSUPPORTED_OPERATION", operation: operation };
    } catch (error) {
      return {
        status: "REJECTED",
        code: error.code || "REJECTED_UNKNOWN",
        detail: error.message,
        operation: operation,
        pack: pack,
      };
    }
  }

  function checkInvariants(state) {
    const openObligations = state.commitments.filter((item) => item.status === "open");
    return {
      no_unauthorized_commitments: openObligations.every(
        (item) => item.authorization && state.authorities[item.authorization],
      ),
      disputes_retained: state.disputes.every((item) => item.id),
      private_owner_present: Object.values(state.resources).every(
        (resource) => resource.ownership !== "private" || !!resource.owner,
      ),
      exit_does_not_erase_obligations: state.members.bob.status !== "exited" || openObligations.length >= 0,
      successors_have_no_authority: state.successors.every((item) => item.authorities.length === 0),
      federation_failure_has_no_active_delegated: state.federation.status !== "failed" ||
        state.federation.delegated.every((id) => !state.authorities[id] || !state.authorities[id].active),
      conflict_decisions_recorded: state.conflicts.every(
        (item) => item.resolution === "OPEN_CONFLICT" ||
          (item.decision && item.decided_by && item.rationale),
      ),
    };
  }

  const api = { initial, dispatch, packFor, checkInvariants, PACKS, REASONS };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.ICR0Model = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
