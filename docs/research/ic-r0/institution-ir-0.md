<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Institution IR 0 — minimal semantics (research draft)

**Status:** `EXPERIMENTAL_NON_NORMATIVE`. This is not KW-004, not a frozen schema,
and not an interoperability contract.

## Why this exists

The Koinoweave protocol already separates resources, capabilities, receipts, ledger
events and offline conflict. IC-R0 asks the layer above it: which facts, rights and
obligations must be stored separately so that membership exit, prospective authority,
dissolution and fission do not silently rewrite history?

This draft deliberately starts with a small object model, not a large JSON Schema.

## Core distinctions

1. **Membership is not obligation history.** Exit ends a member's active status; it
   does not erase open borrows, disputes or liabilities.
2. **Authority is prospective; signed acts are historical.** Revoking an authority
   stops future acts; it does not invalidate an already valid delivery.
3. **Dissolution is not property transfer.** Private property remains private; open
   obligations and disputes remain recorded unless a separate authorized process
   resolves them.
4. **Fission is not inheritance.** A successor does not automatically receive the
   predecessor's authority, debts or disputes; only explicitly allocated resources
   and explicit new authority move.
5. **Consent is a recorded act, not an inference.** A member is active only with an
   explicit consent record; a model may reject an unsigned/forged consent record, but
   cryptographic authenticity remains outside this IR draft.

## Object model

```text
Institution
  id, name, ir_version, lifecycle, rules_version
  identity: boundary statement, root authority ids
  members[]: id, status, consent_record, roles[]
  resources[]: id, ownership(commons|private), owner_member?, custodian?, status
  authorities[]: id, holder, action, resource?, source, active, scope
  commitments[]: id, member, resource, kind, status, created_by, authorization?
  disputes[]: id, complainant, subject, status, resolution?
  lifecycle_events[]: id, kind, actor, recorded_at, evidence_ref?
  federation: parent?, exit_terms?
```

### Enumerations used by this draft

| Field | Values |
| --- | --- |
| `lifecycle` | `forming`, `active`, `suspended`, `dissolved`, `fissioned` |
| member `status` | `invited`, `active`, `exited`, `expelled` |
| resource `ownership` | `commons`, `private` |
| resource `status` | `available`, `borrowed`, `disputed`, `retired` |
| authority `active` | boolean; inactivity keeps history but stops future acts |
| commitment `status` | `open`, `fulfilled`, `disputed`, `written_off` |
| dispute `status` | `open`, `resolved`, `withdrawn` |

Unknown enum values must produce `REQUIRES_HUMAN_DECISION`, not silent coercion.

## State model

A state is a set of persistent records plus a lifecycle. Events are the only legal
mutation path in the research prototype.

| Transition | Preconditions | Effects |
| --- | --- | --- |
| `form` | five explicit consent records + rules version | lifecycle `active`, founder authority recorded as an ordinary scoped grant |
| `grant_authority` | actor holds `grant` authority; institution active | new scoped authority; no effect on past commitments |
| `borrow` | member active; resource available; matching active borrow authority | resource `borrowed`; open commitment with authorization reference |
| `return` | member owns open commitment; resource not retired | commitment `fulfilled`; resource `available` |
| `dispute` | member active; subject exists | dispute `open`; never deletes an existing dispute |
| `resolve_dispute` | authority `resolve`; dispute open | dispute resolved with resolution; record retained |
| `exit_member` | self-exit only; no need for admin approval | member `exited`; held authorities inactive; open commitments and disputes retained |
| `dissolve` | lifecycle active; authorized by rules | lifecycle `dissolved`; authorities inactive; private ownership and obligations retained |
| `fission` | lifecycle active; authorized; explicit allocation | lifecycle `fissioned`; successor resource allocation recorded; predecessor authority not copied; disputes retained for reference |
| `recover` | replay same event history from genesis | no invented consent or authority; unreplayable operation reports a blocking reason |
| `join_federation` | active grant authority; explicit delegated authority list | parent link and delegated authorities recorded with `source=federation:<parent>` |
| `federation_failed` | external parent failure event | delegated parent authorities inactive; local authorities, obligations and disputes retained |

### Rejected / non-modeled transitions

| Request | Result |
| --- | --- |
| borrow without matching authority | `REJECTED_UNAUTHORIZED` |
| admin blocks a member's self-exit | `REQUIRES_HUMAN_DECISION` / not a valid primitive; exit has no admin gate |
| dissolve transfers a private resource | `REJECTED_PROPERTY_TRANSFER` |
| fission copies predecessor authority | `REJECTED_AUTHORITY_INHERITANCE` |
| consent event actor != member | `REJECTED_FORGED_CONSENT` |
| edit/delete disputed record | `REJECTED_HISTORY_REWRITE` |
| unknown rule or enum | `REQUIRES_HUMAN_DECISION` |
| act requiring an exited founder's hidden key | `BLOCKED_NO_AUTHORITY` |

## Illegal-state examples

1. Active member without a consent record.
2. Open commitment whose authorization id does not exist or was never active.
3. Resource `private` with `owner_member` missing.
4. Dispute list smaller than the set of dispute ids previously observed.
5. Exited member with an active held authority.
6. Dissolved institution with a newly created commitment or authority.
7. Fission successor holding an authority without an explicit new grant.
8. Private resource transferred during dissolution without an explicit owner-consented
   transfer event.
9. A recovered state containing a consent record that is absent from the replayed
   trace.

## Machine-readable schema

A draft JSON Schema is at [institution-ir.schema.json](institution-ir.schema.json). It
is intentionally strict at the top level and for the core object kinds:

- `ir_version` and `research_status` are const-validated;
- lifecycle, membership, resource, commitment and dispute enums are explicit;
- private resources must name an owner;
- unknown top-level sections are rejected.

Validation command:

```bash
python3 scripts/ic-r0/validate_ir.py
```

The validator checks the example plus malformed fixtures (missing consent, unknown IR
version, unknown top-level section, private resource without owner). It requires the
Python `jsonschema` package. The schema is a research contract, not a frozen
Koinoweave protocol schema.

## Versioning and compatibility

- `ir_version` must be `institution-ir/0` for this draft.
- Adding optional fields is allowed only after a new research version; this prototype
  rejects unknown top-level sections rather than silently dropping them.
- Unknown enum values produce `REQUIRES_HUMAN_DECISION`.
- A future migration must preserve:
  - existing obligations and disputes;
  - historical authority use for already-completed acts;
  - private ownership and custody history.
- No IR version in this repository is a normative Koinoweave protocol version.

## Open questions for later rounds

- Are authority scopes static strings or a typed capability algebra?
- How are disputes represented across fission and federation boundaries?
- What evidence is sufficient to claim a consent record was not forged in the real
  world, as opposed to merely recorded?
- Which invariants are machine-enforced, which are governance guarantees, and which
  are real-world assumptions? See [invariants.md](invariants.md).
