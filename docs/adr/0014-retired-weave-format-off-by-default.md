<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# ADR 0014 — the retired weave format is off by default

**Status:** Proposed; implemented, not accepted by the maintainer as an ADR. The maintainer asked for "off by default" on 2026-12-31. **Date:** 2026-12-31. Non-normative with respect to the Hyphaweave specification.
The texts of ADR 0007 and 0008 are not edited; this ADR adds a condition before the import and the derivation that they describe.

## Context

`weave-record/1` was retired by its owner on 2026-12-29. Koinoweave reads and writes no other weave format. Import and derivation rest on the verdict of a verifier for that format, and a derivation
turns such a verdict into a capability. A retired format should not do this unless somebody asks for it.

## Decision

1. `kw weave import`, `kw weave pending promote` and `kw weave grant derive` refuse with **KWW-2018** `WEAVE_V1_RETIRED`, before the device is opened. Nothing is read, stored or logged.
2. `--accept-retired-weave-1` allows the one command it is given to. There is no setting, no environment variable and no stored acceptance.
3. The library asks too: `import`, `promote` and `derive` of `kw-weave-intake` take a value that only `retired::check` makes, so a new caller cannot forget the question.
4. The option changes nothing else. Every check of ADR 0007, 0008, 0011 and 0013 stays.

## What stays on

- `kw weave verify`, `grants`, `keyset` and `pending list|drop`: they read or remove what the device already has and give no authority. A grant shown as derivable still needs the option.
- `kw weave issuer init`: it has its own mandatory option for classical provenance.
- `kw weave export`: it gives no authority on this device. Receivers have to decide about the format themselves.
- Capabilities derived before: they are KW-001 artifacts, marked `CLASSICAL_ONLY`, and follow the trust record of their issuer. To stop them, revoke that trust.

## Alternatives

- **Remove import and derivation.** Stored originals and grants in use would need another program at once.
- **A setting on the device.** It would be switched on once and forgotten.
- **A compile-time feature.** Two builds that behave differently are harder to test and to explain.

## What stays open

- With the option the limits of the format and its verifier apply unchanged: R-10 to R-15 in `security/RESIDUAL-RISKS.md`.
- A revocation in a container that is not imported is not seen. This cannot lead to a new capability without the option, but it can with it: import all newer containers of a sender before deriving.
- Support for a successor format needs its own ADR.
