<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 external-validation exit criteria

**Status:** `EXTERNAL_VALIDATION_PENDING`; this document defines what would count as
progress, not a claim that any item has been met.

## What must happen

1. **Independent reproduction.** A person not involved in building IC-R0 runs
   `reproduce.sh` on a separate machine, from a clean clone or source archive, and
   reports the exact commit and result.
2. **Independent implementation signal.** At least one external adapter or
   compiler-plan submission is accepted through the intake contract, or a reviewer
   reproduces the semantics independently.
3. **Reviewer answers.** An independent reviewer answers the six questions in
   [review-package.md](review-package.md), especially the founder-exit recovery
   question, in writing.
4. **User study.** The pre-registered protocol is run with real participants and the
   analysis plan is applied; aggregate results and negative results are reported.
5. **Scope statement.** The reviewer states which claims they consider supported and
   which remain model-only.

## What does not count

- the author or the same session re-running the checks;
- a clone by the same person who built the package;
- synthetic participants or simulated satisfaction;
- a passing CI run treated as independent review;
- accepting the design because the tests are green.

## Status change

Only after items 1–5 are recorded may the research status move beyond
`EXTERNAL_VALIDATION_PENDING`. Even then, it is evidence about this demonstrator, not
a deployment authorization or a claim about real communities.
