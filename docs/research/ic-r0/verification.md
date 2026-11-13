<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 verification runner

**Status:** `SIMULATION_ONLY`.

`scripts/ic-r0/verify_all.py` runs all research checks in a fixed order and writes
[evidence/verification.json](evidence/verification.json).

```bash
python3 scripts/ic-r0/verify_all.py
```

Current result:

```text
IC-R0 verification: 66/66 checks passed
```

## Checks

1. deterministic self-test
2. IR migration
3. v0/v1 schema validation (examples + invalid fixtures)
4. simulator-to-v1 export schema
5. independent IR semantic audit
6. cross-runtime IR semantic comparison
7. illegal-state fixtures
8. operation traceability
9. collective TLA trace conformance
10. workshop TLA trace conformance
11. acceptance audit
12. DP-COMMONS/DP-DIGNITY cross-language conformance
13. static UI accessibility
14. keyboard E2E
15. visual model tests
16. external contract self-test
17. seed sweep
18. randomized fuzz
19. multi-community fuzz
20. recovery fuzz
21. conflict roundtrip
22. conflict trace
23. compiler conflict audit
24. compiler plan schema
25. compiler contract self-test
26. termination semantics
27. review manifest
28. review manifest integrity
29. user-study protocol
30. extended fuzz
31. formal evidence audit
32. review bundle
33. federation trace
34. federation roundtrip
35. fission roundtrip
36. exit roundtrip
37. export coverage
38. review bundle check
39. export mutations
40. Python/JS semantics parity
41. compiler submission example
42. external submission intake
43. external intake self-test
44. documentation local links
45. event trace structure
46. evidence replay
47. derived-artifact digest links
48. federation fuzz
49. CI/document consistency
50. documentation numeric claims
51. user-study materials
52. schema strictness
53. migrated v1 roundtrip
54. research isolation
55. status consistency
56. reproduce script contract
57. rejection-code registry
58. evidence status vocabulary
59. merge conflict preservation
60. federated-merge guard
61. founder-exit authority gap
62. succession design hypothesis
63. S26 bounded state space
64. cross-document counts
65. branch scope isolation
66. evidence path hygiene

## CI

`.github/workflows/research-ic-r0.yml` runs the same verification checks (currently 48) on changes under
`docs/research/ic-r0/**` or `scripts/ic-r0/**`. It installs Python `jsonschema`, Node
24 and Chrome for the keyboard check, and sets `REA_CHROME` for the test script. It
also installs `reuse`, runs `reuse lint`, and uploads `docs/research/ic-r0/evidence/`
as the `ic-r0-evidence` CI artifact.

The workflow is research-only: it has no deployment step, no secrets and no
protocol-baseline paths.

## Boundary

This is a local reproducibility runner. It does not run Rust workspace tests, does not
represent external validation, and does not execute a Koinoweave production path.
