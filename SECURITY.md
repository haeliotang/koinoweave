<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Security policy

## Report a vulnerability

Do not open a public issue, pull request or discussion for a vulnerability. Use one of these:

1. GitHub private vulnerability reporting: "Report a vulnerability" under the **Security** tab of this repository, if it is offered there.
2. Mail to **support@inceptless.com** with "Koinoweave security" in the subject. Mail is not end-to-end encrypted; send only a short
   summary first if the details are sensitive.

Please include the commit, the affected crate or command, the steps to reproduce it and what an attacker gains. Use test keys only.
Never send real private keys, recovery files or personal data.

A flaw in the embedded verifier `hyphaweave-verify` belongs to [Hyphaweave](https://github.com/haeliotang/hyphaweave). If you are not sure
where it belongs, report it here.

There is no bug bounty and no promised response time.

## Supported versions

| Protocol generation | Security fixes |
|---|---|
| 0.2 | yes, on `main` |
| 0.1, including the tags `v0.1.0-rc.*` and `evidence-*` | no. It has known defects, listed in [`security/CRYPTO-AUDIT.md`](security/CRYPTO-AUDIT.md). Do not use it |

## What is known

Koinoweave is not a field-ready safety product and has had no independent audit. Known limits are in
[`security/RESIDUAL-RISKS.md`](security/RESIDUAL-RISKS.md), the assumptions in [`security/THREAT-MODEL.md`](security/THREAT-MODEL.md).
A way past a stated protection, or a limit that is not listed there, is worth a report.
