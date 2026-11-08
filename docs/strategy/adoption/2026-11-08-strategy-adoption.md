# Strategy Adoption — Infrastructure for Independent Social Life

| 字段 | 值 |
| --- | --- |
| Decision | `ADOPT_AS_STRATEGY_BASELINE` |
| Scope | 长期战略定位与非规范性架构方向 |
| Basis | Architecture Review 001, `ACCEPT_WITH_MINOR_REVISIONS` |
| Review record | `reviews/2026-11-08-architecture-review-001.md` |
| Reviewed draft | `219900a` |
| Corrections applied | `d34eb42` |
| Adoption status | `ADOPTED_AS_STRATEGY_BASELINE` |
| Merge status | `APPROVED_FOR_DOCS_ONLY_MERGE` |
| Merge target | `main` (documentation only) |

## Adopted positioning

**Koinoweave — Infrastructure for Independent Social Life**  
**Koinoweave — 独立社会生活基础设施**

Koinoweave 降低人们自愿建立和维持共同体的制度与技术成本，使个人能够围绕真实需求开展互助、
共享知识、管理资源与组织协作，同时保有退出、异议、纠错和自主联合的权利。

## Adopted boundaries

1. 现有六个协议内核保持不变；长期战略不转化为新的执行权限。
2. Commons Compiler 与 Institution IR 是非规范性架构概念，不构成治理权威。
3. 退出、异议、更正、隐私与和平解散是制度生命周期的一等要求。
4. 第一个拟议纵向域是自愿资源共同体（`DP-COMMONS` + `DP-DIGNITY`）。
5. 机器可强制执行约束、治理程序保障权利、现实制度承诺必须分开表述。

## Authority boundaries

本采纳是**文档级战略采纳**，不构成：

- 协议修改、产品实现或新的内核；
- G0/G1 门禁接受；
- T02/T03 通过或 T04 解除阻塞；
- 真实部署、试点、生产安全或隐私授权；
- 外部第三方验证或 G2A-T01 独立复现。

G0/G1 仍为 `VALIDATED`，`GRANTED=false`；部署授权 `false`。

## Merge procedure

本记录批准一次 docs-only 合并；合并后 `main` 仅增加战略文档、评审记录与采纳记录，不修改
`crates/`、`apps/`、协议文档、证据记录或任何 tag。合并本身不改变任何 Gate 状态。
