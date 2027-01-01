<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# 密码学迁移进度（工作文件）

分支 `crypto/pq-agility`，基于 `ci/main-workflow`（`33c8d7c`）。不推送、不合并。

- [x] 摸底：无网络/TLS/JWT/密钥交换；Ed25519 签名、SHA-256、XChaCha20-Poly1305
- [x] 审计与标准核查（77 条发现，76 条成立；另补 11 条）
- [x] 架构与协议新版本设计（`security/DESIGN.md`，四方评审后第 2 版）
- [x] 实现
  - [x] `kw-crypto`（套件、用途、策略、后端、官方向量）
  - [x] 0.2 规范与 schema
  - [x] `kw-contract` 0.2（严格 JSON、身份记录、检查点）
  - [x] Python 0.2 独立校验器
  - [x] 上述四项的对抗审查与修复（16 条全部成立并已修）
  - [x] 存储 v6、内核授权、轮换/恢复/撤销、账本重放（17 条审查意见全部成立并已修；11 个 crate 共 449 个测试通过）
  - [x] weave 边界、CLI、koinod、FFI（19 条审查意见已处理；工作区 633 个测试、test-hooks 183 个测试通过；锁定版本的 H1 容器向量通过）
- [x] CI 门禁（27 个，`scripts/run_checks.sh`）、密码学清单与种植违规的对照测试；工作流未在 GitHub 上跑过
- [x] 对抗验证（45 条审查意见；114 个变异发现 113 个）、性能实测（`security/measurements/2026-12.json`）
- [x] 裁决项（`05ff97b`）：收据编号按执行者唯一并留痕；已泄露密钥的收据进入对账报告；`envelope_id` 按签发者唯一；检查点 `NOT_VERIFIABLE`；垃圾条目合并记录；重放只认本机检查点
- [x] 安全交付文档（`05ff97b`）
- [x] 干净克隆复现（`05ff97b`，27 个门禁中 26 个通过，`msrv` 未运行）、最终报告（`security/VERIFICATION-REPORT.md`）
- [x] 导入限制（ADR 0013）：每个签名者须由声明覆盖，否则拒绝（KWW-2017）；封住外部验证器 S-20 造成的五种拒绝服务
- [x] `weave-record/1` 已停用：导入和派生默认关闭，每次须显式开启（ADR 0014，KWW-2018）
- [x] 支持 `weave-record/2`（`kw weave2`），停止导出版本 1（ADR 0015，KWW-1008）

## 对 0.1 的自查发现（均已解决，仅作记录）

这些描述的是 0.1 的代码，不是当前代码。对应关系见 `security/CRYPTO-AUDIT.md`（S-01、S-02、S-06、S-09、IDS-02、IDS-05、IDS-12）。

- `check_trust` 当时不检查 `valid_from_unix`
- `upsert_trust_issuer` / `upsert_peer_key` 当时会静默替换公钥，并清除撤销标记
- 当时没有撤销接口：`revoked_at_unix` 从未被写入非空值
- 发行者有效期当时用本机时钟判断，而不是时间锚

## 待办

- [ ] MSRV 1.89 构建（需安装工具链，由维护者决定）
- [ ] Linux 运行（CI 尚未执行）
