<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# 密码学迁移进度（工作文件）

分支 `crypto/pq-agility`，基于 `ci/main-workflow`（`33c8d7c`）。不推送、不合并。

- [x] 摸底：无网络/TLS/JWT/密钥交换；Ed25519 签名、SHA-256、XChaCha20-Poly1305
- [x] 审计与标准核查（77 条发现，76 条成立；另补 11 条）
- [x] 架构与协议新版本设计（`security/DESIGN.md`，四方评审后第 2 版）
- [ ] 实现
  - [x] `kw-crypto`（套件、用途、策略、后端、官方向量）
  - [x] 0.2 规范与 schema
  - [x] `kw-contract` 0.2（严格 JSON、身份记录、检查点）
  - [x] Python 0.2 独立校验器
  - [x] 上述四项的对抗审查与修复（16 条全部成立并已修）
  - [x] 存储 v6、内核授权、轮换/恢复/撤销、账本重放（17 条审查意见全部成立并已修；11 个 crate 共 449 个测试通过）
  - [ ] weave 边界、CLI、koinod、FFI
- [ ] 协议、夹具、Python 校验器、CI 门禁
- [ ] 对抗验证、性能实测
- [ ] 干净环境复现、最终报告

## 自查发现（待与审计交叉印证）

- `check_trust` 不检查 `valid_from_unix`
- `upsert_trust_issuer` / `upsert_peer_key` 会静默替换公钥，并清除撤销标记
- 没有撤销接口：`revoked_at_unix` 从未被写入非空值
- 发行者有效期用本机时钟判断，而不是时间锚
