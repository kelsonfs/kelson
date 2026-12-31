<p align="left">
  <img src="docs/kelson-mark.svg" alt="Kelson" width="48" height="48" />
</p>

# Kelson

[English](README.md) | **简体中文**

> 面向 AI Agent 的**双卷 CoW 微虚拟机、零 TAP 宿主机密钥代理与可验证执行回执引擎**，基于 **Rust** 构建（**MIT OR Apache-2.0** 双许可，零 GPL/AGPL 依赖）。
>
> *命名说明：* 产品名称为 **Kelson**（`kelson` CLI、PyPI 包 `kelson-sdk` / `kelson-harbor`）；`kelsonfs` 仅作为组织与包命名空间（`github.com/kelsonfs/kelson`、`@kelsonfs/sdk`、`ghcr.io/kelsonfs`）。

AI Agent 在真实代码库中编写代码、运行测试或并行探索修复方案时，常驻容器与本地 `git worktree` 无法同时满足以下三点需求：

1. **免配置上手与双卷 PruneFS**：无需向仓库写入 `.kelson.json`，直接使用 5 个核心命令（`run` / `fork` / `diff` / `apply` / `rollback`）。源码与 `target/`、`node_modules/`、`.venv/` 分别落在 **16 GiB 源码卷（`/dev/vdb`）+ 32 GiB 缓存卷（`/dev/vdc`）** 两块 64 KiB 内容寻址精简配置 CoW 块设备上——快照体积减少 **`99.99%`**，增量 `cargo check` 仅重编 **1 个 crate（`1,199 ms`，提速 `79.3×`）**，`ext4_fast_diff` 零 VM 仅需 **`2.99 ms`**。
2. **密钥不进虚拟机、4 工具精简 MCP 与密码学回执**：Firecracker Guest 内**无 `eth0` / 无 `tap*`**（`ip addr` 仅剩 `lo`），全部外网流量经 `AF_VSOCK` 走宿主机代理完成动态密钥注入与 64 KiB 滑窗流式 DLP（**`20 MiB` HTTPS POST `200 OK` 仅增 `+372 KiB` RSS**，跨块边界 Prompt 注入外泄拦截 **`403` / `0 字节泄露`**）。默认暴露 **4 个精简核心 MCP 工具**（约 **`650 tokens`**，不与本地读写工具冲突；需要完整 34 工具兼容模式可传 `--mcp-profile legacy`），每次执行签发离线可验的 **Ed25519 + BLAKE3** 回执，并附带 `kelson-harbor` RL/评测适配器。
3. **跨宿主机 Spot 热迁移与透明成本模型**：基于真实 GCS 的双节点内存级热迁移（`FIFREEZE` + **`59.11%`** 模板内存去重 + 仅 **`4.77 MiB`** 脏内存上传），冷宿主机 **`1,978 ms`** 恢复运行态 **`PID 303`** 并无缝续跑，磁盘按需仅拉取 **`128 KiB`（`0.0003%`）**。计入常驻热备池后，1%–60% 占空比下可节省 **`72.7%–98.7%`** 计算成本。

> **运行时接线说明（`v0.1.0`）：** 在 `v0.1.0` 中，双卷 `FirecrackerTieredEngine`（`/dev/vdb` + `/dev/vdc`）、零 VM `ChunkMapExt4Reader` + `ext4_fast_diff` 以及双节点 GCS Spot 内存级检查点/恢复已在核心引擎 crate 与 **`kelson-bench`** 中完整实现并通过真机 E1–E6 实测；**`kelson serve`** 常驻服务当前接入单卷 `FirecrackerComputeBackend`（本地磁盘检查点）、`DockerSandboxBackend`（支持单节点 NVIDIA CDI 按需挂载 GPU）与 `LocalSandboxBackend`（底层为 CAS `WorkspaceStore`）。`kelson-enterprise` `v0.1.0` 在现有服务端后端上执行 Spot **`disk_only` 排空迁移**（而非 `live_memory` 内存热迁移）。详见 [`docs/architecture.md`](docs/architecture.md) 与 [`COMMERCIAL.md`](COMMERCIAL.md)。

---

## 60 秒快速上手（保持仓库干净，不写入 `.kelson.json`）

```bash
# 安装预编译二进制，或从源码构建
curl -fsSL https://kelsonfs.dev/install.sh | sh
# 或: kelson.rb Homebrew Formula（随 GitHub Release 附带发布）  |  cargo build --release -p kelson-server --bin kelson

# 1. 在任意 Git 仓库内执行隔离命令（工作区元数据存于 ~/.cache/kelson/repos/<blake3>.json）
kelson run -- cargo test

# 2. 零拷贝 O(1) 并发派生 4 条独立分支，对比不同修复方案
kelson fork -n 4 -- pytest -q

# 3. 零 VM 查看精确源码差异（O(changed chunks)，0 B target/ 或 node_modules/ 噪声）
kelson diff

# 4. 确认无误后原子合入本地仓库，或一键回滚
kelson apply
kelson rollback

# 5. 离线校验某次执行的 Ed25519 + BLAKE3 签名回执
kelson receipt verify rcpt_<id> --json
```

启动本地常驻服务与嵌入式 VT100 Web 控制台（如需可选的 REST JSON `/sandboxes` + `/envd` E2B 兼容接口，需显式开启 `--e2b-compat` 或 `KELSON_E2B_COMPAT=1`，默认关闭）：

```bash
kelson up --addr 127.0.0.1:8080
kelson status
kelson doctor
kelson demo   # 15 秒自包含交互式演示
```

---

## 真机 GCP Nested-KVM + 真实 GCS 实测基准（E1–E6 全部通过）

> **方法论说明（全阶段独立计时、脚本与原始数据全部公开）：** 以下全部数据来自两台物理独立的 GCP `c3-standard-4` Spot 嵌套 KVM 宿主机（**Host A** `10.128.0.10` 与零缓存冷机 **Host B** `10.128.0.11`，Sapphire Rapids `Xeon Platinum 8481C @ 2.70 GHz`，Linux `7.0.0-1022-gcp` + `ublk_drv`，Firecracker `v1.19.0`，`vmlinux-6.1.155`，Ubuntu 24.04）挂载**真实 GCS 区域存储桶**（`us-central1`）。整轮双节点真实云端实测总成本 **`< $0.02 USD`**（含排错共计 `~$0.10 USD`）。
>
> 完整报告与原始 JSON：[`docs/kvm_benchmark_report.md`](docs/kvm_benchmark_report.md) · [`docs/kvm_benchmark_results.json`](docs/kvm_benchmark_results.json)。

### E1–E6 真实工作负载实证汇总（6/6 PASS）

| 实验 | 真实工作负载与规模 | 真实 GCS 实测结果 | 本地 NVMe 参考 | 结论 |
|---|---|---|---:|---|
| **E1 · Rust PruneFS 增量编译** | 真实 `BurntSushi/ripgrep 14.1.1`（2,639 文件）+ `644 MiB` `target/`（1,658 文件）独立存于 `/dev/vdc` + `100 MiB` 二进制 | 快照字节较单卷减少 **`99.99%`** · Source diff 含 **`0 B`** `target/` · 增量 `cargo check` 仅重编 **1 个 crate 耗时 `1,199 ms`（较冷编 `95.1 s` 提速 `79.3×`）** · 100 MiB 零 VM 直读 **`52.70 ms`** · 温 `ext4_fast_diff` **`2.99 ms`** | `66.53 ms` 冷挂载 · `1,157 ms` `cargo check` | **PASS** |
| **E2 · `node_modules` + `setsid` + 崩溃恢复** | 真实 **`933 MiB`** / **`30,161` 文件** `node_modules`（435 个 npm 包）+ 同时占用源码卷与缓存卷的 `setsid` 残留进程 + `kill -9` 异常终止 | 1 字节 Source 修改仅产生 **`5` 个脏块（`4,658 B` 压缩上传）** · 回收 `setsid` 残留进程 **`0 EBUSY`**（`24.15 ms` H1 交接）· `e2fsck -fn` 校验通过 · `kill -9` 异常终止后原 Manifest 100% 完好 | `24.93 ms` H1 · `40.76 ms` H2 | **PASS** |
| **E3 · Python `.venv` + SQLite WAL** | Python `3.12.3` `.venv`（绝对软链 `/usr/bin/python3`）+ `100 MiB` SHA-256 + SQLite WAL `mmap`（`5,000` 行） | 新 VM 冷重挂 **`326.74 ms`** · 绝对软链、SHA-256、`mtime` 与 SQLite `PRAGMA integrity_check == ok`（`5,000` 行）100% 存活 | **`58.09 ms`** 冷重挂 | **PASS** |
| **E4 · 万文件冷挂载 & 8× 并发分叉** | `10,004` 文件 + `100 MiB` 二进制 · 0 次 `mke2fs` · 10 轮单文件编辑 · 8 并发微虚拟机（16 `ublk` 槽位） | 冷 GCS 挂载 **`511.54 ms`** 仅按需拉取 **`7` 块（`458,752 B` = `448 KiB` = 16 GiB 的 `0.0027%`）** · 单文件编辑 P50 `333.84 ms` 挂载 / `23.80 ms` H1 / `698.30 ms` H2 · **8× 并发 CoW 分叉 = `5.80 s`（`5,802.20 ms`）**（各槽位严格隔离，无缓存串扰） | **`61.57 ms`** P50 挂载 · **`22.95 ms`** H2 · **8× 分叉 = `626.83 ms`**（`5.18 ms`/分叉） | **PASS** |
| **E5 · 零 TAP `AF_VSOCK` 20 MiB + DLP** | 真实 `https://storage.googleapis.com:443` POST（宿主机动态注入 OAuth Token）+ 跨 64 KiB 块边界 Prompt 注入外泄 | Guest `ip addr` 仅 **`["lo"]`** · **20 MiB POST `200 OK`** 宿主机 RSS 仅增 **`+372 KiB`**（比载荷小 55×）· 跨块 DLP 外泄 **`403`**（**`0 字节泄露`**）· 离线 Ed25519+BLAKE3 回执校验通过 | `64 KiB` 流式滑窗 | **PASS** |
| **E6 · 双节点跨宿主机 Spot 热迁移** | Host A 运行中 Python **`PID 303`** → 真实 GCS → Host A `TERMINATED` → 零缓存冷 Host B | 检查点 **`3.78 s`**（`FIFREEZE`、**`59.11%`** 模板内存去重、**`4.77 MiB`** 脏内存）→ 冷 Host B **`1,978 ms` TTFC**，运行态 **`PID 303`** 与单调计数器原进程无缝续跑，磁盘仅按需拉取 **`128 KiB`（`131,072 B` = 48 GiB 的 `0.0003%`）**（含内存总网卡 RX `18.53 MiB`） | `343.58 ms` 本地引擎切换 | **PASS** |

### 同机基准对比：Kelson vs. 标准 Docker（`bind-mount` + 宿主机 `rg`）

在同一台 `c3-standard-4` Sapphire Rapids 宿主机（Host A）与完全相同的 `10,004` 文件 + `100 MiB` 代码树上执行：

| 负载 / 能力 | 标准 Docker（`bind-mount` + 宿主机 `rg`） | Kelson（本地 NVMe 存储） | Kelson（真实 GCS） |
|---|---:|---:|---:|
| 隔离边界 | 共享宿主机内核 + 桥接网络 | 硬件 KVM + 零 TAP `vsock` | 硬件 KVM + 零 TAP `vsock` |
| 单工作区容量 | 宿主机磁盘 | **16 GiB Source + 32 GiB Scratch** | **16 GiB Source + 32 GiB Scratch** |
| 万文件冷挂载 | `224.0 ms`（`docker run --rm`，文件已在盘） | **`64.16 ms`**（0 `mke2fs`，7 块） | **`511.54 ms`**（**7 块 = 16 GiB 的 `0.0027%`**） |
| 单文件编辑 + 持久 CoW 提交（P50） | `224.0 ms` *(原地覆盖宿主机，无 CoW 快照)* | **`61.57 ms` 挂载 + `23.14 ms` H1 + `22.95 ms` H2** | **`333.84 ms` 挂载 + `23.80 ms` H1 + `698.30 ms` H2** |
| 读取 100 MiB 二进制文件 | **`52.78 ms`**（宿主机热页缓存） | **`64.74 ms`**（E4 NVMe；E1 温缓存 **`52.70 ms`**） | `3,264.27 ms`（冷未缓存 GCS） |
| 检索（`grep`/`rg`）10,000 文件 | **`20.77 ms`**（宿主机本地 `rg`） | `185.85 ms`（零 VM 温 NVMe） | `5,194.29 ms`（零 VM 冷 GCS） |
| **8× 并行隔离可写分叉** | `7,461.11 ms`（`1,914.6 ms` `cp -a` + `5,546.5 ms` 容器） | **`626.83 ms` 端到端总耗时（快 `11.9×`**；`5.18 ms`/分叉） | **`5,802.20 ms` 端到端总耗时（快 `1.29×`**；`128.7 ms`/分叉） |
| 构建缓存隔离（`target/` 644 MiB、`node_modules` 933 MiB） | 手动挂卷（无法按快照自动剥离） | **`99.99%` 字节缩减，Source diff `0 B`** | **`99.99%` 字节缩减，Source diff `0 B`** |
| 20 MiB HTTPS 上传 + 跨块流式 DLP | 无内置 DLP / 宿主机密钥注入 | `64 KiB` 流式滑窗 | **`200 OK`、`+372 KiB` RSS、`403` DLP（`0 字节泄露`）** |
| 跨宿主机 Spot 热迁移 | 不支持 | `343.58 ms`（本地引擎切换） | **`1,978.04 ms` 跨双机 TTFC（仅拉 `0.0003%` 磁盘）** |

**适用边界与选型建议：** 如果你只是在本机磁盘上运行单个受信任 Agent，不需要硬件 KVM 隔离、多分支 O(1) CoW 快照、密钥不进虚拟机或 Spot 跨机热迁移，那么**宿主机本地 `rg`（`20.77 ms`）快于零 VM 万文件检索（`185.85 ms` 温 / `5.19 s` 冷 GCS）**，**`docker run --rm -v`（`224 ms`）也更轻量**。一旦你需要不可信 Agent 的硬件隔离、8× 并行隔离写入分叉（比 `cp -a` + Docker 本地快 **11.9×** / 真实 GCS 快 **1.29×**）、零膨胀构建缓存隔离、宿主机动态密钥注入与流式 DLP、签名回执或 Spot 抢占无缝续跑，Kelson 提供的是 bind-mount 容器无法替代的内核级能力。

### 透明占空比集群成本模型（1,000 个工作区，含常驻热备池）

基于 `us-central1` `c3-standard-4`（单机峰值 2 活跃 VM；按需约 `~$152.6/月` + `$17/月` 盘；Spot 约 `~$49.6/月` + `$17/月` 盘；`1.5 TiB` GCS 块存储 `$30/月`），**显式计入 `max(10 台, 活跃节点 15%)` 常驻热备池保底开销**，对比 500 台按需常驻基线（`$84,800/月`）：

| 活跃占空比 | 平均活跃工作区 | Kelson Spot 节点（活跃 + 热备节点） | Kelson 月成本 | 500 台常驻按需基线 | 计入热备后的成本降幅 |
|---:|---:|---:|---:|---:|---:|
| **1%** *(异步 PR/Issue Agent)* | 10 | 5 活跃 + 10 热备 = **15 台** | **~$1,060 / 月**（`$1.06`/工作区） | $84,800 / 月 | **98.7% (80×)** |
| **8%** *(交互式编程会话)* | 80 | 40 活跃 + 10 热备 = **50 台** | **~$3,410 / 月**（`$3.41`/工作区） | $84,800 / 月 | **96.0% (24.9×)** |
| **25%** *(重度 CI / 评测扫描)* | 250 | 125 活跃 + 19 热备 = **144 台** | **~$9,680 / 月**（`$9.68`/工作区） | $84,800 / 月 | **88.6% (8.8×)** |
| **60%** *(高饱和 RL / 构建集群)* | 600 | 300 活跃 + 45 热备 = **345 台** | **~$23,120 / 月**（`$23.12`/工作区） | $84,800 / 月 | **72.7% (3.7×)** |

*高负载说明：* 当占空比达到 `>= 60%` 时，缩容至零的收益收窄，主要成本节省来自由 E6 `1.98 s` 跨机热迁移支撑的 **GCP Spot 约 67% 折扣**；若 100% 满载且不使用 Spot，Kelson 相比裸机 VM 会多出约 10–15% 热备冗余与对象存储成本。

### 真机暴露的真实缺陷与公开优化路线

- **真机捕获并修复的硬件缺陷（Firecracker `CLOCK_REALTIME` 时钟倒退）：** Firecracker `/snapshot/load` 的 `"clock_realtime": true` 仅调整 KVM TSC/单调时钟偏移，不会步进 Linux Guest 系统挂钟（`CLOCK_REALTIME`），导致模板恢复后的微虚拟机倒退 82 秒，使 `cargo check` 误判新改源码比旧 `.rlib` 更早而重编 `0` 个 crate。已通过在每次挂载/恢复向 PID 1 `kelson-guest-agent` 透传 `host_unix_time_ns` 并执行 `libc::clock_settime(CLOCK_REALTIME)` 根治（实测 VM 2 精准重编 **1 个 crate 耗时 `1,199 ms`**）；同时修复了 `sudo` 环境下 `mke2fs -d` 嵌套文件属主对齐问题（`lchown_tree_if_root`）。
- **已观测瓶颈（下一阶段优化重点）：**
  1. **GCS 串行元数据 RTT（`333.84 ms` 挂载 / `698.30 ms` 提交 vs 本地 NVMe `61.57 ms` / `22.95 ms`）：** 80%–96% 耗时来自串行 GCS REST 往返。后续通过 `ublkd` UDS 内联下发 Manifest 并并行提交 Source+Scratch（干净 Scratch 直接跳过），无需改动存储格式即可压至 `~75 ms` 挂载与 `~160 ms` 提交。
  2. **冷未缓存万文件零 VM `grep`（`5.19 s` vs 温缓存 `185.85 ms`）：** 下一阶段为目录扫描加入批量 `get_ranges` / 段预取。
  3. **E6 同构 CPU 模板边界：** E6 在两台同代 Sapphire Rapids `c3-standard-4` 上无损迁移（`cpu_template: null`）；跨代宿主机 Spot 热迁移需显式配置 Firecracker `--cpu-template`（如 `T2S`）并保持 `rootfs`/`vmlinux` 摘要一致。
  4. **单节点 GPU 弹性边界：** Firecracker 专注 CPU 隔离，GPU 通过 **Docker** 后端的 NVIDIA CDI 按需挂载（`spec_hint="gpu"` + `approved=true`，`--device=nvidia.com/gpu=<uuid|mig-id>`），不做显存快照。

---

## 架构总览

```mermaid
flowchart TB
  subgraph Edge["入口层 (核心 CLI · 4 工具 MCP · Harbor · 四语言 SDK)"]
    CLI["5 个核心命令: run / fork -n N / diff / apply / rollback / receipt verify (+ up / demo / shell)"]
    MCP["MCP 2026 (rmcp 3.17): 默认 4 工具精简面 (~650 tokens) · --mcp-profile legacy (34 工具) · 11 客户端"]
    HTTP["Axum REST + OpenAPI 3.1 + 可选 /sandboxes 兼容 + Ed25519 回执 + Git Smart HTTP + Preview Proxy + VT100 UI"]
    SDK["SDK (Rust / Python / TS / Go) · kelson-harbor (RL/评测) · 8 框架适配器"]
  end

  subgraph State["零 VM 状态与双卷 CoW 平面"]
    TX["kelson-tx: SQLite WAL data-first 提交 + BLAKE3 审计链 + Ed25519 ReceiptStore"]
    FS["kelson-fs + ChunkMapExt4Reader + ext4_fast_diff (InodePathCache): 零 VM 差异、100 MiB+ 直读、O(1) 分叉"]
    BLK["kelson-block: 双精简配置卷 (16 GiB Source + 32 GiB PruneFS Scratch)、64 KiB zstd 段、O(1) 分叉"]
    OBJ["kelson-core: ObjectStore (Memory / LocalFs / S3 / GCS ADC + CachedObjectStore) & PostgresHeadStore"]
  end

  subgraph Compute["按需计算与零 TAP 安全平面"]
    FC["Firecracker v1.19 + kelson-ublkd (双 /dev/ublkb* Writeback) + PID-1 Guest Agent (CLOCK_REALTIME + setsid 回收)"]
    EG["零 TAP AF_VSOCK 宿主机出口代理: RFC 5280 MITM CA + 动态密钥注入 + 64 KiB 流式 DLP"]
    EVAC["双节点 GCS Spot 抢占迁移: FIFREEZE + 59.11% 模板内存去重 + 冷机按需恢复"]
    ALT["DockerSandboxBackend (NVIDIA CDI 按需挂载 GPU) & LocalSandboxBackend"]
  end

  Edge --> TX
  Edge --> FS
  Edge --> BLK
  Edge --> Compute
  TX --> FS
  FS --> BLK
  BLK --> OBJ
  FC --> BLK
  FC --> EG
  FC --> EVAC
```

---

## MCP 2026 接入（默认 4 工具精简面 + 11 个主流客户端）

```bash
# 一键为已检测到的主流编码客户端写入默认 4 工具配置（~650 tokens）
kelson mcp install all --with-skill

# 如需全量 34 工具兼容模式（--mcp-profile legacy）
kelson mcp --mcp-profile legacy
```

支持全部 11 个客户端：`claude-code`、`codex`、`grok-build`、`cursor`、`antigravity`（别名 `agy`，全局 `~/.gemini/config/mcp_config.json`、工作区 `.agents/mcp_config.json`）、`gemini-cli`、`vscode`、`claude-desktop`、`windsurf`（现已更名为 Devin Desktop，别名 `devin`，工作区 `.devin/mcp_config.json`）、`cline`、`zed`。

在远程、反向代理或 Ingress 部署下，请设置 `KELSON_MCP_ALLOWED_HOSTS`（逗号分隔）以允许 `/mcp` 接受非回环 `Host` 请求头（默认 `rmcp` 仅允许 `localhost`、`127.0.0.1` 与 `::1`）。

默认 4 个职责独立的精简核心工具（不与本地 `read`/`write`/`grep` 工具冲突）：
1. `sandbox_exec` — 在隔离工作区或分支内执行命令（支持网络策略、暂存模式与签发 Ed25519 回执）
2. `workspace_branch` — 零 VM 分支管理：`fork`、`fanout`（1–64 路）、`rollback`（按提交或回执 ID）、`merge`（三方合并）、`list`、`delete`
3. `workspace_diff` — 零 VM 宿主机侧检查：`stat`、`patch`、`read`、`grep`（支持按分支、提交或回执 ID 对比）
4. `workspace_policy` — 获取或设置 `scratch_prefixes` 分流规则，并执行离线 Ed25519+BLAKE3 回执校验（`verify_receipt`）

---

## `kelson-harbor`（RL 与评测运行器）、多语言 SDK 与基准复现

### 开箱即用的 Harbor / Terminal-Bench / SWE-bench 适配器（`sdks/harbor/`）

一次预导入基准工作区（`base_workspace_id`），以 O(1) 并发派生数百个隔离评测分支，零 VM 执行评分，并为每个 Trial 落盘离线可验的 Ed25519+BLAKE3 签名回执，防止评测过程被篡改：

```bash
pip install kelson-harbor
harbor run --dataset terminal-bench@2.0 -a codex -m openai/gpt-5.6-sol \
  -e kelson_harbor:KelsonEnvironment \
  --ek url=http://127.0.0.1:8080 \
  --ek receipt_dir=./receipts
```

全部 `--ek` 参数（`base_workspace_id`、`network`、`allowed_hosts`、`warm_lease_ms`、`receipt_dir`、`verify_receipts`）见 [`sdks/harbor/README.md`](sdks/harbor/README.md)。

### 多语言零依赖 SDK 与主流 Agent 框架适配器

```bash
pip install kelson-sdk                 # 零依赖同步 + 异步客户端（import kelson）
pip install "kelson-sdk[async]"        # 可选原生 httpx.AsyncClient 传输层
npm install @kelsonfs/sdk              # 零依赖 TS SDK + /ai + /mastra 适配器
```

| 包名 | 路径 | 核心能力 |
|---|---|---|
| **Harbor RL/评测**（`kelson-harbor`） | `sdks/harbor` | Harbor / Terminal-Bench / SWE-bench 原生 `BaseEnvironment`，支持 O(1) 分叉与签名回执 |
| **Python**（`kelson-sdk`） | `sdks/python` | 零依赖同步 `KelsonClient` + 异步 `AsyncKelsonClient`（`py.typed`）+ 5 个框架适配器（`deepagents`、`openai_agents`、`pydantic_ai`、`google_adk`、`mini_swe_agent`） |
| **TypeScript**（`@kelsonfs/sdk`） | `sdks/typescript` | 零依赖 SDK + `@kelsonfs/sdk/ai`（Vercel AI SDK）+ `@kelsonfs/sdk/mastra`（Mastra 1.x） |
| **Go**（`github.com/kelsonfs/kelson/sdks/go`） | `sdks/go` | 零依赖 Go 客户端与 SSE 文件变更监听 |
| **Rust**（`kelson-client`） | `crates/kelson-client` | 基于 `kelson-api-types` 的原生异步 REST + 流式客户端 |
| **TS `ExecutionEnv`**（`@kelsonfs/pi-durable-env`） | `packages/pi-durable-env` | 持久化环境适配器（`KelsonSseWatcher`，真实 PG17 + RustFS S3 30/30 PASS） |

### 复现真机基准与运行测试套件

```bash
# 在支持嵌套虚拟化（Nested-KVM）的 Linux 主机上复现 E1–E6 + 真实 GCS 基准
./scripts/bench_gcp_kvm.sh

# 运行真实 RustFS S3 + PostgreSQL 17 + Docker 集成校验
./scripts/verify_live.sh

# SDK 与 Harbor 测试套件
(cd sdks/harbor && pytest -q)
(cd sdks/python && pytest -q)
(cd sdks/typescript && npm test)
(cd sdks/go && go test ./...)
(cd packages/pi-durable-env && npx vitest run)
```

---

## 自托管与 Open-Core 边界

本仓库是完整的**单节点开源核心引擎（`MIT OR Apache-2.0`）**——无许可证校验、无遥测上报、无隐式过期。监听非回环地址时强制要求 `KELSON_API_KEY`（除非显式传入 `--allow-insecure-no-auth`）。

- **容器镜像（[`Dockerfile`](Dockerfile)）：** Ubuntu 24.04 多阶段构建，内置 `kelson`、`kelson-ublkd` 与 `kelson-guest-agent`（`ghcr.io/kelsonfs/kelson`）。
- **Docker Compose（[`examples/docker_compose_quickstart.yml`](examples/docker_compose_quickstart.yml)）：** 单节点 `kelson` 对接 RustFS S3 与 PostgreSQL 17。
- **systemd（[`deploy/systemd/kelson.service`](deploy/systemd/kelson.service)）：** 加固版 Linux 系统服务单元。

无需修改开源内核，通过 4 个公开 Trait 即可向下游扩展：`AuthProvider`、`QuotaEnforcer`、`EgressRequestHook`、`AuditSink`。

- **社区开源版（本仓库，`$0`，`MIT OR Apache-2.0`）：** 单节点完整 Kelson 引擎（引擎 crate 与 `kelson-bench` 内含双卷 16/32 GiB `ublk` CoW + PruneFS Scratch、零 VM `ChunkMapExt4Reader` + `ext4_fast_diff` 与双节点 GCS Spot 检查点/恢复；`kelson serve` 提供零 TAP `AF_VSOCK` 出口代理 + CLI `--secret ENV@host` + 64 KiB 流式 DLP、本地磁盘 Ed25519+BLAKE3 回执、默认关闭的可选 REST JSON `/sandboxes` + `/envd` E2B 兼容、5 个核心 CLI 命令、默认 4 工具精简 MCP + 34 工具兼容模式覆盖 11 个客户端、`kelson-harbor`、四语言 SDK 与 8 个框架适配器、Git Smart HTTP、Preview Proxy、VT100 控制台、Docker + 单节点 NVIDIA CDI 按需挂载 GPU）。
- **Kelson Enterprise（`kelson-enterprise`，商业闭源 —— 详见 [`COMMERCIAL.md`](COMMERCIAL.md)）：**
  - **Team BYOC（`$399/月`，含 2 个 CPU 节点 / 最多 16 个活跃 VM 槽位，超出每节点 `+$125/月` 至 18 个节点 = `$2,399/月`，可选 GPU 节点 `+$399/节点/月`）：** 多节点 BLAKE3 亲和调度与 GPU 感知 Docker CDI 编排、Spot 抢占监控（现有 `v0.1.0` 服务端后端执行 `disk_only` 排空迁移）、托管 Secret Vault（AES-256-GCM DEK/KEK 信封加密、零重加密轮换、全局/工作区作用域、域名规则与流式 DLP）、高可用 PostgreSQL 17 `kelson-tx` + `LISTEN/NOTIFY` 缓存同步、OIDC/RBAC 与 HA Helm Chart。
  - **Enterprise VPC（`$2,500/月`，含 18 个 CPU 节点，超出 `+$125/CPU 节点/月`，可选 GPU 节点 `+$399/节点/月`）与 Air-Gap（`$60,000/年` 起，≤24 节点）：** 多租户配额/限流/CSV 成本归因、可吊销租户密钥、企业级 RFC 5280 MITM TLS CA + Dry-Run 策略模式 + SIEM DLP 告警、SIEM TLS + S3/GCS WORM 归档 + 签名合规证据包、自动热冷分层与 GC、Terraform 模块与 K8s Agent Sandbox CRD、专属 SLA 与纯离线 Ed25519 `KELSON-LIC-V1` 授权套件。

---

## 工作区 Crate 布局

| 路径 | 职责 |
|---|---|
| `crates/kelson-core` | 强类型 ID、`FenceToken`、`SubtreePolicy`、`ObjectStore`（Memory / LocalFs / S3 / GCS ADC / `CachedObjectStore`）、zstd + BLAKE3 `CasStore` |
| `crates/kelson-api-types` | 共享 REST 与 OpenAPI 3.1 DTO（`utoipa`） |
| `crates/kelson-client` | 强类型异步 Rust 客户端 SDK |
| `crates/kelson-block` | `TieredVolumeManifest` 64 KiB CoW 块引擎：双精简配置卷（16 GiB Source / 32 GiB Scratch）、范围索引 zstd 段、O(1) 分叉、压缩合并与 GC |
| `crates/kelson-fs` | 提交 DAG、`ChunkMapExt4Reader`（零 VM 100 MiB+ 直读）、`ext4_fast_diff` + `InodePathCache`、`HeadStore`（`PostgresHeadStore` + `rustls`）、三方合并 |
| `crates/kelson-tx` | 单机 SQLite WAL data-first 会话提交、`fork_session(asOf)`、不可变检查点注册表、BLAKE3 审计链与 `AuditSink` 钩子 |
| `crates/kelson-compute` | `FirecrackerTieredEngine`（双 `ublk` + `CLOCK_REALTIME` 同步 + GCS Spot 检查点/恢复）、零 TAP `AF_VSOCK` `EgressProxy` + 64 KiB 流式 DLP + RFC 5280 MITM CA、Docker（CDI 按需挂载 GPU）与 Local 后端 |
| `crates/kelson-guest-agent` | 极简 Guest PID 1（`/sbin/kelson-init`，`AF_VSOCK`）：`CLOCK_REALTIME` 同步、双卷挂载、`FIFREEZE`/`FITHAW`、`setsid` 进程回收（`0 EBUSY`）、vsock `ExecStream` 与 `VsockEgressBridge` |
| `crates/kelson-ublkd` | 常驻多槽位按需分页 `ublk` 守护进程（`libublk 0.5`，64 KiB CoW 块、共享 RAM/NVMe 缓存、`BLKFLSBUF` 隔离、H1 刷盘 / H2 CoW 提交） |
| `crates/kelson-server` | `kelson` CLI（`run`/`fork`/`diff`/`apply`/`rollback`/`receipt`/`up`/`demo`/`ws`/`exec`/`mcp`/`shell`）、Ed25519+BLAKE3 `ReceiptStore`、Axum REST + 可选 `/sandboxes` 兼容 + Git Smart HTTP + Preview Proxy + VT100 控制台、MCP 2026（默认 4 工具 + 全量 34 工具兼容模式）、`kelson-bench` |
| `sdks/harbor` | `kelson-harbor` 开箱即用 Harbor / Terminal-Bench / SWE-bench `BaseEnvironment`（附签名回执） |
| `sdks/{python,typescript,go}` | 零依赖 Python、TypeScript 与 Go SDK + 2026 Agent 框架适配器 |
| `packages/pi-durable-env` | 可选 TypeScript `ExecutionEnv` 适配器（`KelsonSseWatcher`，真实 PG17 + S3 30/30 PASS） |

## 延伸阅读

- [`docs/kvm_benchmark_report.md`](docs/kvm_benchmark_report.md) — GCP Nested-KVM + 真实 GCS E1–E6 实测报告与标准 Docker 同机基准对比
- [`docs/kvm_benchmark_results.json`](docs/kvm_benchmark_results.json) — 原始 E1–E6 与标准 Docker JSON 实测记录
- [`docs/architecture.md`](docs/architecture.md) · [`docs/openapi.json`](docs/openapi.json) · [`docs/live_verify_results.md`](docs/live_verify_results.md)
- [`COMMERCIAL.md`](COMMERCIAL.md) · [`TRADEMARKS.md`](TRADEMARKS.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md)

## 许可证

第一方代码采用 **MIT**（[LICENSE-MIT](LICENSE-MIT)）或 **Apache-2.0**（[LICENSE-APACHE](LICENSE-APACHE)）双许可，任选其一。

运行 `python3 scripts/audit_licenses.py --self-test && python3 scripts/audit_licenses.py` 可验证 **`0 GPL / 0 AGPL / 0 SSPL / 0 BUSL`**。传递依赖中的弱 Copyleft 文件级依赖已透明披露：Rust 侧 **`bitmaps 3.2.1`**（`MPL-2.0+`，经由 `libublk 0.5.1`）与 **`option-ext 0.2.0`**（`MPL-2.0`），`packages/pi-durable-env` 开发/测试依赖侧 **`lightningcss 1.33.0`**（`MPL-2.0`，12 个平台子包）。
