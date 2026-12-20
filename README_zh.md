<div align="center">

# Tihu-Agent

**面向长程自主安全评测与智能体攻防对抗的工程化框架**

[English](README.md) | [简体中文](README_zh.md)

![Version](https://img.shields.io/badge/version-v0.8.2-blue)
![Python](https://img.shields.io/badge/python-%3E%3D3.11-3776AB)
![Platform](https://img.shields.io/badge/container-linux%2Famd64%20non--root-2496ED)
![Modes](https://img.shields.io/badge/solver-Continuous%20%7C%20Cairn%20DAG-0ea5e9)
![Tests](https://img.shields.io/badge/tests-199%20passing-22c55e)

</div>

> **授权评测边界声明**：Tihu-Agent 仅面向授权 CTF 评测基准、受控安全实验沙箱及竞赛环境（如 **TSecBench** 与 **阿里云 Agent 攻防挑战赛**）设计与使用。

---

## 项目简介

**Tihu-Agent** 是一套以系统工程可靠性为核心原则研发的自主安全评测与 Agent-vs-Agent 对抗框架，专为长达 8 小时、多题并行、多 Flag 计分及动态容器重建的复杂基准测试场景打造。

不同于依赖脆弱长对话链或无界试错循环的原型脚本，Tihu-Agent 将自主安全求解建模为**可观测、可恢复、预算精确受控的异步调度状态机**：

- **精确时间与账本一致性**：基于单调时钟 `RunClock`、原子预算预留与 SQLite `usage_receipts` 幂等回执对账，在并发调度与异常崩溃重启下保证费用核算 **0 偏差**。
- **极致 KV-Cache 缓存对齐**：通过 `messages[:2]` 静态前缀逐字节锁定与有序冻结的工具 Schema，最大化长程多步交互的 Prompt Cache 命中率；配合原子轮次归档与 CHAP 上下文交接协议防止上下文退化。
- **双求解引擎 × 双调度拓扑**：内置高吞吐 **`continuous` 连续主线循环**（Flash 推进 + 只读反幻觉 Supervisor + 工具型 Pro Takeover）与 **`cairn` 宏 DAG 编排**（`Bootstrap -> Reasoner -> IntentWorker`），无缝适配 **`multi_slot_coverage`** 多题轮转与 **`single_challenge_stream`** 阿里云单题流式波次赛制。
- **实证驱动黑板与离线 FTS5 RAG**：以结构化 `Blackboard` 严格隔离已验证事实、待验证候选、死路黑名单与代际认证会话；内置只读 `mode=ro` SQLite FTS5 + BM25 离线检索引擎与跨题 `EvolutionMemory` 经验记忆库。
- **全链路硬护栏与容器化运行时**：15 个受控工具统一执行 `<= 3,000` 字符摘要截断、`stdin=DEVNULL`、进程组强杀清理、防框架自内省硬护栏、每题独立 `solve_scripts/` 沉淀，以及 `linux/amd64` 非 root（`tihu`）容器内置 `radare2` + `r2ghidra` 与 Playwright。

---

## 系统总体架构

```mermaid
flowchart TB
    subgraph Entry["入口与配置层"]
        CLI["main.py (cli / daemon 双模式入口)"]
        CFG["config/settings.py + models.yaml"]
        CLI --> CFG
    end

    subgraph Control["编排与调度控制面"]
        ORCH["Orchestrator (multi_slot_coverage / single_challenge_stream)"]
        CLOCK["RunClock (单调墙钟，无并发双计)"]
        RES["ResourceRegistry (owner_proof_ref 容器归属守卫)"]
        ORCH --> CLOCK
        ORCH --> RES
    end

    subgraph Solver["双引擎求解面 (SolverLoop)"]
        PRE["PreRecon (确定性前置表面测绘)"]
        CONT["Continuous 模式 (Flash 主线 + Supervisor + 工具型 Pro Takeover)"]
        CAIRN["Cairn 宏 DAG (Bootstrap -> Reasoner -> IntentWorker)"]
        FLAGG["关机前防漏提交通道 (Pre-Close Flag Guard & 验证门)"]
        PRE --> CONT
        PRE --> CAIRN
        CONT --> FLAGG
        CAIRN --> FLAGG
    end

    subgraph State["状态、上下文与离线知识面"]
        BB["Blackboard (事实 / 攻击面 / 代际会话 / Flag / 死路)"]
        CTX["上下文归档 (read_context) & CHAP 交接协议"]
        RAG["离线 DocsIndex (SQLite FTS5 + BM25 mode=ro)"]
        EVO["EvolutionMemory (独立运行期跨题经验库)"]
        CONT <--> BB
        CAIRN <--> BB
        CONT <--> CTX
        CAIRN <--> CTX
        CONT --> RAG
        CAIRN --> RAG
        ORCH --> EVO
        RAG -.-> EVO
    end

    subgraph LLMPlane["模型路由与财务对账面"]
        ROUTER["LLMRouter (Fast / Pro / Reasoner + WeakKeyDictionary 信号量)"]
        BUDGET["BudgetTracker (全局硬封顶先于倍率 + 原子预留/结算)"]
        DB["SQLite EvidenceStore (usage_receipts) + 原子检查点 + TraceLogger"]
        ROUTER <--> BUDGET
        ROUTER --> DB
        ORCH --> DB
    end

    subgraph Exec["受控工具链与平台适配层"]
        TOOLS["15 个护栏化工具 + SubagentWorker (<=3000 字符契约)"]
        ADAPTER["PlatformAdapter (TSecBench / Aliyun / Mock)"]
        CONT --> TOOLS
        CAIRN --> TOOLS
        ORCH <--> ADAPTER
        FLAGG --> ADAPTER
    end

    CLI --> ORCH
    ORCH --> PRE
    CONT <--> ROUTER
    CAIRN <--> ROUTER
```

---

## Agent 核心流程图

### 1. 宏调度器与双模式状态机（Orchestrator）

Tihu-Agent 将**赛制调度策略**与**单题求解内核**解耦，支持两套生产调度拓扑：

- **`multi_slot_coverage`**（面向 TSecBench 等多题集）：三阶段节奏（`Coverage -> Revisit -> Closing`），具备公平轮转周期冷却、无空闲竞争者时的持久化墙钟冷却（`revisit_cooldown_until_ts`）以及防极速重启的 `early_thaw` 墙钟硬锁。
- **`single_challenge_stream`**（面向阿里云单题流式赛制）：强制 `effective_concurrency = 1`、零摸底抢占、目录接口临时异常退避重试，以及基于 `is_stream_finished()` 的 0-LLM 下一波次轮询，确保单题受阻绝不提前中断整场流。

```mermaid
flowchart TD
    START(["启动运行 (cli / daemon)"]) --> LOAD["加载检查点并重放 SQLite usage_receipts 账本"]
    LOAD --> LIST["adapter.list_challenges() & V1 前缀/实端口分类路由"]
    LIST --> MODE{"schedule_mode?"}

    MODE -- "single_challenge_stream" --> STREAM["effective_concurrency = 1，零抢占"]
    MODE -- "multi_slot_coverage" --> STAGE["计算宏阶段 (Coverage / Revisit / Closing)"]

    STAGE --> FILTER["筛选就绪池 (瞬态冷却 + 周期冷却 + 墙钟冷却)"]
    FILTER --> READY{"是否存在就绪题目?"}
    READY -- "否：全员处于墙钟冷却" --> WAIT["按剩余墙钟休眠等待 revisit_cooldown_until_ts 到期"]
    WAIT --> LIST
    READY -- "否：仅受周期冷却阻塞" --> THAW["选择性 early_thaw (严禁提前解冻墙钟冷却中题目)"]
    THAW --> DISPATCH
    READY -- "是" --> DISPATCH["派发槽位并在 ResourceRegistry 注册归属"]

    STREAM --> SPOOL{"当前波次有可运行题目?"}
    SPOOL -- "否" --> SFIN{"adapter.is_stream_finished()?"}
    SFIN -- "否" --> SPOLL["0-LLM 退避轮询等待下一波新题"]
    SPOLL --> LIST
    SFIN -- "是" --> END(["生成 run_manifest.json 并收尾退出"])
    SPOOL -- "是" --> DISPATCH

    DISPATCH --> SOLVE["SolverLoop.solve_challenge()"]
    SOLVE --> OUT{"退出结果 / 异常类型"}

    OUT -- "solved" --> DISTILL["EvolutionMemory 战后经验蒸馏沉淀"]
    OUT -- "global_* / *_reservation_exceeded" --> ISOLATE["绝不写入 stalled_ids (短退避重试或全局停机)"]
    OUT -- "budget_paused (单题限额)" --> PAUSE["标记 budget_paused (跳过无效 LLM 蒸馏)"]
    OUT -- "step_slice_done (快速退片且无竞争者)" --> COOL["写入 30s 墙钟冷却 revisit_cooldown_until_ts"]
    OUT -- "step_slice_done (存在空闲竞争者)" --> ROTATE["设置公平轮转周期冷却"]

    DISTILL --> RELEASE["安全关停容器 (校验 owner_proof_ref 防误关)"]
    ISOLATE --> RELEASE
    PAUSE --> RELEASE
    COOL --> RELEASE
    ROTATE --> RELEASE
    RELEASE --> CHECK{"触发全局硬上限或全部终结?"}
    CHECK -- "否" --> LIST
    CHECK -- "是" --> END
```

---

### 2. 单题核心求解闭环（`continuous` 连续模式）

`continuous` 模式以单条连续 Flash 推理主线保持完整状态记忆，并叠加确定性停滞检测、只读反幻觉 Supervisor 督导（含 5 步执行宽限窗）、工具型 Pro Takeover 破局窗口以及关机前高置信防漏提交守卫：

```mermaid
flowchart TD
    ENTER(["进入 _solve_continuous_in_scope"]) --> STARTC["启动靶机容器 & 失效旧代 auth_sessions"]
    STARTC --> RECON["确定性 PreRecon + 锚点 A (Bootstrap) Auto-RAG"]
    RECON --> LOOP{"容器 TTL / 切片步数 / 预算充足?"}

    LOOP -- "耗尽" --> PRECLOSE["关机前防漏守卫 (_verify_flag_candidate, 限 <=1 次提交)"]
    LOOP -- "充足" --> FORCEPRO{"触发 initial_force_pro_takeover?"}

    FORCEPRO -- "是" --> PROWIN["工具型 Pro Takeover (_run_react_window tier=pro)"]
    FORCEPRO -- "否" --> ARCH["超限历史轮次归档 (严格保持 messages[:2] 不变)"]

    ARCH --> CHAPCHK{"归档后估算 Token >= chap_token_threshold?"}
    CHAPCHK -- "是" --> CHAP["CHAP 交接压缩 -> 重建干净 Epoch 对话"]
    CHAPCHK -- "否" --> FLASH["Flash ReAct 执行轮 (Fast 档位 + 全工具)"]
    CHAP --> FLASH

    FLASH --> HASTOOL{"模型是否发出工具调用?"}
    HASTOOL -- "否" --> NUDGE{"no_tool_nudge_count < 3?"}
    NUDGE -- "是" --> APPENDN["注入防早停提醒并继续推进"]
    APPENDN --> LOOP
    NUDGE -- "否" --> INPLACE{"无空闲竞争者且 TTL 充足?"}
    INPLACE -- "是 (<=2 次)" --> LOOP
    INPLACE -- "否" --> PRECLOSE

    HASTOOL -- "是" --> EXEC["执行工具 (3000 字符截断 / 自内省护栏 / 诊断上浮)"]
    EXEC --> SOLVED{"平台确认 CHALLENGE COMPLETED?"}
    SOLVED -- "是" --> WIN(["返回 Solved 结果"])
    SOLVED -- "否" --> PROG{"产生新 verified 事实 / 新会话 / 新 Flag?"}

    PROG -- "是" --> RESET["清零停滞计数 & 激活 promising_bonus_granted"]
    RESET --> LOOP

    PROG -- "否" --> GRACE{"处于 Supervisor 宽限期内 (>=5 步)?"}
    GRACE -- "是" --> LOOP
    GRACE -- "否" --> ZEROCHK{"consecutive_zero_progress_reviews >= 2?"}

    ZEROCHK -- "是且督导次数已用尽" --> PROWIN
    PROWIN --> PROOUT{"Pro 窗口解出或取得进展?"}
    PROOUT -- "解出" --> WIN
    PROOUT -- "取得新进展" --> RESET
    PROOUT -- "仍无进展" --> PRECLOSE

    ZEROCHK -- "否" --> SUPCHK{"停滞步数达阈值且督导未满额?"}
    SUPCHK -- "是" --> SUP["锚点 B Auto-RAG + 只读反幻觉 Supervisor (supervisor.md)"]
    SUP --> SUPGUARD["注入破局指令 -> 开启 5 步执行宽限窗"]
    SUPGUARD --> LOOP
    SUPCHK -- "否" --> LOOP

    PRECLOSE --> CLOSE(["原子写盘检查点 & 释放容器"])
```

---

### 3. KV-Cache 前缀内存布局、上下文交接与离线 RAG 管线

```mermaid
flowchart LR
    subgraph Prompt["Prompt 内存布局 (KV-Cache 对齐)"]
        M0["messages[0]: 静态 system_core.md (逐字节锁定)"]
        M1["messages[1]: 静态题目简报与领域指南 (逐字节锁定)"]
        M2["messages[2..N]: 动态交互轮次、黑板快照与尾部状态"]
        SCH["冻结有序 OpenAI Tool Schemas"]
        M0 --- M1 --- M2
    end

    subgraph Overflow["双层上下文内存治理"]
        SPLIT["_split_into_turns (assistant+tool 原子成组)"]
        JSONL["作用域隔离归档 JSONL (read_context :: 校验)"]
        HANDOFF["ChapHandoffManager (提炼沉淀至 Blackboard + 摘要)"]
        M2 --> SPLIT --> JSONL
        M2 --> HANDOFF
    end

    subgraph Retrieval["双锚点离线 RAG (运行期零写入知识库)"]
        QEXT["查询提取 (题干 + 近期实测输出 + 安全 dead.item 排除)"]
        FTS["prebuilt_kb.sqlite (mode=ro, asyncio.to_thread, 10 列 BM25)"]
        CACHE["不可变 tuple 与序列化 FTS5 字节缓存 (~1ms 装载)"]
        CAT["类目兼容硬过滤 & doc_id#span 细粒度去重"]
        EXPFTS["独立运行期 EvolutionMemory FTS5 (exclude_challenge_id + expires_at)"]
        QEXT --> FTS
        QEXT --> CACHE
        QEXT --> EXPFTS
        FTS --> CAT
        CACHE --> CAT
        EXPFTS --> CAT
        CAT -->|"<=950 字符精炼参考线索"| M2
    end
```

---

## 核心架构与工程设计详解

### 1. 双求解引擎与微轮次/宏步预算解耦

| 维度 | `continuous` 连续模式 | `cairn` 宏 DAG 模式 |
|---|---|---|
| **执行拓扑** | 单条连贯 Flash 主线 + 按需只读 Supervisor + 工具型 Pro Takeover | 宏阶段编排：`Bootstrap (<=6 步)` -> `Reasoner (Pro)` -> `IntentWorker (parallel / deep_single)` |
| **步数预算** | 解耦微轮次上限：`continuous_challenge_max_steps = 240`，单切片 `80` 步 | 宏步上限：`challenge_max_steps = 80` |
| **多 Flag 与突破加成** | 多 Flag 按 `3.0x` 放大（`720` 步），新 verified/session 突破激活 `+30` `promising_step_bonus` | `3.0x` 倍率放大 + 按信号动态 `deep_single` / `parallel` 拆单 |
| **三层升级阶梯** | `Flash` -> 只读 `Supervisor`（`>=5` 步宽限期）-> 工具型 `Pro Takeover`（`<=9` 步/次，默认每题最多 `2` 次） | `Flash Worker` -> `Reasoner` -> `Pro Takeover`（耗尽强制收口） |
| **防早停护栏** | 全 `schedule_mode` 启用有界 `no_tool_nudge_count < 3` + 单活题 TTL 内原地续跑 | 验证门 + 最低投入护栏 + 关机前防漏提交守卫 |

### 2. 结构化认识论黑板与容器代际隔离

- **严格认识论分层**（`tihu_agent/core/blackboard.py`）：区分必须带工具证据引用的 `verified` 事实、待验证 `candidate` 候选、冲突 `disputed` 条目、`attack_surface` 攻击面状态机（`untested`/`probing`/`exploited`/`dead`）、`active_hypotheses` 与 `ruled_out` 死路清单。
- **页脚优先锁定快照**：`to_snapshot_markdown()` 先构造并锁定关键页脚（`auth_sessions`、`discovered_flags`、`rejected_flags`、`unlocked_hints`），再将剩余字符配额动态分配给攻击面与事实正文，杜绝重复拼接与关键信息被截尾。
- **精准地址重映射与代际会话隔离**：`find_stale_container_hosts()` 仅基于 `known_old_urls` 精准识别历史入口（绝不盲扫改写内网 RFC1918 `/16` 横向节点）；每次容器重建（即使复用同 IP）递增 `instance_generation` 并显式调用 `invalidate_stale_sessions()`。
- **每题独立脚本沉淀**：`python_exec(save_name=...)` 通过上下文动态 getter 落盘至每题专属 `solve_scripts/` 目录（内容冲突自动追加 8 位 SHA-256 后缀、同步写入 `blackboard.discovered_artifacts` 并在超长截断时强保留 `[saved_script=...]`），容器重建后可一键重放恢复前置状态。

### 3. 双锚点离线 SQLite FTS5 RAG 与跨题经验库

- **只读预编译语料库**（`tihu_agent/evaluation/docs_index.py`、`scripts/build_offline_kb.py`）：`prebuilt_kb.sqlite` 严格以 `file:...?mode=ro` 经 `asyncio.to_thread` 查询，内置 10 列 `bm25(...)` 权重守卫、不可变 tuple / 序列化 FTS5 字节缓存（本地装载 `~1ms`）及短词保权截断（`CVE > 版本号 > 核心技术缩写 > 普通词`）。
- **类目兼容过滤与安全排词**：`is_doc_compatible_with_category()` 防止跨领域噪音注入（如二进制逆向题屏蔽纯 Web 专题卡）；`exclude_terms` 仅从显式 `dead.item` 提取且严禁与当前 query 词重叠；注入去重粒度精确到 `doc_id#span`。
- **运行期隔离经验库**（`tihu_agent/core/evolution.py`）：自动脱敏具体 IP 与 Flag 后写入独立 `evolution_db/`，过滤占位串、纳入 `solve_scripts/`（`.py`/`.sh`）、在 `budget_paused` 时跳过无效 LLM 蒸馏，并在检索时支持 `exclude_challenge_id` 与 `expires_at` 过期过滤。

### 4. 财务账本、并发安全与平台不变量

- **单调时钟 `RunClock`**：全局已耗时间严格源自单一单调时钟，多槽并发下无双倍计时漂移。
- **原子预留与 SQLite 幂等回执**：全局 `max_total_cost_usd` 硬封顶先于单题倍率校验执行；每次 LLM 调用先原子预留再落盘 SQLite `usage_receipts`（`INSERT OR IGNORE`），崩溃重启自动重放且账本对账差值 `0.0`。
- **事件循环隔离信号量**：`LLMRouter` 采用 `weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore]` 管理并发上限，所有异常与取消分支均在 `finally:` 中确保释放。
- **归属证明与零提示 HTTP 截断**：`TSecBenchAdapter` 在 `/close` 前强制校验 `ResourceRegistry` 的 `owner_proof_ref` 防止误关外部活跃槽位；支持 V1 编码前缀优先路由与 `start_challenge()` 实端口二次校正；`HINT_MODE=disabled` 下由四层链路保证 0 次提示接口请求。

### 5. 全护栏工具链（15 个内置工具）

所有工具继承 `BaseTool`（`tihu_agent/tools/base.py`），统一强制执行 **3,000 字符摘要截断 + 全量原文落盘 `full_log_path`**、`stdin=asyncio.subprocess.DEVNULL`、跨平台进程组强杀、`finally: _close_subprocess_transport(proc)` 零异步告警清理及结构化 `invalid_timeout` 返回。

| 类别 | 工具名 | 核心工程能力与安全护栏 |
|---|---|---|
| **命令与脚本** | `bash_exec`, `python_exec` | 硬超时（`0.1–120s`）、`stdin=DEVNULL`、进程组清理、**防框架自内省硬护栏**（拦截读取框架源码、`trace_*.jsonl`、`tihu_state.db`、`site-packages/tihu_agent`）、每题独立 `solve_scripts/` 落盘与超长保留 `[saved_script=...]` |
| **HTTP 与浏览器** | `http_client`, `batch_probe`, `browser_inspect`, `callback_listener` | 按题隔离持久化 Cookie 罐（`session_name`）、流式响应体上限、`fuzz_payloads` / `race_burst` 并发探测与软 404 均等模板诊断、Playwright DOM 交互、作用域化外带回调监听 |
| **二进制与源码** | `binary_inspect`, `code_inspect` | `radare2` + `r2ghidra`（三端统一 `r2pipe.open(..., flags=["-N"])`、`SLEIGHHOME`）、`strings` 流式先过滤后截断、多级反编译/反汇编回退（`[status=resolved_via_fallback]`）、根目录受限的代码树/检索/按行精读 |
| **智能体对抗** | `agent_prober` | 目标智能体多轮会话池（`create/send/branch/reset/inspect/get_profile`），兼容 `simple_json` / `openai_chat` / `form` 协议与防御画像同步 |
| **状态、上下文与知识** | `search_docs`, `query_ledger`, `read_context`, `update_blackboard`, `submit_flag`, `run_subagent` | 5 模式 FTS5 离线检索（`all/technique/advisory/payload/experience`）、`::` 作用域隔离分页回查归档、占位符拦截 + 单回合限流 + `flag_sha256_prefix` 审计提交、上下文隔离 `SubagentWorker`（透传 `step_limit_override`） |

---

## 目录结构

```text
Tihu-Agent/
├── config/
│   ├── models.yaml                     # Fast / Pro / Reasoner 分层映射与定价表
│   └── settings.py                     # Pydantic v2 全局配置（预算、适配器、HINT_MODE、Auto-RAG）
├── tihu_agent/
│   ├── main.py                         # cli / daemon 统一入口与工具装配
│   ├── core/
│   │   ├── orchestrator.py             # 双模式编排器、墙钟/周期冷却与 RunManifest 汇总
│   │   ├── solver_loop.py              # Continuous 与 Cairn 双求解引擎、督导、Pro Takeover、防漏守卫
│   │   ├── blackboard.py               # 认识论黑板、代际会话隔离与页脚优先快照渲染
│   │   ├── handoff.py                  # CHAP 周期交接压缩器
│   │   ├── budget.py                   # RunClock 集成、全局硬限与 HintChestPolicy
│   │   ├── llm_router.py               # 多档位模型路由、WeakKeyDictionary 信号量与 KV-Cache 校验
│   │   ├── evidence_store.py           # 持久化 SQLite usage_receipts 与证据账本
│   │   ├── receipts.py                 # RunClock 单调时钟与不可变消费回执
│   │   ├── resource_state.py           # 容器 ResourceRegistry (owner_proof_ref) 与覆盖统计
│   │   ├── evolution.py                # 跨题 EvolutionMemory 蒸馏与检索
│   │   └── pre_recon.py                # 确定性开局表面测绘
│   ├── adapters/
│   │   ├── base.py                     # PlatformAdapter 抽象契约与数据结构
│   │   ├── tsecbench_adapter.py        # TSecBench V1 前缀/实端口分类、归属守卫与 HINT_MODE 拦截
│   │   ├── aliyun_adapter.py           # 阿里云单题流式波次赛制适配器
│   │   └── mock_adapter.py             # 离线确定性 Mock 靶场
│   ├── evaluation/
│   │   ├── docs_index.py               # 只读 SQLite FTS5 + BM25 检索引擎与类目过滤
│   │   └── review.py                   # 确定性黑板矛盾与过期依据审校器
│   ├── tools/                          # 15 个护栏化工程工具与 BaseTool 子进程契约
│   ├── workers/                        # SubagentWorker 与 Cairn IntentWorker
│   ├── prompts/                        # 与代码解耦的顶层系统/裁决/督导/交接模板及领域指南
│   ├── kb/                             # 离线知识源（CI 阶段编译为只读 prebuilt_kb.sqlite）
│   └── utils/                          # 原子 CheckpointManager 与结构化 JSONL TraceLogger
├── scripts/
│   └── build_offline_kb.py             # 离线 SQLite FTS5 语料编译器
├── tests/                              # 跨平台回归与不变量测试套件（199 项全绿）
├── .github/workflows/build-image.yml   # 自动化 pytest、KB 编译、linux/amd64 镜像构建与双模式冒烟
├── Dockerfile                          # 多阶段 linux/amd64 非 root 镜像（radare2 + r2ghidra + Playwright）
└── pyproject.toml                      # 项目元数据与依赖（v0.8.2）
```

---

## 快速开始

### 1. 安装依赖

需要 **Python >= 3.11**。

```bash
pip install -e ".[dev]"
```

### 2. 配置环境变量

复制 `.env.example` 为 `.env` 并配置 OpenAI 兼容网关、模型档位及平台开关：

| 环境变量 | 示例 / 默认值 | 说明 |
|---|---|---|
| `PLATFORM_ADAPTER` | `mock` / `tsecbench` / `aliyun` | 目标评测平台适配器 |
| `HINT_MODE` | `disabled` / `extreme_fallback` / `roi_policy` | 四层提示宝箱策略（`disabled` 保证 0 次提示 HTTP 请求） |
| `TIHU_BUDGET__SOLVER_MODE` | `cairn` / `continuous` | 求解引擎模式选择 |
| `TIHU_BUDGET__SCHEDULE_MODE` | `multi_slot_coverage` / `single_challenge_stream` | 编排调度拓扑选择 |
| `TIHU_BUDGET__CONTINUOUS_CHALLENGE_MAX_STEPS` | `240` | `continuous` 模式下单 Flag 题目解耦微步上限 |
| `TIHU_BUDGET__CONTINUOUS_MAX_STEPS_PER_SLICE` | `80` | `continuous` 模式单切片最大微步数 |

### 3. 运行全量回归与不变量测试

```bash
python -m pytest -v -W default
```

### 4. 双模式离线 CLI Mock 冒烟测试

```bash
# Cairn DAG 模式
TIHU_BUDGET__SOLVER_MODE=cairn python -m tihu_agent.main --mode cli --platform mock --offline-mock --max-cycles 3

# Continuous 连续模式
TIHU_BUDGET__SOLVER_MODE=continuous python -m tihu_agent.main --mode cli --platform mock --offline-mock --max-cycles 3
```

### 5. 编译离线 FTS5 知识库

```bash
python scripts/build_offline_kb.py --kb-dir tihu_agent/kb --output tihu_agent/kb/prebuilt_kb.sqlite --corpus-version v0.8.2
```

### 6. 构建与运行容器镜像（`linux/amd64` 非 root `tihu`）

```bash
docker build --platform linux/amd64 -t tihu-agent:v0.8.2 .

# 在镜像内运行 continuous 模式离线冒烟
docker run --rm -e TIHU_BUDGET__SOLVER_MODE=continuous tihu-agent:v0.8.2 --mode cli --platform mock --offline-mock --max-cycles 3

# 守护进程模式对接 TSecBench
python -m tihu_agent.main --mode daemon --platform tsecbench --hint-mode disabled
```

---

## 工程文档

- [Global-Plan.md](Global-Plan.md) — 全局架构规划、接口契约与演进路线。
- [CHALLENGES_API.md](CHALLENGES_API.md) — 平台题目生命周期 API 规范。
- [SDK_API.md](SDK_API.md) — 平台 SDK 集成说明。
- [TSecBench-Training-Plan.md](TSecBench-Training-Plan.md) — TSecBench 评测路线与 Token 成本预算指南。
