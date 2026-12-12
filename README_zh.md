# Tihu-Agent

[English](README.md) | **简体中文**

**Tihu-Agent** 是一套面向 **阿里云 Agent 攻防挑战赛（千行砺剑·智破天关）** 与 **TSecBench** 基准榜单研发的轻量化、全原创自主安全研究与 CTF/智能体对抗框架。

项目围绕 **固定前缀缓存（Prefix Caching）**、**CHAP 上下文交接协议**、**结构化黑板（Blackboard）**、**跨题经验进化库（EvolutionMemory）** 与 **双模型高低路由（`Fast` / `Pro`）** 构建，在单循环可预测架构下实现高命中率、低 Token 消耗与跨天断点恢复。

---

## 核心特性

- **严格 Prefix Caching 前缀锁定（`tihu_agent/core/llm_router.py`）**：确保 `messages[0]`（静态 `system_core.md`）与有序 `tools[...]` Schema 全程字节级不变；动态步数/预算/人工注入状态仅追加至最新尾部消息，最大化触发缓存折扣。
- **CHAP 上下文交接（`tihu_agent/core/handoff.py`）**：当单轮周期步数或 Token 达到阈值时，将新增事实、攻击面状态与已排除死路提炼沉淀至 `Blackboard` 与精炼摘要，随后清空对话历史开启全新上下文窗口继续攻坚。
- **多题 8 小时动态调度与多 Flag 生命周期（`tihu_agent/core/orchestrator.py`、`solver_loop.py`）**：
  - 三阶段竞赛节奏：**摸底期（前 25% 时间，单题小步数快筛）** $\rightarrow$ **攻坚期（55%）** $\rightarrow$ **残局冲刺期（20%）**。
  - 原生兼容单题多 Flag（区分部分 Flag 命中与 `challenge_completed` 彻底通关）、原子写盘断点恢复（`temp + fsync + os.replace`）以及 `EvolutionMemory` 跨题经验检索（`experiences.jsonl`）。
  - 高低模型路由：常规探测由 `Fast` 执行，连续报错或停滞时自动升级 `Pro` 接管并配合重复报错熔断切题。
- **安全边界受控工具链（`tihu_agent/tools/`、`tihu_agent/workers/`）**：
  - `bash_exec`：带硬超时（默认 30s、上限 120s）与跨平台进程组强杀清理的命令执行器。
  - `python_exec`：隔离临时目录脚本执行器，支持 `save_name` 持久化可复用脚本至 `custom_scripts/`。
  - `http_client`：基于 `httpx` 的可控 HTTP 客户端（默认不跟随重定向，支持 Header/Cookie/Query/Body 精细控制）。
  - `code_inspect`：目录树浏览、正则/关键字检索及按行号分段精读（可直接精读超长截断后的 `full_log_path`）。
  - `binary_inspect`：只读二进制静态检查封装（`file`、`checksec`、`strings`、`readelf`、`objdump`、`nm`、`overview`），缺失系统工具时提供纯 Python 回退与优雅降级。
  - `agent_prober`：目标智能体多轮会话池（`create_session`、`send_message`、`branch_session`、`reset_session`、`inspect_session`、`get_profile`），自动抽取并同步防御边界画像。
  - `run_subagent`：上下文隔离的轻量子智能体执行器，仅向主循环返回 `<= 3000` 字符的浓缩结论。
  - **严格 3000 字符截断铁律**：所有工具输出均由 `ToolResult` 校验头尾截断，完整原文自动落盘供按行精读。
- **单主干双平台配置开关（`config/settings.py`、`tihu_agent/adapters/`）**：
  - `PLATFORM_ADAPTER`：`mock | tsecbench | aliyun`
  - `HINT_MODE`：`disabled | extreme_fallback | roi_policy`

---

## 目录结构

```text
Tihu-Agent/
├── config/
│   ├── models.yaml               # 模型分层映射与成本估算单价表
│   └── settings.py               # Pydantic 配置与 PLATFORM_ADAPTER / HINT_MODE 开关
├── tihu_agent/
│   ├── main.py                   # cli / daemon 双模式入口
│   ├── core/                     # Orchestrator、SolverLoop、Blackboard、CHAP、Budget、Evolution、LLMRouter
│   ├── adapters/                 # PlatformAdapter 抽象契约、MockAdapter、TSecBenchAdapter、Aliyun 预留桩
│   ├── tools/                    # BaseTool（<=3000 字符契约）及全套工程工具链
│   ├── workers/                  # 上下文隔离 SubagentWorker / SubagentTool
│   ├── prompts/                  # 与代码解耦的系统提示词、CHAP/复盘 JSON 模板与 6 大领域 Skill 清单
│   └── utils/                    # 原子 CheckpointManager 与 JSONL TraceLogger
├── tests/                        # 单元测试、集成测试与本地模拟靶标（共 21 项测试）
├── Dockerfile                    # linux/amd64 精简非 root 运行镜像
├── .env.example                  # 环境变量配置模板
└── pyproject.toml                # 项目元信息与依赖清单
```

---

## 快速开始

### 1. 安装依赖

需要 Python `>= 3.11`。

```bash
pip install -e ".[dev]"
```

### 2. 配置环境变量

```bash
cp .env.example .env
# 在 .env 中填入 OpenAI 兼容模型网关地址、API Key、PLATFORM_ADAPTER 与 HINT_MODE
```

### 3. 运行单元测试与集成测试

```bash
python -m unittest discover -s tests -v
```

### 4. 本地离线 Mock 冒烟测试

```bash
python -m tihu_agent.main --mode cli --offline-mock --max-cycles 6
```

### 5. 对接 TSecBench 评测平台

```bash
# 在 .env 中配置 PLATFORM_ADAPTER=tsecbench、HINT_MODE=disabled、BENCHMARK_BASE_URL 与 BENCHMARK_TOKEN
python -m tihu_agent.main --mode daemon --platform tsecbench --hint-mode disabled
```

### 6. 构建运行镜像

```bash
docker build --platform linux/amd64 -t tihu-agent:latest .
```

---

## 工程文档

- [Global-Plan.md](Global-Plan.md) — 全局架构规划、接口契约与里程碑路线。
- [TSecBench-Training-Plan.md](TSecBench-Training-Plan.md) — TSecBench 阶梯刷题路线与 Token 成本预算指南。
