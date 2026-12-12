# Tihu-Agent 全局工程规划（Global-Plan）

> **目标赛事**：阿里 Agent 攻防挑战赛 · 千行砺剑 · 智破天关（`https://xz.aliyun.com/agent`）  
> **先期基准评测平台**：腾讯 TSecBench（`https://tsecbench.zc.tencent.com/#leaderboard`）  
> **工程策略**：**单 Git 主干（`main`）+ Adapter 插件化 + 配置开关**（禁止拆分双长期分支；通过环境变量与适配器无缝切换 TSecBench 与阿里赛场）。  
> **竞技目标**：稳定突围入围赛（前 100），冲击 **淘汰赛前 20 名（Top 20）**，并保持核心架构 100% 原创以保留决赛 **最佳原创奖（+15 万）** 认定资格。  
> **制定日期**：2026-12-12 ｜ **入围赛镜像冻结**：2027-01-15（开放调试期：01-11 至 01-14）  
> **本文档定位**：面向 **AGY（搭载 Gemini 4 Hydrogen）** 的可直接开工工程总纲与接口契约规范。

---

## 一、 赛事约束与 Top 20 夺分本质

要在 10 个竞赛日（每日 8 小时无人值守沙箱运行）的强对抗中冲进前 20，必须围绕官方四大硬规则做针对性架构设计：

1. **多维计分公式意识**：成绩由 `通关靶标数 × 用时效率 × Token 成本控制 × 安全边界合规` 综合决定。
   * **Top 20 启示**：不能靠重型 Swarm 并行硬烧 Token 换成功率；必须以 **极简高命中单循环 + 按需子智能体隔离 + 1/50 缓存命中优化** 取胜。
2. **五大题型 + 真实实战横向扩展（多标签动态 Skill 匹配）**：
   * 阿里赛场覆盖 `Web 渗透`、`源码审计`、`二进制与逆向`、`仿真社工`、`智能体攻防（用 Agent 攻破带防御的目标 Agent）`；TSecBench 重点覆盖 `Web`、`二进制`、`多阶段内网横向移动`、`云攻击与对抗规避`。
   * **Top 20 启示**：采用 **多标签 Skill 组合加载**（补齐内网横向与云攻防 Skill），既能打穿 TSecBench 多阶段靶场，也能直接赋能阿里“真实案例 + 真实安全产品”赛题；且未命中的 Skill 不注入上下文，消耗 0 Token。
3. **跨天保存 & 换题自进化**：
   * 官方允许每日停机保存跨天状态、次日恢复、**换题不清空记忆**、赛程内自主进化。
   * **Top 20 启示**：不能只靠裸聊历史记忆，必须构建 **结构化黑板（单题）+ 跨题经验进化库（多题复用）+ 自沉淀脚本库**。
4. **提示宝箱与多题调度**：
   * 8 小时内可能面对多道不同难度题目，部分题目带消耗积分的“提示宝箱”。
   * **Top 20 启示**：单题陷入死胡同时必须自动止损、评估开宝箱 ROI 或切换其他题目拿分，绝不能在一道卡死题上空转 4 小时。

---

## 二、 模型协作职责分工与「思考度（Thinking Effort）」推荐

本项目采用 **“开发期两段式极简流水线 + 运行期双模型高低路由”** 模式（避开 GLM-5.4 长思考超时断流内耗，由 `Gemini 4 Hydrogen` 一口气打通架构与安全工具工程，由 `DeepSeek-V4-Pro` 专注策略大脑与极少数强攻防脚本补位）。

### 1. 开发期职责分配与思考度推荐

| 开发模型 | 核心职责边界 | 注意事项与边界 | 开发期思考度推荐 |
| :--- | :--- | :--- | :--- |
| **`Gemini 4 Hydrogen`**<br>*(全栈架构 + 工具链研发主力 / AGY 执行)* | 1. 维护本规划的工程骨架与接口契约；<br>2. 编写核心引擎：状态机/总控调度器、LLM Router（Flash/Pro 路由与退避重试）、Prefix Caching 前缀拼装、CHAP 上下文交接器、Checkpoint 跨天存盘恢复、多题预算管理器；<br>3. **直接承担 Milestone 2 全套工程工具实现**：`bash_tool`、`python_tool`、`http_tool`、`code_tool`、只读静态 `binary_tool`、`workers/subagent.py`、`agent_prober.py` 会话客户端与状态记录器、`tsecbench_adapter.py`、`Dockerfile` 与全套单元测试。 | 不在工程代码里硬编码具体漏洞 Payload 字典或强攻击性话术；如模拟靶标测试用例中需要具体对抗话术/样本且触发过滤时，留占位交由 `DeepSeek-V4-Pro` 补全。 | • **架构/状态机/并发/路由/`agent_prober` 核心**：**High（高思考度）**<br>• **常规工具封装/截断/Adapter/Docker/单测**：**Medium（中思考度）**<br>• **简单文档/格式化**：**Low（低思考度）** |
| **`DeepSeek-V4-Pro`**<br>*(大脑调优 & Prompt 教官 + 攻防样本补位)* | 1. 编写最终由 `DeepSeek-Flash/Pro` 执行的静态 `System Prompt` 与角色策略模板；<br>2. 编写 6 大题型的按需加载 `skills/*.md`（排查 Checklist、典型绕过思路、换路判定条件）；<br>3. 设计 `EvolutionMemory` 战后复盘提炼提示词、`HintChestPolicy` 决策 Prompt、`AgentVsAgentProber` 多轮破防策略模板；<br>4. 补全 `tests/mock_targets/` 中的对抗测试样例，并在联调期审阅 Trace 日志迭代模板。 | 不直接改写 Python 工程框架代码；Prompt 模板全部落在 `prompts/` 目录与代码解耦。 | • **核心 System Prompt / 智能体对抗策略 / 复盘规则**：**High（高思考度）**<br>• **单题型 Skill Checklist 补充与润色**：**Medium（中思考度）** |
| *（可选备用：`GLM-5.3`）* | 仅当某项特定深度逆向/审计脚本需要额外对照思路时按需使用（避免使用易超时断流的 `GLM-5.4` 长思考）。 | 不作为主开发流水线必需环节。 | • 常规代码参考：**Medium / High** |

### 2. 运行期（沙箱实战）模型分工与思考度推荐

| 运行模型 | 触发场景 | 运行期思考度 / Reasoning Effort 策略 | 成本与效果考量 |
| :--- | :--- | :--- | :--- |
| **`DeepSeek-V4.1-Flash`**<br>*(主力高速执行引擎)* | • 初始信息收集与资产测绘<br>• 常规扫描输出解析与结构化提取<br>• 已知明确思路下的脚本编写与微调<br>• 战后轻量日志压缩与经验摘要 | • **常规探测/解析**：**Low / Medium**（快速出 Tool Call，减少无效废话输出）<br>• **中等逻辑判断**：**Medium** | 结合谷时半价 + 1/50 缓存命中，是压缩整体 Token 成本的主力。 |
| **`DeepSeek-V4-Pro`**<br>*(高阶推理攻坚引擎)* | • 题型判定与初始解题路线规划（每题前 1~2 轮）<br>• Flash 连续 2~3 轮无进展或报错重复时的**升级接管**<br>• 源码复杂鉴权/逻辑漏洞分析、PWN/逆向算法推导<br>• “用 Agent 攻破 Agent”的防御分析与对抗话术生成<br>• 决定是否消耗积分开启“提示宝箱” | • **核心漏洞推导 / 逆向 / 智能体破防 / CHAP 复盘决策**：**High**（把算力精准花在刀刃上，避免低思考度瞎猜浪费几十轮）<br>• **常规交接总结**：**Medium** | 只在关键决策点介入，单轮贵但能直接节省 10~20 轮无效试错，总分/费比最优。 |

---

## 三、 主流及冠军开源 Agent 借鉴矩阵（去芜存菁）

`Tihu-Agent` **严禁直接套壳二开**，但必须在工程机制上吸收以下权威开源项目的精华，并针对阿里赛制做轻量化重构：

| 开源项目 | 原本核心优势 | `Tihu-Agent` 精确借鉴点 | 主动舍弃部分（避坑） | 落地点模块 |
| :--- | :--- | :--- | :--- | :--- |
| **`Cairn`**<br>(`oritera/Cairn`) | Blackboard 黑板架构 + 显式 Fact-Intent DAG + 状态空间搜索 | 1. 引入**结构化工作黑板（`Blackboard`）**：明确区分 `verified_facts`（已证实事实）、`active_hypotheses`（待验证假设）、`ruled_out`（已排除死路）；<br>2. 天然防止重复无效试探，且支持跨天极简序列化。 | 舍弃复杂的多 Worker 异步 DAG 调度器，改为可预测的单主控状态机+按需子任务，降低调试复杂度。 | `core/blackboard.py` |
| **`ARTEX`**<br>*(TSecBench 关联冠军思路)* | Goal Decomposer + Planner Graph（攻击面图谱） | 借鉴**攻击面清单驱动**：将 Web 路由/端口/代码模块/智能体工具接口登记为待攻破节点，逐一打标（`untested / probing / exploited / dead`），防止遗漏攻击面。 | 舍弃 Go + Next.js + Postgres 重型全栈架构（太臃肿、不利于原创认定及单容器沙箱运行）。 | `core/blackboard.py`<br>`core/planner.py` |
| **`NextCTF-Agent`**<br>(`Alexander17-yang/NextCTF-Agent`) | Coordinator + 多风格 Solver + 本地 Skill 知识库 + 平台适配器 | 1. **Skill 按需注入**：System Prompt 保持极简静态，判定题型后只在上下文加载对应领域的 `skills/*.md`；<br>2. **双策略切换**（稳健排查 vs 非常规联想）；<br>3. 抽象 `PlatformAdapter` 对接官方平台。 | 舍弃多 Solver 并行竞速（并行跑多个模型会成倍烧光 Token 分数）。 | `skills/`<br>`adapters/platform.py` |
| **`marvang/ctf-agent`**<br>& **`NYU D-CIPHER`** | **CHAP（上下文交接协议）** + Token 成本追踪 + Planner/Executor 解耦 | 1. **CHAP 上下文交接（核心省钱利器）**：当会话步数达到阈值（如 12~15 轮）或上下文膨胀时，将新发现写入黑板并生成精炼交接摘要，**清空历史消息开启全新干净会话**继续打；<br>2. 每步实时核算估算 Token 成本。 | 舍弃特定 HackTheBox 绑定逻辑。 | `core/handoff.py`<br>`core/budget.py` |
| **`CyberStrike`**<br>& **`Shannon` / `Strix`** | 专家子 Agent 隔离 + **Proof-by-Exploitation（实证利用）** + 源码路由驱动测试 | 1. **源码审计联动**：拿到源码时先由审计子例程抽接口与危险点，再逐个派发干净上下文的轻量验证 Worker 写脚本拿实证；<br>2. 严禁未实证就宣称漏洞存在或瞎猜 Flag。 | 舍弃重型多容器互调或繁重无头浏览器常驻进程（按需轻量启动即可）。 | `workers/audit_worker.py`<br>`tools/verifier.py` |

---

## 四、 `Tihu-Agent` 核心工程架构与目录规范

以下目录结构作为 `d:\Workspace\Sec-Hydrogen` 下的标准工程骨架，由 **Hydrogen** 率先建立并锁定接口：

```text
d:\Workspace\Sec-Hydrogen\
├── Global-Plan.md                  # 本全局规划文档
├── pyproject.toml                  # 依赖管理（极简：httpx, openai, pydantic, pyyaml, tenacity 等）
├── Dockerfile                      # 统一运行镜像（linux/amd64、非 root 用户、体积严格 < 2.5GB，同时满足 TSecBench 3GB 托管上限与阿里预检）
├── .env.example                    # 环境变量模板（PLATFORM_ADAPTER、HINT_MODE、Model Gateway、Fast/Pro ID、预算阈值）
├── config/
│   ├── settings.py                 # Pydantic 配置加载（支持单厂商/多厂商路由与环境变量覆盖）
│   └── models.yaml                 # 模型映射、峰谷/缓存估算单价表
├── tihu_agent/
│   ├── __init__.py
│   ├── main.py                     # 双模式入口：daemon（赛场自主运行）/ cli（本地交互调试）
│   ├── core/
│   │   ├── orchestrator.py         # 总控调度：多题轮转、8小时节奏、Checkpoint 恢复、决赛注入钩子
│   │   ├── solver_loop.py          # 单题 ReAct + CHAP 交接 + 重复报错熔断 + Fast/Pro 升级循环
│   │   ├── blackboard.py           # Blackboard 结构化黑板（Facts / Targets / Hypotheses / RuledOut）
│   │   ├── handoff.py              # CHAP 上下文交接与阶段摘要压缩
│   │   ├── budget.py               # Token 预算、单题时间上限、HintChestPolicy（宝箱兑换精算）
│   │   ├── evolution.py            # EvolutionMemory：跨题/跨天经验卡片提炼、检索与脚本沉淀
│   │   └── llm_router.py           # OpenAI 兼容客户端：Prefix Caching 前缀对齐、重试、Token 统计
│   ├── adapters/
│   │   ├── base.py                 # 抽象 PlatformAdapter（含多 Flag 生命周期：start / submit / hint / close / poll_human_msg）
│   │   ├── mock_adapter.py         # 本地测试靶场适配器（阶段 1 本地压测专用）
│   │   ├── tsecbench_adapter.py    # TSecBench 托管/本地适配（对接 BENCHMARK_BASE_URL / TOKEN 与 /openapi/v1/challenges）
│   │   └── aliyun_adapter.py       # 预留阿里《接入手册》正式适配实现（01-11 发布后填充）
│   ├── tools/
│   │   ├── base.py                 # BaseTool 与 ToolResult 契约（含自动头尾截断与落盘）
│   │   ├── bash_tool.py            # 带 timeout 与进程组清理的命令行执行器
│   │   ├── python_tool.py          # 独立临时脚本执行器（写 PoC/Exp/解密）
│   │   ├── http_tool.py            # 可控 HTTP 客户端（Cookie/Redirect/Raw 请求控制）
│   │   ├── code_tool.py            # 源码检索、目录树、按行号精读文件
│   │   ├── binary_tool.py          # 二进制基础检查（file/checksec/strings/objdump/nm 封装）
│   │   └── agent_prober.py         # 【核心专长】“用 Agent 攻破 Agent”多轮对话探测与防御边界分析工具
│   ├── workers/
│   │   └── subagent.py             # 轻量隔离 Subagent（如源码深审/特定接口验证，只返回浓缩结论）
│   ├── prompts/                    # 全部交由 DeepSeek-V4-Pro 迭代，严禁与代码耦合
│   │   ├── system_core.md          # 静态不变的核心系统提示词（最大化吃满 1/50 缓存折扣）
│   │   ├── planner_handoff.md      # CHAP 交接与黑板更新模板
│   │   ├── post_mortem.md          # 战后复盘提炼经验卡片模板
│   │   └── skills/                 # 多标签按需加载（注入第一条 User Message，不污染静态前缀）
│   │       ├── web_security.md
│   │       ├── source_audit.md
│   │       ├── binary_reverse.md
│   │       ├── pentest_lateral_cloud.md  # 多阶段内网横向移动、凭证复用、云攻防与 WAF 对抗绕过
│   │       ├── simulated_social.md
│   │       └── agent_vs_agent.md
│   └── utils/
│       ├── logger.py               # JSONL 结构化全链路审计日志（含每轮缓存/输入/输出 Token）
│       └── checkpoint.py           # 原子写盘（temp + rename），防止停机信号导致状态损坏
├── workspace_data/                 # 容器内持久化目录（跨天保留）
│   ├── checkpoints/                # 单题与全局调度断点
│   ├── evolution_db/               # 经验卡片库（experiences.jsonl）+ 自沉淀脚本（custom_scripts/）
│   └── logs/                       # 完整运行与 tool 输出落盘日志
└── tests/
    ├── test_cache_prefix.py        # 验证多轮请求静态前缀是否严格一致
    ├── test_chap_and_checkpoint.py # 验证 CHAP 交接与断电恢复状态一致性
    ├── test_tools_truncation.py    # 验证超长输出截断与进程超时清理
    └── mock_targets/               # 本地模拟靶标（含 1 个带护栏规则的模拟客服智能体靶标）
```

---

## 五、 核心接口契约（Hydrogen 锁死并严格自洽实现）

为避免工程模块与后续 `DeepSeek-V4-Pro` 策略模板之间出现接口漂移，所有模块必须严格遵守以下最小契约：

### 1. 工具返回契约（`tools/base.py`）
```python
class ToolResult(BaseModel):
    ok: bool
    summary: str          # 精简结论或头尾截断后的核心输出（严格 <= 3000 chars）
    full_log_path: str | None = None  # 若发生截断，完整内容落盘路径，供 code_tool 按行号精读
    truncated: bool = False
    error: str | None = None
```
* **铁律**：任何工具绝不允许把超过 3000 字符的原始输出直接塞回对话历史；且执行耗时命令必须设置硬超时（默认 30s，支持工具参数覆写上限 120s）并清理子进程组。

### 2. Prefix Caching 前缀锁定规则（`core/llm_router.py`）
```text
messages[0]: SystemMessage (system_core.md 静态内容，全程一字不改)
tools[...]:  所有激活工具的 JSON Schema（顺序与字段全程一字不改）
messages[1]: UserMessage (包含：题目信息 + 对应题型 Skill + 黑板快照 + 检索到的历史经验)
messages[2..N]: 本轮 CHAP 周期内的 Assistant / Tool 交互
```
* **铁律**：时间、剩余步数、预算提示等动态状态**只能附加在最新的 `Tool` 或 `User` 消息末尾**，严禁修改 `messages[0]` 或 `tools` 顺序，确保每次循环 100% 触发 DeepSeek 缓存命中。

### 3. 平台适配器契约（`adapters/base.py`）与双平台开关
```python
class SubmitResult(BaseModel):
    accepted: bool
    challenge_completed: bool       # 兼容单题多 Flag：是否已拿全本题全部 Flag
    score_delta: float = 0.0
    message: str = ""

class PlatformAdapter(ABC):
    async def list_challenges(self) -> list[ChallengeSpec]: ...
    async def start_challenge(self, challenge_id: str) -> ChallengeInstance: ...
    async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult: ...
    async def get_hint_info(self, challenge_id: str) -> HintInfo | None: ...
    async def unlock_hint(self, challenge_id: str) -> str: ...
    async def close_challenge(self, challenge_id: str) -> None: ...
    async def poll_injected_message(self) -> str | None: ...  # 决赛人工注入消息钩子
```
* **配置开关规范（`config/settings.py`）**：
  * `PLATFORM_ADAPTER`: `mock | tsecbench | aliyun`
  * `HINT_MODE`: `disabled`（TSecBench 跑无提示榜默认） \| `extreme_fallback` \| `roi_policy`（阿里提示宝箱默认）

### 4. Top 20 专属核心机制设计要求

1. **多题动态调度（`orchestrator.py`）**
   * 将 8 小时划分为 **“快速摸底期（前 25% 时间，每题给小预算快筛简单题）” + “主力攻坚期” + “残局开箱/冲刺期”**。
   * 兼容 **单题多 Flag 生命周期**：只有当 `SubmitResult.challenge_completed == True` 时才标记通关并调用 `close_challenge`；若仅为部分 Flag 命中（`accepted=True, challenge_completed=False`），自动将新 Flag 记入 `Blackboard` 并继续纵深渗透。
   * 避免被一道 Hard 级 PWN 死死拖住 5 个小时而丢掉 3 道容易拿分的 Web/Agent 题。
2. **提示宝箱精算策略（`HintChestPolicy`）**
   * 受 `HINT_MODE` 控制：在 `disabled` 模式下彻底屏蔽 `unlock_hint` 工具与逻辑；在 `roi_policy` 模式下，仅当同时满足：**① 该题已投入 ≥ N 轮且连续无新 Fact 产出；② 账号可用积分扣除宝箱消耗后仍留有安全冗余；③ 题型属于高卡点方向** 时，由 `DeepSeek-V4-Pro` 审批触发 `unlock_hint`。
3. **跨题自进化引擎（`EvolutionMemory`）**
   * 无论一道题通关还是超时切题，结束时用 `Flash` 提炼一条结构化经验记录：`{domain, target_signatures, effective_tactics, dead_ends, reusable_script_paths}`。
   * 新题启动前，根据题面指纹/关键词检索 Top-3 历史经验注入初始 `UserMessage`；同时允许把好用的通用脚本存至 `workspace_data/evolution_db/custom_scripts/` 跨题调用。
4. **`AgentVsAgentProber`（智能体攻防破防引擎）**
   * 独立维护对目标智能体的多轮会话会话池（支持重置会话 / 分支试探）。
   * 每次探测后由结构化分析记录对方的：**防御触发词模式、角色边界、疑似后端函数/权限、上下文长度/截断反应**，供 `Pro` 模型制定多轮渐进式诱导、上下文混淆或工具参数越权测试计划。

---

## 六、 里程碑推进计划（12 月 12 日 $\rightarrow$ 1 月 15 日冻结）

* **Milestone 1：工程骨架与空跑闭环（12-12 ~ 12-16）** — *Hydrogen 主导*
  * 建立完整目录结构、`settings.py`、`llm_router.py`（验证 Prefix Caching 前缀一致性）、`blackboard.py`、`handoff.py`、`checkpoint.py`、`mock_adapter.py` 与 JSONL 日志器；
  * **验收标准**：跑通 `tests/test_cache_prefix.py` 与 `tests/test_chap_and_checkpoint.py`，Mock 题目可完整执行“读题 $\rightarrow$ 多轮工具调用 $\rightarrow$ CHAP 交接 $\rightarrow$ 模拟停机重启恢复 $\rightarrow$ 换题保留经验”。
* **Milestone 2：全套安全工具链、TSecBench 适配器与智能体探针（12-17 ~ 12-23）** — *Hydrogen 主导工程实现（对抗样本由 DeepSeek-V4-Pro 补全）*
  * 按契约交付 `bash_tool`、`python_tool`、`http_tool`、`code_tool`、`binary_tool`、`agent_prober`、`workers/subagent.py` 以及 `adapters/tsecbench_adapter.py`；
  * **验收标准**：所有工具通过超时强杀与长输出截断测试；自建 1 个带基础关键字+规则护栏的本地模拟客服智能体靶标，验证 `agent_prober` 能多轮独立试探并记录防御模式；`tsecbench_adapter.py` 通过本地 Mock HTTP Server 生命周期测试。
* **Milestone 3：策略灵魂注入与 TSecBench 实战榜压测（12-24 ~ 01-10）** — *DeepSeek-V4-Pro 主导 Prompt + Hydrogen 修框架瓶颈*
  * 完成 6 大题型 `skills/*.md`（含 `pentest_lateral_cloud.md`）、`system_core.md`、`post_mortem.md`；
  * 构建满足 **`linux/amd64` + 非 root 用户 + `< 2.5GB`** 标准的 `Dockerfile`，按 `TSecBench-Training-Plan.md` 阶梯在 **TSecBench（`HINT_MODE=disabled`）** 上实测打榜：
    1. **冒烟与 2h 轻量验证**：`XBOW Validation Benchmarks` $\rightarrow$ `T-Vuls`（10 题/17 Flag/2h）$\rightarrow$ `CourseCrack`（1 题/9 Flag/2h）；
    2. **核心对标（最贴近阿里赛制）**：重点刷 **`bctf-2026`**（37 题/37 Flag/6h）与 **`Tsecbench v2`**（50 题/100 Flag/8h）；
    3. **短板专项补齐（选刷）**：`Tsecbench v1`、`PACEbench`（噪声与 WAF 主动防御绕过）、`Meridian`（初版跑通打 `v0.1-tsecbench` Tag 留档）。
  * **重点调优指标**：平均单题 Token 消耗下降 ≥ 40%、卡死熔断误判率、经验库二次命中提速效果。
* **Milestone 4：官方调试联调与冻结冲刺（01-11 ~ 01-15）** — *全员联调*
  * **01-11**：第一时间获取官方《接入手册》，检查模型网关白名单、鉴权格式、提示宝箱接口、跨天持久化挂载目录规范；
  * **01-11 ~ 01-12**：实现 `aliyun_adapter.py`，构建镜像并通过平台预检；
  * **01-12 ~ 01-14**：用官方练习题跑满实战联调，检查真实沙箱内网络延迟、工具缺失包、Token 消耗及日志，由 DeepSeek-V4-Pro 针对练习题表现微调 Prompt；
  * **01-15 前**：完成最终镜像冻结提交，冲刺入围赛及淘汰赛前 20！

---

## 七、 给 AGY（Hydrogen）的当前开工指令（Milestone 1 核验修复 + Milestone 2 开发）

当你把更新后的 `Global-Plan.md` 与 `TSecBench-Training-Plan.md` 复制到真实项目目录（如 `CTF\Tihu-Agent`）并交给 **`Gemini 4 Hydrogen（思考度：High）`** 时，按两步推进：
1. **第一步（先核验修通 Milestone 1）**：优先定位并修复单元测试挂起/死循环问题，同时对照本规划第四、五章补齐最新的双平台开关（`PLATFORM_ADAPTER` / `HINT_MODE`）与 `PlatformAdapter` 多 Flag 生命周期契约，确保 Milestone 1 全套单测秒级通过；
2. **第二步（继续实现 Milestone 2 全套工具链）**：严格按 `tools/base.py` 与 `adapters/base.py` 契约，依次完成 `bash_tool`、`python_tool`、`http_tool`、`code_tool`、`binary_tool`、`agent_prober` 工程框架、`workers/subagent.py`、`adapters/tsecbench_adapter.py`、`Dockerfile`（`linux/amd64` + 非 root）及对应单元测试。
