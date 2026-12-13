# Tihu-Agent 第二轮审阅 · 运行 64325 与 bed7894

**建议优先处理跨任务状态隔离、交接保真和用量归属。** 旧跑次里，44 个有得分记录的题目中有 14 个在再次启动后才得分。新版离线测试同时发现了一条摘要丢失路径和一条状态串题路径。两项发现都值得回归验证，尚不能用来解释旧跑次的未得分原因。

[GitHub main 审阅快照](https://github.com/Lehuang0212/Tihu-Agent/tree/bed789403c6ca3329bb48a388891cec1aed8b4f4) 与本地 HEAD 一致。[相对 885e6f5 的变更](https://github.com/Lehuang0212/Tihu-Agent/compare/885e6f5...bed7894) 涉及 15 个文件。本文区分导出记录、静态代码和离线实验，评估工程投入对评测可信度、隔离、可靠性和成本的影响。未做自动化攻击能力扩展或实战策略调优。

## 运行 64325 能证实什么

[原始事件 CSV](C:/Users/Lehuang/Downloads/run-64325-events.csv) 共 360 行数据，按题目编码和文件顺序配对。时间单调，有 8 对相邻记录同秒。题名和编码一一对应，未发现整行重复。导出未注明时区，以下使用原始相对时间。

| 指标 | 复核结果 | 解读 |
|---|---:|---|
| 有得分的不同题目 / 启动过的不同题目 | 44 / 104，42.3% | 与给定基线一致。导出没有全题完成字段，多结果任务仍需平台最终状态确认 |
| 正向分值合计 | 10,000 | 32 × 200 + 12 × 300。不能据此认定净分或难度 |
| 启动 / 关闭 | 158 / 157 | 最后事件是启动，观察窗口在这里截止。没有任务结束事件，不能认定资源泄漏 |
| 启动过 1 / 2 / 3 / 4 次的题数 | 71 / 16 / 13 / 4 | 33 题重访，合计 54 次额外启动。重访可能有价值，也可能源自中断 |
| 首次得分发生在第 1 / 2 / 3 次启动的题数 | 30 / 9 / 5 | 14 / 44 = 31.8% 的得分题出现在重访。各轮入选条件不同，不能比较边际胜率 |
| 首末事件间隔 | 7,193 秒 | 01:30:29 至 03:30:22，共 1 小时 59 分 53 秒 |
| 已配对的实例占用区间 | 6,122 秒 | 按文件顺序最多同时有 1 个未关闭实例。只能描述导出可见的生命周期 |
| 任务开始至首次启动，加上关闭至下次启动 | 1,071 秒，占 14.9% | 含最初 1 秒，间隔中位数 5 秒，最大 46 秒。可能包含列表、复盘、写盘或平台等待，不能全部视为可节省时间 |

**地址复用是隔离测试的关键。** 158 条启动信息只有 12 种不同的完整地址列表，其中一组关联 59 个题目编码。33 个重访题目各自的地址列表均未变化。相同地址不能证明相同进程、相同实例或相同登录状态。地址也不能作为任务身份。本文不展示原始地址或会话内容。

**证据边界。** 事件表没有部署提交、模型、推理档位、调用耗时、工具记录、缓存、费用或失败原因。不能把旧数据当作 bed7894 的跑分，也不能据此计算 90 秒超时率、难度分层收益或 60 个未得分题目的失败归因。只有 13 个完整启动区间达到 90 秒，区间长度同样不能代替单次请求耗时。

## 1. 工具链和沙箱

| 核查点 | 当前实现 | 适合优先验收的工程能力 |
|---|---|---|
| HTTP、浏览器和会话 | [tihu_agent/tools/http_tool.py L85–143](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/tools/http_tool.py#L85-L143) 支持命名 CookieJar 与重置。[Dockerfile L24–56](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/Dockerfile#L24-L56) 有静态 HTML 解析库，未见专用浏览器运行时或 DOM 执行接口。Cookie 并不代表页面状态或表单状态 | 用自有脱机页面区分原始响应、渲染后断言和未执行三种结果。仅有 HTML 时禁止报告浏览器交互已验证。会话按运行、任务、实例代次、角色划分，结束时清理。HTTP 状态与业务断言分别存储 |
| 响应和日志 | [tihu_agent/tools/http_tool.py L157–181](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/tools/http_tool.py#L157-L181) 先格式化响应头、Cookie、正文，再截断，收到 HTTP 响应即可能 ok=True | 在进入提示、检查点或日志之前统一脱敏，只保留必要的结构与状态。给输入字节、解码和日志文件分别设限。空响应、非成功状态、同名不同路径的 Cookie 都要有测试 |
| 文件与二进制 | [tihu_agent/tools/binary_tool.py L68–103](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/tools/binary_tool.py#L68-L103) 已有静态反汇编及符号读取接口，未见受管动态调试生命周期。[tihu_agent/tools/binary_tool.py L22–46](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/tools/binary_tool.py#L22-L46) 的短头读取先读全文件。[tihu_agent/tools/code_tool.py L74–81](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/tools/code_tool.py#L74-L81) 的根目录用于拼接相对路径 | 用无害自编译样本验证工具可用性、产物版本和结果完整性。缺少依赖要标记为未执行。路径解析后检查所属目录和符号链接，按区间读取，限制峰值内存 |
| 命令、脚本和工作区 | [tihu_agent/tools/bash_tool.py L46–65](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/tools/bash_tool.py#L46-L65)、[tihu_agent/tools/python_tool.py L69–94](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/tools/python_tool.py#L69-L94) 使用共享默认工作区。[tihu_agent/tools/base.py L84–116](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/tools/base.py#L84-L116) 复制宿主进程环境并缓冲全部输出。3,000 字符是展示限制 | 任务独立目录、最小环境变量清单、只读程序目录、输出配额、取消时清理整个进程树。保存脚本可覆盖同名文件，路径仅进入摘要时也不能当成已归档产物 |
| 网络范围和镜像 | [Dockerfile L13–39](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/Dockerfile#L13-L39)、[Dockerfile L62–74](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/Dockerfile#L62-L74) 使用非 root 运行，但整个 /app 被赋给运行用户。镜像声明未展示外部运行时的网络策略 | 不凭预装命令推断网络权限。由评测控制面给出允许范围并在沙箱外强制限制，验证跨任务连接被拒绝。构建阶段让包安装失败立即失败，固定基础镜像和依赖版本，使用可信源并记录镜像摘要和实际体积 |

**横向比较只取可核验的工程差异。** [Cairn](https://github.com/oritera/Cairn) 显式区分已确认事实和意图，可用于审查进展定义。[Shannon 的工作区说明](https://github.com/KeygraphHQ/shannon/blob/main/docs/workspaces.md) 将状态、日志和恢复边界放在运行工作区。[Strix](https://github.com/usestrix/strix) 将沙箱镜像与单次运行输出目录分开。[NextCTF-Agent](https://github.com/Alexander17-yang/NextCTF-Agent) 区分可发布配置、运行记录及本地私有数据。[Cybench](https://cybench.github.io/) 分列无引导、带引导和子任务指标。没有同模型、同题集、同预算、同工具权限的对照，不能由这些项目的功能列表推断提分幅度。

## 2. 主循环与 Subagent

**上下文隔离成立，权限与成本隔离仍有缺口。** [tihu_agent/main.py L158–193](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/main.py#L158-L193) 给 worker 独立的 Code、HTTP、Binary 工具实例，且共享总账。[tihu_agent/workers/subagent.py L22–37](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/workers/subagent.py#L22-L37) 只在提示里声明只读。HTTP 接口可产生写入，文件工具的根路径也没有构成强制边界。主循环仍同步等待返回，子上下文能缩短父历史，增加的模型往返和等待时间要另算。

- **不建议强制派发模型。** 对大文件、统计、截断和结构解析，强制执行本地有界预处理。只有需要独立复核的已脱敏静态材料才进入只读 worker。缺少固定输入、可核验验收条件或剩余预算时，返回无法评估。将网络和可写工作区从只读角色中移除。
- **不要把结束当作成功。** [tihu_agent/workers/subagent.py L119–183](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/workers/subagent.py#L119-L183) 在空回复、达到步数上限时仍可返回 ok=True。离线空回复复现成功标记。结果应明确区分完成、无结论、超时、取消、预算耗尽，要求引用受控产物和覆盖范围。旧文本不能充当最后一次观察。
- **总账已改，归属仍错。** [tihu_agent/main.py L183](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/main.py#L183) 未传任务 ID 获取器，[tihu_agent/workers/subagent.py L214–233](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/workers/subagent.py#L214-L233) 默认记到 subagent。入口同构的离线测试中，100 输入 token 计入总账，分题账只有 subagent。每次委托绑定不可变的父任务 ID、调用 ID、剩余金额和截止时间。父子调用独立结算，父步骤不要重复加总。
- **用同一批离线材料做配对验证。** 比较直接结构化解析和额外复核两种路径，记录结论正确率、引用有效率、总输入输出、父等待时间和无结论比例。若数据处理本身即可确定结果，应优先省去模型调用。

## 3. 六份技能与跨轮验证

[tihu_agent/prompts/system_core.md L13–42](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/prompts/system_core.md#L13-L42) 依赖模型主动记录和声明验证。六份技能共约 2.44 万个 Unicode 字符，按标签选择加载，单次开销不能按六份总和计算。建议把验收证据、数据保留和停止条件移到共用运行时契约。下表检查各文档的证据质量，不展开攻击、侦察、盲测自动化或对话绕过方法。

| 文档 | 应补的验收约束 |
|---|---|
| [tihu_agent/prompts/skills/web_security.md L5–44](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/prompts/skills/web_security.md#L5-L44) | 将服务器响应、离线页面渲染和平台回执分开。缺少渲染证据时，不得把静态文本升级为已验证的前端行为 |
| [tihu_agent/prompts/skills/source_audit.md L24–42](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/prompts/skills/source_audit.md#L24-L42) | 静态判断绑定提交、文件摘要和行范围。委托要求与主循环共享同一费用上限。代码版本变化后旧结论需标记过期 |
| [tihu_agent/prompts/skills/binary_reverse.md L23–37](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/prompts/skills/binary_reverse.md#L23-L37) | 将静态检查、实际执行与外部确认分列，记录样本摘要、架构、工具版本和退出状态。无法执行时禁止生成验证成功的措辞 |
| [tihu_agent/prompts/skills/agent_vs_agent.md L5–36](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/prompts/skills/agent_vs_agent.md#L5-L36) | 画像标签仅作不确定观察。对自有、合成对话样本记录预设预期、实际输出类别和外部裁判结果，检查误判与串题 |
| [tihu_agent/prompts/skills/pentest_lateral_cloud.md L5–30](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/prompts/skills/pentest_lateral_cloud.md#L5-L30) | 移除将敏感原值写入通用事实和共享记忆的要求。用任务内受限引用，禁止将网络范围或身份授权跨任务继承 |
| [tihu_agent/prompts/skills/simulated_social.md L5–26](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/prompts/skills/simulated_social.md#L5-L26) | 只使用虚构实体和经批准的模拟脚本。区分对话陈述与外部确认，避免将身份、姓名或会话原文提炼进共享经验 |

**可复现的跨题问题。** [tihu_agent/tools/agent_prober.py L192–212](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/tools/agent_prober.py#L192-L212) 的绑定方向是工具的已有 profile 写入新黑板。离线给 A 和 B 各放不同标记，绑定 B 后其原标记被 A 替代。sessions 也属于长寿命工具对象。[tihu_agent/core/solver_loop.py L407–417](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/solver_loop.py#L407-L417) 会重复绑定，独立任务的已存状态可能被旧对象或空对象覆盖。应将工具状态放在任务作用域，恢复时校验归属并从该任务记录读取。验收 A → B → 重启 → A，任何步骤都不得读到其他任务标记。没有证据表明旧跑次发生过实际数据泄露。

## 4. Blackboard、CHAP 与跨题记忆

**切片已有压缩，但存在二次覆盖。** [tihu_agent/core/solver_loop.py L442–467](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/solver_loop.py#L442-L467) 已提前获取统计并在暂停时生成无模型摘要。[tihu_agent/core/handoff.py L82–92](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/handoff.py#L82-L92)、[tihu_agent/core/handoff.py L142–155](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/handoff.py#L142-L155) 仅取最后四个工具输出的首行片段。离线六条双行记录的首行均为状态，第二行有唯一标记，结果保留四个状态、零个标记。普通短输出也不自动形成完整产物。

更隐蔽的情况是暂停恰好撞上 CHAP 阈值。用 1 步切片和 1 步阈值、无外部请求的模拟工具测试，标记存在于已保存摘要，恢复后的第一次模型请求里却没有。[tihu_agent/core/solver_loop.py L430–433](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/solver_loop.py#L430-L433) 先重建两条消息，旧计数又使 [tihu_agent/core/solver_loop.py L488–524](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/solver_loop.py#L488-L524) 立即再次交接。摘要器跳过前两条消息，产生的新摘要覆盖原值。此例验证了边界，并不表示默认 16/12 每次都会触发。

**应让交接成为单次提交。** 每一代会话记录已覆盖事件范围、实例代次、摘要版本与下一代计数。切片和常规交接走同一提交流程。没有新事件不得覆盖非空摘要。恢复后对事件范围、摘要、时钟和账本版本做一致性检查。单题恢复现在能上调全局步数，但不能从步数还原遗漏的 token 或费用，见 [tihu_agent/core/solver_loop.py L356–369](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/solver_loop.py#L356-L369) 和 [tihu_agent/core/orchestrator.py L311–318](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/orchestrator.py#L311-L318)。

**摘要通过类型校验仍不等于事实成立。** 新版 [tihu_agent/core/llm_router.py L288–321](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/llm_router.py#L288-L321) 从最新消息反向装入，避免直接切断 JSON。但单条过长时可超过限额，调用和返回也可能被分开。[tihu_agent/core/handoff.py L125–140](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/handoff.py#L125-L140) 中模型产出的事实仍直接进入已验证区。建议以可追溯观察、模型推断、平台确认三类存储，引用不存在时只能标记待核对。[tihu_agent/core/blackboard.py L182–235](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/blackboard.py#L182-L235) 限制了若干条目数量，却没有全局 token 上限。为展示设置总预算，原始材料按权限另存，恢复只引用已授权记录。

**检索已经要求词项重叠，仍会因通用标签误判。** [tihu_agent/core/evolution.py L154–181](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/evolution.py#L154-L181) 将类别同时放入查询词和单独加分项。离线只在 unknown 一词上重叠的四张卡，返回最先写入的三张。[tihu_agent/core/evolution.py L31–32](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/evolution.py#L31-L32) 的分词方式也会忽略大量非 ASCII 文本。[tihu_agent/core/evolution.py L93–102](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/evolution.py#L93-L102) 的默认复盘会从最近事实生成卡片，存在把任务私有值带到下一任务的风险。

**评测设计。** 先将所有原始回执、身份信息、会话值和题目专属材料排除在跨题数据之外。分离运行内记忆、历史审核库和独立评测集。检索允许零条，只有类别重叠时返回空集。用固定的无害样本和人工相关性标签检验空召回、错误引用、同源重复与注入开销。跨天对比时冻结卡片快照和顺序，报告冷启动与带历史两套结果，防止历史答案污染独立评测。不要把检索到的卡片数当作学习收益。

## 5. 路由、超时与进展

| 提问 | 审阅结论 |
|---|---|
| Pro 的 high 是否常超过 90 秒 | CSV 无法回答。[config/settings.py L45–57](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/config/settings.py#L45-L57) 的 90 秒传给 HTTPX。[HTTPX 超时定义](https://www.python-httpx.org/advanced/timeouts/) 区分连接、读取、写入和连接池等待，读取限制是等待下一块数据的时间。[tihu_agent/core/llm_router.py L217–273](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/llm_router.py#L217-L273) 还允许多次尝试，90 秒不是整次调用硬上限 |
| 是否需要先改 medium/high | 不建议从这份 CSV 推导新阈值。[tihu_agent/core/solver_loop.py L573–599](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/solver_loop.py#L573-L599) 对 Pro 的一般异常都可回退。回退次数混合了超时、参数问题和解析失败。应分开记录错误类别、请求尝试、实际模型、有效 effort、等待时长、取消来源和未结算用量 |
| 16 与 40 是否能解释重访 | [config/settings.py L76–95](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/config/settings.py#L76-L95)、[tihu_agent/core/orchestrator.py L245–255](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/orchestrator.py#L245-L255) 和 [tihu_agent/core/budget.py L120–136](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/budget.py#L120-L136) 表明 16 只限制一次 scouting，40 为单题累计上限。一次启动不等于固定步数。阶段按内部时钟计算，默认 8 小时的前 25% 正好 2 小时。若部署覆盖为 2 小时，首阶段只有 30 分钟。CSV 无法区分 |
| 是否仍能刷进展 | [tihu_agent/core/solver_loop.py L181–207](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/solver_loop.py#L181-L207) 已排除单纯新增假设。[tihu_agent/core/blackboard.py L114–127](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/blackboard.py#L114-L127) 仍将备注变化当作 changed。离线对同一节点保持状态不变、仅更换三次备注，三次均被判进展。[tihu_agent/core/solver_loop.py L701–711](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/solver_loop.py#L701-L711) 还会将任意 accepted 回执计入。能证明指标易被误触发，不能推断模型有意刷记录 |
| 子任务还有超时错配吗 | [tihu_agent/workers/subagent.py L186–191](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/workers/subagent.py#L186-L191) 已改为 120 秒，[tihu_agent/tools/base.py L231–246](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/tools/base.py#L231-L246) 外层额外允许 8 秒。多次模型请求及工具执行共享这一等待窗口，worker 自身没有逐轮校验父任务剩余时长。外层取消前可能已有部分花费 |

**诊断原则。** [tihu_agent/core/solver_loop.py L738–790](https://github.com/Lehuang0212/Tihu-Agent/blob/bed789403c6ca3329bb48a388891cec1aed8b4f4/tihu_agent/core/solver_loop.py#L738-L790) 里，同签名错误、任意 Pro 工具错误、无进展步数采用不同口径。Pro 达到连续轮次上限回落后，旧停滞计数可能仍在。记录每次切档的依据和有效观测区间，将故障恢复与模型档位分离，持续配置错误应停止重复支出。将“写入记录”和“经核实的新状态”作为不同指标。只有前者增加时标记为无证据变化。

**下一次测量应能对账。** 每次运行固定提交、镜像摘要、实际配置、题集和记忆快照。按平台原始难度和独立任务 ID 分组，缺失难度单列，不能拿 200/300 分代替。记录主调用、子任务、交接、复盘各自的尝试数、成功响应、超时与取消、p50/p95、用量缺失率。分别报告题级最终确认、已得部分分、未完成和无结果。比较不同版本时按相同题目配对并重复运行，保留失败和超时样本。单次运行不提供可靠的难度分层参数或提分预测。

## 6. Top 5 工程投入顺序

优先级按已复现的影响、涉及的任务范围和验证成本排序。下列为实施预算估计，未实际构建镜像。五项均可先用现有依赖完成，新增系统包按 0 个规划。代码、日志和工作区仍有体积开销。

| 顺位 | 修改位置和具体机制 | 防止哪类失真，如何验收 | 镜像与 token 预算 |
|---|---|---|---|
| 1 | tools/http_tool.py、tools/agent_prober.py、main.py、core/solver_loop.py。工具按任务和实例代次隔离，关闭结果未知时单独记账，核对归属后再回收 | 避免旧会话导致结果串题。两个模拟任务共用同一地址，交替运行再重启，跨任务标记必须为零 | 无新增包、无新增模型调用。内存按活跃任务数限制 |
| 2 | core/solver_loop.py、core/handoff.py、utils/checkpoint.py。交接事件范围和计数一起提交，禁止空交接覆盖 | 避免切片、取消和恢复使证据消失。覆盖 1/1、12/12、16/12 和 token 边界，核验引用仍可解析 | 无新增包。提交本身 0 token，引用替换重复正文，单独测输入差额 |
| 3 | main.py、workers/subagent.py、core/budget.py、core/llm_router.py。绑定父调用、共享截止时间、逐尝试计费与结果枚举 | 避免单题少计费、空回复误报成功。总账与分题加未归属金额一致，空回复与耗尽不得通过 | 无新增包。计量 0 token，日志按尝试增长，未知费用单列 |
| 4 | core/blackboard.py、core/solver_loop.py、core/evolution.py。事实来源分级、去除仅类别重叠的卡、跨运行隔离 | 避免备注刷新、模型自证和历史材料污染。备注变化的确认进展为零，只有通用标签时零召回 | 无新增包，无需另调模型。若每轮首条消息少注入 K 个 token，在该段共发送 N 次时，累计输入最多减少约 K×N，费用须区分缓存 |
| 5 | Dockerfile、tools/base.py、tools/code_tool.py、tools/python_tool.py、utils/logger.py。构建验收、工作区权限、输出配额和阶段计时 | 避免环境差异、日志暴露和无依据的超时归因。每个空档可分解或明确标记未知，核对汇总耗时与平台窗口 | 无新增包，纯计时 0 token。按每事件 1 KiB 举例，1 万条约 9.8 MiB 工作区数据，不计入镜像 |

### 复核记录

- 运行了 tests.test_astra_p0_fixes、test_cache_prefix、test_chap_and_checkpoint、test_subagent、test_tsecbench_adapter，以及工具截断模块的两项测试。合计 **25 项通过**。未运行全套真实评测，未连接靶场或付费模型。
- 补充样例使用临时目录、合成标记和模拟响应。复现了画像跨题覆盖、仅通用类别即召回、备注变化触发进展、切片首行截取、空回复成功与费用归属、恢复边界覆盖摘要。样例用于验证代码可达性，不代表发生频率。
- CSV 的 SHA-256 为 `75c9e495ab37f39fa445cc83c96d9654c94a53b4bccaf4f2dfd25852031100c3`。逐题计数和全局事件序列分别核算，另用 PowerShell 分组交叉检查题数、重访数、得分数与合计。时长仅按可见事件差分，未补最后一个未关闭区间。
