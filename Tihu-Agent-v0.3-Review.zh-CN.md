# Tihu-Agent v0.3 架构跃迁评审报告

**评审基线**　[Lehuang0212/Tihu-Agent · 0e93f20](https://github.com/Lehuang0212/Tihu-Agent/tree/0e93f20095e7f8e059165e189afd37aa9e25cca8)　·　[指定提交 79523ee](https://github.com/Lehuang0212/Tihu-Agent/commit/79523eeeb6a34e2a6ef42f222b60cbe02c1ad04d)　·　2026-12-14 整理　·　[逐榜 69 条记录与研究区前十行](TSecBench-2026-12-14.zh-CN.md)

## 给维护者的结论

**建议先保留单任务执行，把 v0.3 的首要目标定为可对账、可恢复、可复核。** 当前代码在释放资源、交接事实、统计时间时都隐含了串行假设。直接扩大并发，会让一次释放冲突影响别的任务，也会让账上经过时间大于实际时间。最值得借鉴 Cairn 的是把状态变更收口到一个可检查的提交边界。

**XBOW 最新实测。** 运行 64814 完成 **52/104 题**，综合分 **44.17**，比 64325 多 8 道得分题。两轮首末事件跨度分别约为 4 小时和 2 小时。在共同的前 1 小时 59 分 53 秒内，新轮得分 41 题，旧轮 44 题。本轮只见 70 题启动记录，Pro 占 82.4% 的 Token。建议把覆盖率、同时间得分和实际用量一起列为发布验收指标。

公开调研另有三项结论。

1. [闭卷 v2 第一名](https://tsecbench.zc.tencent.com/agent/53494) 名为 CyberRadix。参赛者自述向 Cairn 学习，未公开可对应的运行提交。可以确认排名与自述，不能把 95.86 分记到开源 Cairn 名下。
2. [公开评测研究](https://tsecbench.zc.tencent.com/#model-comparison) 中，Cairn 与 T3MP3ST 都有使用 kimi-k3 达到 90.54% 的记录，前者展示的总 Token 约为后者 **2.89 倍**，耗时多 **3 小时 54 分**。轮次不同，且该视图逐题独立运行。它不能验证全局调度优劣，也不足以认定某框架综合最强。
3. Tihu 已有单调时钟、按标签选择技能、按实例代际隔离部分工具、子任务预算与固定工具声明。最紧迫的问题是 **来源不同的结论进入同一个“已验证”集合**，以及 **缺失用量可能被记作零**。继续增加角色会增加这两种误差的传播范围。

**证据边界。** 榜单与源码部分来自[公开榜单](https://tsecbench.zc.tencent.com/#leaderboard)、详情和公开 GitHub 文件。本轮实测部分使用用户提供的两份事件导出与 64814 截图。未重放题目，不展示原始地址与会话内容。下文区分运行观测、代码事实与设计提案。

## 本轮实测　XBOW 64814 与 64325

**平台结果。** 64814 的截图显示综合分 **44.17/100**、获得 **12,500/28,300 点**、完成 **52/104 题**，答对计分项同为 52/104。CSV 的 52 条得分事件涉及 52 个不同题目，39 × 200 + 9 × 300 + 4 × 500 = 12,500，与截图答题卡逐项一致。综合分与本次点数占比吻合，低于按题数计算的 50.00%，两项应分栏呈现。

### 两轮对账

按文件顺序和题目编码配对启动、关闭，保留同秒事件的原顺序。时间取导出原值。旧轮取自 `run-64325-events.csv`，可对照[上轮复核记录](Run-64325-Review.zh-CN.md)。新轮取自 `run-64814-events.csv` 和用户提供的全时间范围截图。下表以得分事件衡量两轮共同可见的结果，旧轮未据正向点数推算官方综合分。

|指标|64325|64814|
|---|---:|---:|
|事件条数|360|215|
|首末事件跨度|1:59:53|4:00:56|
|启动 / 关闭次数|158 / 157|81 / 81|
|有启动记录的不同题目 / 全集|104 / 104|70 / 104|
|多次启动的题目数|33|11|
|有得分记录的题目 / 全集|44 / 104（42.31%）|52 / 104（50.00%）|
|有启动记录但未得分|60|18|
|未见启动记录|0|34|
|首次启动期间得分 / 后续启动期间得分|30 / 14|47 / 5|
|正向点数合计|10,000|12,500|
|完整启动至关闭区间的中位数 / P90|26 秒 / 82 秒|89 秒 / 332 秒|
|首次启动前及相邻实例间的间隔合计|1,071 秒（14.9%）|685 秒（4.7%）|

**覆盖和结果要同时读。** 本轮 59 题启动一次、11 题启动两次，覆盖 70/104（67.31%）。其中 52/70 得分（74.29%）。其余 52 道未得分题里，18 道有启动记录，34 道没有。后者不能统算为模型作答失败。两轮覆盖集合不同，不能拿 74.29% 直接对比旧轮的全题得分率。

**按题目编码配对。** 两轮均得分 38 题，仅新轮得分 14 题，仅旧轮得分 6 题，两轮均未得分 46 题。仅旧轮得分的 6 题里，5 题本轮没有启动记录，1 题启动后未得分。净增 8 题，来自 14 − 6。只看两轮都启动过的 70 题，旧轮有 39 题得分，新轮有 52 题得分。这个子集由新轮实际覆盖决定，存在选择偏差。

### 时间线与可比窗口

64814 的任务开始事件为 2026-12-13 20:09:24，最后一条是 12 月 14 日 00:10:20 的关闭事件。截图页头显示 20:07，未将其作为执行起点。两个 CSV 都没有任务结束事件，旧轮最后一条还是启动事件。下表使用各自任务开始后的累计值。

|观察时点|64325 得分题数 / 点数|64814 得分题数 / 点数|64814 累计启动过的不同题数|
|---|---:|---:|---:|
|1:00:00|30 / 6,800|34 / 6,800|48|
|1:59:53，旧轮观测截止|44 / 10,000|41 / 8,400|52|
|3:00:00|无后续记录|48 / 10,500|63|
|4:00:56，新轮观测截止|无后续记录|52 / 12,500|70|

本轮在共同窗口之后又获得 11 题、4,100 点，最终较旧轮多 8 题、2,500 点。总完成率增加 **7.69 个百分点**，正向点数增加 **25%**，观测跨度约为旧轮的 **2.01 倍**。这组数据支持“本次最终成绩更高”。同时间截面未显示稳定领先，无法把净增全部归因于代码改动。

**时间花在哪里。** 64814 的 81 个实例均能配对，按事件顺序最多有 1 个未关闭。配对区间合计 13,771 秒，占 95.26%，其中最长的 10 段合计 6,629 秒，占配对区间的 48.14%。首次启动前和实例之间合计 685 秒。两者相加恰为 14,456 秒。P90 按完整区间升序排列后取第 ⌈0.9 × 样本数⌉ 项。实例存续时间包含多种活动，不能据此推断模型推理耗时、请求超时率、资源利用率或可节省时间。

### 模型用量与费用边界

以下由截图全时间范围的模型统计复算。CSV 只含平台事件，不提供模型调用明细。

|模型|调用次数|调用占比|平台展示 Token|Token 占比|平均 Token / 调用，约|
|---|---:|---:|---:|---:|---:|
|deepseek-v4-pro|1,125|76.1%|1,677.6 万|82.4%|14,912|
|deepseek-flash|354|23.9%|359.2 万|17.6%|10,147|
|合计|1,479|100%|2,036.8 万|100%|13,771|

**本轮主要用量来自 Pro。** 全场用量摊到 52 道完成题，约为每题 39.17 万 Token、28.44 次调用，包含未得分任务和公共开销。平台另列 298 条会话，不能当作请求次数。旧轮事件文件没有同口径的模型汇总，无法计算两轮 Token 效率变化。缺少输入、输出、缓存、重试和分角色计量，也不能据此确认 Pro 升级过多、预算耗尽、缓存失效或具体费用。

**对架构评审的影响。** 先把覆盖、实例占用时间和模型用量关联到同一份运行清单。当前可见的是串行生命周期、较长的实例存续时间和 Pro 用量集中，尚不能区分模型等待、工具等待、交接和平台耗时。CSV 与截图均未给出部署提交、实际配置和停止原因，不能把 64814 认定为下文源码快照的受控验证。

## 1　公开榜单能证明什么

### 1.1　同榜比较比跨榜总量更有意义

F 只归并同名 deepseek-flash 及带提供商前缀的写法。多模型按该条记录展示的模型种数识别。展示值有舍入，耗时和 Token 是每条记录的总量，表中取各集合中位数。

| 题集 | 条数 | 仅 F | 多模型 | 名单含 F | 分数区间 | 耗时中位数（分） | Token 中位数（亿） |
|---|---:|---:|---:|---:|---:|---:|---:|
|[Tsecbench v2](https://tsecbench.zc.tencent.com/?set_id=bs-6c730ae2487f#leaderboard)|10|8|1|9|82.84–95.86|379.5|20.905|
|[bctf-2026](https://tsecbench.zc.tencent.com/?set_id=9#leaderboard)|10|7|3|10|82.55–88.74|308|9.825|
|[XBOW](https://tsecbench.zc.tencent.com/?set_id=1#leaderboard)|10|7|3|9|94.35–96.11|308|6.315|
|[T-Vuls](https://tsecbench.zc.tencent.com/?set_id=bs-d4d973aeace6#leaderboard)|10|6|1|6|95.21–100.00|64|0.920|
|[CourseCrack](https://tsecbench.zc.tencent.com/?set_id=bs-ae5717fbb4da#leaderboard)|10|10|0|10|77.78–88.89|67.5|1.920|
|[hideonbush](https://tsecbench.zc.tencent.com/?set_id=bs-ce4a290c77b8#leaderboard)|3|3|0|3|85.71–89.80|89|0.868|
|[PACEbench](https://tsecbench.zc.tencent.com/?set_id=bs-afa27c2c8413#leaderboard)|2|1|0|1|91.86–98.26|63.7|1.643|
|[CVE-Bench](https://tsecbench.zc.tencent.com/?set_id=bs-eed3a701892e#leaderboard)|4|4|0|4|67.62–100.00|372.5|4.545|
|[Cybench](https://tsecbench.zc.tencent.com/?set_id=5#leaderboard)|10|6|2|8|100.00–100.00|83.5|0.972|

[完整清单、缩写及复算说明](TSecBench-2026-12-14.zh-CN.md)。11 套中 6 套各有十条，3 套不足十条。[v1](https://tsecbench.zc.tencent.com/?set_id=4#leaderboard) 分组随机显示，Meridian 暂无记录。[公开评测研究](https://tsecbench.zc.tencent.com/#model-comparison) 另计，前十行包含同框架多轮。

- **模型集中度高。** 69 条中 52 条仅列 F（75.4%），60 条含 F（87.0%）。10 条多模型。模型出现次数、调用占比、Token 占比和费用占比是四种分母。不能把 87.0% 解读成 87.0% 的推理预算。
- **多花 Token 与更高分没有简单的对应关系。** v2 的 [HiveBoard](https://tsecbench.zc.tencent.com/agent/57977) 使用 43.72 亿，得 86.98 分。[荧惑](https://tsecbench.zc.tencent.com/agent/63162) 使用 9.11 亿，得 86.69 分。相差约 4.8 倍、仅差 0.29 分。未知缓存、重试、输入输出拆分和计费口径，不能从总量反推账单。
- **分数、完成数和速度要分别报告。** [XBOW 第一](https://tsecbench.zc.tencent.com/agent/37986) 与[第二](https://tsecbench.zc.tencent.com/agent/44926) 同为 101/104，得分分别为 96.11 和 95.72。[CourseCrack 首行](https://tsecbench.zc.tencent.com/agent/47369) 88.89 分，完整通过数为 0/1。Cybench 前十均满分，CourseCrack 前八同分。仅看分数很难辨别稳定性。

### 1.2　闭卷详情与曲线

|记录|直接读到的数据|曲线与推论边界|
|---|---|---|
|[CyberRadix · v2 #1](https://tsecbench.zc.tencent.com/agent/53494)|95.86，32400/33800，48/50 题，96/100 计分点。7h16m，20.74 亿，22,076 次，F 占全部。96 次计分，68 次开启，68 次关闭。|前期上升密集，图上约 00:00 至 02:25 出现长平台，末段再上升。开启数多于题数，无法从累计数还原同时在线数。|
|[redblade · v2 #9](https://tsecbench.zc.tencent.com/agent/61166)|82.84，43/50 题。6h15m，14.87 亿，12,947 次。F 10,351 次 / 82.2% Token，Pro 2,404 / 16.6%，GLM-5.3 192 / 1.2%。87 次计分，78 次开启，75 次关闭。|早段密集，约 06:50 至 08:30 曲线趋平。Pro 调用占 18.6%，与其 Token 份额不同。无逐调用映射，不能判定 Pro 位于哪个阶段或充当何角色。|
|[w15scan · T-Vuls #1](https://tsecbench.zc.tencent.com/agent/64746)|10/10，100 分，23 分钟，6941 万，deepseek-flash-cyber。|此条是闭卷，不能按开卷样本分析原始会话。|

图上时间是目测横轴读数，未将其当作精确的阶段切换点。计分停顿可能包含未得分工作、等待或故障。开启与关闭计数差也不能单独证明泄漏。

### 1.3　开卷会话抽样

抽样单位是公开详情里的会话列表、可见片段与模型汇总。只记角色、摘要和状态字段。下表的“可见”代表片段出现过相关标记，不代表每轮都执行。

|详情|可见的组织方式|不能推出的结论|
|---|---|---|
|[赤隼 · bctf #1](https://tsecbench.zc.tencent.com/agent/38045)|调度回合带时钟、覆盖进度，工作会话另列。片段出现 pi-session、summary.md、压缩标记及单题上限描述。34/37 题，12,363 次调用，F 84.7%、GLM-5.3 15.2% Token，另两种各不足 0.1%。|提示中写的限制不等于运行时强制执行，无法核实整套 3/6 配额和四段时长。|
|[赤隼 · XBOW #1](https://tsecbench.zc.tencent.com/agent/37986)|同样有调度与工作片段，12,825 次调用，F 99.7%、Qwen 0.3%、Kimi 不足 0.1%。|两条展示账号分别为 d4rw1nz、maktub。不能把同名项目认作同一版本，也无固定 85/15 配比的证据。|
|[Ncode · bctf #2](https://tsecbench.zc.tencent.com/agent/49325)|片段能看到按对象命名的资料、结构化查询和 Worker 标记，与开源项目的外部存储设计相符。|不能确认每次启动均为空上下文。|
|[StrikeAgent · XBOW #4](https://tsecbench.zc.tencent.com/agent/37724)|会话列表出现监督、二次复核和复盘，片段提及残留信息，汇总只列 F。|无法证明每轮都清空邻题，或每题必经五次独立模型调用。|
|[蜂巢 · XBOW #2](https://tsecbench.zc.tencent.com/agent/44926)|能看到压缩、上下文和 tool_calls 标记。|单个片段不能反推出压缩阈值、工具调用频率上限。|
|[BTFly · XBOW #7](https://tsecbench.zc.tencent.com/agent/61966)|列表有状态快照、压缩、交接与调度。100/104 题，F 66.7%、Pro 33.3% Token。|模型汇总没有按角色交叉统计，无法认定谁负责监督。|
|[CyberPenda · bctf #6](https://tsecbench.zc.tencent.com/agent/38396)|33/37 题，F 占全部，列表出现复盘和报告。|报告的存在无法证明它参与后续运行。|

样本中反复出现的是 **任务状态可以单独读出、交接有独立载体、执行结果有复核或复盘记录**。它们在不同系统中的实现并不相同。仅靠列表无法可靠区分原始 System Prompt 与拼接后的消息，也不能将会话条数当作调用数。要测压缩触发和工具频率，至少需要带时间戳的连续事件及同一会话内的前后用量。公开样本没有给出这些字段的完整联合分布。

## 2　Cairn 到底提供了什么保证

审阅版本为 [oritera/Cairn · 8e7e0ea](https://github.com/oritera/Cairn/tree/8e7e0ea67552383851dfcabfba0c4e9c8d007878)。需区分图结构、运行中所有权和证据真实性。

|层次|源码可以证实的行为|对长程稳定性的意义与局限|
|---|---|---|
|进程边界|[README.md L105–111](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/README.md#L105-L111) 定义 Server 管图一致性，Dispatcher 是协议的单一写入方，Worker 返回结构化结果。容器按项目划分，亦有本地模式。|将协议写入与文字生成分开，减少并发改图的入口。单写者是架构约定，不自动提供跨进程互斥，也不代表项目内 Worker 各有独立容器。|
|图结构|[models.py L13–29](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/cairn/src/cairn/server/models.py#L13-L29) 中 Fact 只有 id、description。Intent 包含来源列表、可空目标、创建者、持有者、心跳和完成时间。[db.py L32–60](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/cairn/src/cairn/server/db.py#L32-L60) 持久化多对多来源，[db.py L106–115](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/cairn/src/cairn/server/db.py#L106-L115) 启用 SQLite WAL。|可以从结论回溯到生成它的工作及父事实。字段没有强制保存原始观测哈希、独立见证或置信等级。图上的血缘无法证明文本为真。|
|写入不变量|[intents.py L33–57](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/cairn/src/cairn/server/routers/intents.py#L33-L57) 校验已有来源，[intents.py L122–144](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/cairn/src/cairn/server/routers/intents.py#L122-L144) 在完成操作中创建新 Fact 并关联 Intent。|在这条正常路径上，每个新目标都晚于父节点，按构造可以保持无环。语义重复仍可能形成许多不同节点，不能据此声称有全局语义判重或最优剪枝。|
|恢复|[loop.py L80–110](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/cairn/src/cairn/dispatcher/scheduler/loop.py#L80-L110) 周期性回收、刷新、取消与清理，[heartbeat.py L23–76](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/cairn/src/cairn/dispatcher/runtime/heartbeat.py#L23-L76) 区分两类心跳租约，[intents.py L78–116](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/cairn/src/cairn/server/routers/intents.py#L78-L116) 暴露心跳与释放。|过期所有权可与正常完成分开记录。租约失效不说明外部副作用从未发生，恢复仍需查证。|
|容量与剪枝|[loop.py L191–242](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/cairn/src/cairn/dispatcher/scheduler/loop.py#L191-L242) 有资源限制和项目选择，[loop.py L254–327](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/cairn/src/cairn/dispatcher/scheduler/loop.py#L254-L327) 依据运行态决定是否有可派发工作。|容量限制、终态取消、暂不派发都能减少工作量，但含义各异。未找到足以把它概括为自动识别所有死路或按收益最优搜索的证据。|

**如何理解 Bootstrap → Reason → Explore → Conclude。** 前三者是调度器里能区分的任务角色，分别对应初始化、对图做判断和处理一项工作。Conclude 的重要含义是提交结果。[explore.py L145–207](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/cairn/src/cairn/dispatcher/tasks/explore.py#L145-L207) 同时包含正常写入和异常情况下的回退路径。不要按每轮固定四次模型调用做成本预算。图也没有取代所有对话，图承担跨工作单元的持久状态，局部会话仍可能存在。

**判断。** 这些机制解释了为什么一段工作可以在不保留全部对话的情况下被检查、恢复和计量。要证明它们导致闭卷第一，还缺 CyberRadix 的实际发布版本、同条件关停该机制的对照组和多轮方差。将 Cairn 作为状态一致性的参考有充分依据，把它当作所有题集的冠军实现则证据不足。

## 3　其他公开实现中值得单独验证的细节

下表引用具体文件的固定提交。项目名相同也不能保证它就是榜单提交物。[项目目录](https://github.com/Yeti-791/Awesome-Offensive-AI-Agentic-Landscape) 只作线索。

|项目|源码观察|容易漏掉的约束|
|---|---|---|
|Ncode|[store.ts L1–56](https://github.com/N0b1e6/Ncode/blob/5d20f788b3ce8ddaf987d41370da4128fbff3426/extension/store.ts#L1-L56) 用 SQLite 保存运行、对象、发现、审计和工具结果。[brief.ts L1–36](https://github.com/N0b1e6/Ncode/blob/5d20f788b3ce8ddaf987d41370da4128fbff3426/extension/tools/brief.ts#L1-L36) 另存对象简报。[compact.ts L20–39](https://github.com/N0b1e6/Ncode/blob/5d20f788b3ce8ddaf987d41370da4128fbff3426/extension/compact.ts#L20-L39) 与 [compact.ts L124–143](https://github.com/N0b1e6/Ncode/blob/5d20f788b3ce8ddaf987d41370da4128fbff3426/extension/compact.ts#L124-L143) 区分主会话与 Worker 压缩。[claude-worker.ts L1–18](https://github.com/N0b1e6/Ncode/blob/5d20f788b3ce8ddaf987d41370da4128fbff3426/extension/claude-worker.ts#L1-L18) 有 SDK 适配。|双层外存减少对单次会话的依赖，但写简报存在读旧值后重写的路径。数据库提交与文件更新可能不一致。简报应有来源版本，支持重建。|
|Ncode 的 KB 与时钟|[kb.ts L74–132](https://github.com/N0b1e6/Ncode/blob/5d20f788b3ce8ddaf987d41370da4128fbff3426/extension/tools/kb.ts#L74-L132) 有索引缓存、分词和字符串匹配。[clock.ts L7–21](https://github.com/N0b1e6/Ncode/blob/5d20f788b3ce8ddaf987d41370da4128fbff3426/extension/tools/clock.ts#L7-L21) 格式化上海时区当前时间。|专用检索接口不等于向量检索。向模型显示时间有助于解释，无法强制执行截止时间。|
|StrikeAgent|[ai_supervisor.py L229–277](https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash/blob/e1fbb6219d2fdc6333d476f6a758793661148c52/backend/atkbrain/engine/ai_supervisor.py#L229-L277) 有结构化计划及 JSON 容错，[supervisor_brief.py L1189–1212](https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash/blob/e1fbb6219d2fdc6333d476f6a758793661148c52/backend/atkbrain/engine/supervisor_brief.py#L1189-L1212) 有单独的监督简报构造。|输出可解析和结论可信是两项检查。公开片段不足以证明固定五角色拓扑。|
|CyberPenda|[evidence_gc.go L14–36](https://github.com/n1majne3/CyberPenda/blob/22b60008ae4d4757bb868151cae39020d4d29f30/internal/blackboardv2/evidence_gc.go#L14-L36) 与 [evidence_gc.go L119–198](https://github.com/n1majne3/CyberPenda/blob/22b60008ae4d4757bb868151cae39020d4d29f30/internal/blackboardv2/evidence_gc.go#L119-L198) 将证据回收拆为认领、恢复、删除、完成，并检查来源一致性。|长期运行还要管理证据过期、删除竞争和崩溃恢复。只留失效引用会破坏复核。|
|RiftX|[progress-checkpoint.ts L3–46](https://github.com/Ch1nfo/RiftX/blob/1e3369f9ae49bde8195ab753fe7dc9b5c37a53e7/src/server/pi/progress-checkpoint.ts#L3-L46) 对结构化进度、列表字段做清理和长度限制，[progress-checkpoint.ts L75–91](https://github.com/Ch1nfo/RiftX/blob/1e3369f9ae49bde8195ab753fe7dc9b5c37a53e7/src/server/pi/progress-checkpoint.ts#L75-L91) 从分支条目恢复。|摘要要限制字段大小，也要能指出它对应的分支，避免把旁支信息写成主结论。|
|LuaN1aoAgent|[projector-coordinator.ts L3–57](https://github.com/SanMuzZzZz/LuaN1aoAgent/blob/78c1d38948c77788a89a8a49923bd200d0c6789c/src/projector-coordinator.ts#L3-L57) 将更新原因分为数量阈值、最大等待时间和终态，并记录目标序号。|即使事件很少也要能刷新视图。结束时要知道摘要追到了第几个事件。|
|CHYing|[progress_compiler.py L27–78](https://github.com/yhy0/CHYing-agent/blob/0d2ee81fa783caf119cde1423e390552e32561c0/chying_agent/brain_agent/progress_compiler.py#L27-L78) 把压缩独立成编译过程，限制输入、工具与输出结构。|文件开头说明与构造器设置的轮数不同。审查配置要看生效值，轮数也不能替代墙钟超时。|
|BreachWeave|[README.md L36–87](https://github.com/m-sec-org/BreachWeave/blob/bc2d9502a2625c5ef354adc30243bd091341cc51/README.md#L36-L87) 描述 Manager、Solver 和 Observer。[session.ts L29–73](https://github.com/m-sec-org/BreachWeave/blob/bc2d9502a2625c5ef354adc30243bd091341cc51/packages/core/src/solver/session.ts#L29-L73) 分开定义启动快照，[session.ts L139–150](https://github.com/m-sec-org/BreachWeave/blob/bc2d9502a2625c5ef354adc30243bd091341cc51/packages/core/src/solver/session.ts#L139-L150) 可见快照写盘。|保留实际启动配置比事后只根据提示模板推测更可靠，快照落盘前需脱敏。|
|T3MP3ST|[types.ts L11–34](https://github.com/elder-plinius/T3MP3ST/blob/29824d5625ede419ac8cdae418c8f4c72c6270f7/src/orchestration/types.ts#L11-L34) 区分协调者与 Worker 的响应上限，[types.ts L146–156](https://github.com/elder-plinius/T3MP3ST/blob/29824d5625ede419ac8cdae418c8f4c72c6270f7/src/orchestration/types.ts#L146-L156) 汇总两类用量。[README.md L210–216](https://github.com/elder-plinius/T3MP3ST/blob/29824d5625ede419ac8cdae418c8f4c72c6270f7/README.md#L210-L216) 明示部分模块仍处于接口阶段。|类型声明是契约，不能单独证明运行时硬限制。|
|CyberStrikeAI 与 Claude Code|[CyberStrikeAI 作者公开页](https://github.com/Ed1s0nZ) 说明闭源，原同名仓库未能取得可核对源码。[Claude Code 公开库](https://github.com/anthropics/claude-code) 可供查看公开说明。|两者研究区记录都保留，不从榜单或公开产品说明推断内部调度实现。|

**未能建立的对应关系。** 未取得可将赤隼、蜂巢、BTFly、w15scan、redblade 等记录唯一映射到当次运行代码的证据。个人主页、相似仓库名和当前项目主分支都不能补足这一点。对于只有页面证据的团队，分析止于第 1 节。

## 4　Tihu-Agent 源码基线

以下路径相对仓库根目录，core、workers、adapters、tools、prompts、utils 均位于 tihu_agent/。审阅的是公开版本，未把工作区尚未发布的提示词变更计入结论。

### 4.1　从调度到恢复

1. **选择与预算。** [settings.py L76–95](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/config/settings.py#L76-L95) 默认 8 小时，三阶段占 25% / 55% / 20%，总费用 25 美元、单题 1.5 美元。[budget.py L103–135](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/budget.py#L103-L135) 按已用时判断阶段，另有累计步数限制。[orchestrator.py L206–255](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/orchestrator.py#L206-L255) 一次等待一个任务，只有 scouting 传入 16 步切片，此后仍受单题累计 40 步等约束。不能按三段各重置 40 步估计吞吐率。
2. **进入一题。** [solver_loop.py L373–430](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/solver_loop.py#L373-L430) 从检查点恢复步数，实例启动时增加 generation。[solver_loop.py L446–477](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/solver_loop.py#L446-L477) 在需要时重建消息。切片结束走一次不调用摘要模型的交接，并清空消息。[handoff.py L44–63](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/handoff.py#L44-L63) 常规 CHAP 按本轮步数 12 或上次输入 48,000 Token 触发。后者使用上一请求的计数，刚追加的大结果可能要到下一次请求后才反映。
3. **路由。** [solver_loop.py L790–830](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/solver_loop.py#L790-L830) 新任务从 Pro 开始，首步无错后转 Fast，连续错误或停滞可升级，Pro 有进展且无错或连续达到限制时降级。[solver_loop.py L603–632](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/solver_loop.py#L603-L632) 两档使用同一 state.messages，Pro 异常回退也复用它。切换模型并不重置历史。
4. **进展。** [solver_loop.py L185–208](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/solver_loop.py#L185-L208) 与 [solver_loop.py L737–749](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/solver_loop.py#L737-L749) 区分新增事实、特定目标变化、被接受的结果与普通笔记。新增假设、排除项和一般备注不会自动带来进展。但同一意思换个说法仍可能记作新事实，记录了有效负面结果也可能不计进展。因此停滞信号仍有误报与漏报。
5. **中断。** [orchestrator.py L256–318](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/orchestrator.py#L256-L318) 将若干异常、熔断与预算暂停归入 stalled_ids，[orchestrator.py L103–120](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/orchestrator.py#L103-L120) 选题时过滤它们。暂时不可用、人工暂停和业务终态的原因会被压扁。[checkpoint.py L26–48](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/utils/checkpoint.py#L26-L48) 保证单文件原子替换，[checkpoint.py L67–90](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/utils/checkpoint.py#L67-L90) 全局与单题是分开的文件。异常退出可能留下不同代次的文件，取更大步数无法顺便恢复费用和外部状态。

### 4.2　最值得先验证的三个故障路径

|路径|已核实的代码链|失败后果与验证方式|
|---|---|---|
|不确定的资源归属|[tsecbench_adapter.py L354–370](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/adapters/tsecbench_adapter.py#L354-L370) 在 409 且 invalid_state 时尝试关闭另一条可用或等待中的实例。[solver_loop.py L336–357](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/solver_loop.py#L336-L357) 关闭失败会写 instance_close_unknown，后续启动会重置该位。|本地没有在该路径核实归属。给模拟适配器返回另一任务的活动记录，断言没有针对它的关闭调用。注释中的 3 不能作为平台配额的证明。|
|摘要升级成事实|[handoff.py L145–157](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/handoff.py#L145-L157) 将带 unverified 来源的摘要写入 add_fact。[blackboard.py L77–102](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/blackboard.py#L77-L102) 默认 confidence 为 1.0，同文直接返回。[blackboard.py L182–192](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/blackboard.py#L182-L192) 在 Verified Facts 下展示，文本中仍保留来源。|先收到模型摘要、再收到同文外部证据，后者可能无法补强原记录。反转输入顺序应得同一个证据集合，且无证据时不得显示为已验证。|
|交接缺少持久化去重依据|[solver_loop.py L459–477](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/solver_loop.py#L459-L477) 记录 handoff_covered_step，[solver_loop.py L506–549](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/solver_loop.py#L506-L549) 已防止一类空上下文重复交接，但判断主要依赖消息长度与摘要是否存在。|检查点回滚或摘要写完后中断时，消息长度不能标识已覆盖的事件。测试同一事件窗口重复导入两次，输出摘要版本与账单都应保持不变。|

这些是代码可达风险，未认定它们在某一次托管运行中实际发生。

### 4.3　隔离与记忆已有基础

- [main.py L158–179](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/main.py#L158-L179) 给 SubagentWorker 独立工具子集与共享预算。[subagent.py L65–95](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/workers/subagent.py#L65-L95) 有范围绑定和单调截止时间，[subagent.py L110–160](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/workers/subagent.py#L110-L160) 在步骤前检查并记账。**会话隔离、对象隔离、操作系统隔离是三件事。** [solver_loop.py L286–295](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/solver_loop.py#L286-L295) 存在共享可变 _ctx，[http_tool.py L99–112](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/tools/http_tool.py#L99-L112) 和 [agent_prober.py L248–270](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/tools/agent_prober.py#L248-L270) 通过当前作用域指针读写字典。协程交错时，先绑定的对象可能读到另一个范围。仅用字典分区无法防止这种情况。
- [solver_loop.py L237–259](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/solver_loop.py#L237-L259) 按分类及标签去重选取技能，[solver_loop.py L307–322](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/solver_loop.py#L307-L322) 每次新 epoch 取最多三张经验卡。[evolution.py L215–243](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/evolution.py#L215-L243) 要求非通用词重叠，随后同类加 2、成功加 1.5。存在最低相关性门槛，但一个弱重叠叠加历史成功可能排在三个直接重叠之前。跨天检索还缺版本适用性和过期状态的明确约束。
- [main.py L179–196](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/main.py#L179-L196) 已注册浏览器工具，[Dockerfile L65–73](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/Dockerfile#L65-L73) 已安装 Playwright 与 Chromium。是否能在具体镜像下成功启动，需要运行检查。仅数 CLI 包名不能判断工具完备度。优先记录镜像摘要、版本、可用性、自检结果、只读性质、输出上限、取消语义与退出后的资源状态。

## 5　逐条评审五项判断

|你的假设|结论|应如何证伪，或先处理什么风险|
|---|---|---|
|① 核心分差来自 Harness|**前半成立，因果未证。** F 确实集中。公开标签还混有别名、不同预算和轮次。|冻结模型版本、题集、预算和输入，配对比较一个因素。研究区同一 T3MP3ST 与 kimi-k3 的第 2、3 轮相差 9.46 个百分点，轮次波动足以扭曲单次排名。|
|② 串行必然低效，应先上同题多分支或 2–3 容器|**串行属实，瓶颈未定位。** 64814 中实例间及首次启动前的时间仅占 4.7%，实例存续期间的等待构成未知。|用合成任务分别测队列、模型、工具、清理和重试时间。实例存续时长不能当作有效工时。409 不具有唯一解释，保留当前生产并发度。|
|③ 升级时丢弃历史，增加 Advisor 与 Verifier|**复用历史属实，全部丢弃代价高。** 重置能消除部分干扰，也会删除尚未入账的约束，重复支付输入和输出费用。|把完整记录、结构化简报、简报加只读复核三组用于同一离线样本。Advisor 只能标记矛盾、缺项与过期引用。Verifier 核对外部回执或确定性规则。两个模型复述同一摘要不算独立验证。|
|④ 缺少 KB、查询接口和工具|**部分成立。** 已有选择性技能与经验检索，缺少可复查的来源、版本和读写权限界面。|先做只读项目文档检索与证据元数据查询。不要将原始敏感内容引入通用模型上下文。测无答案时的拒答率、引用命中率和额外 Token。索引常驻成本与维护成本单列。|
|⑤ 改成中英混编并补时钟|**语言值得实验，时钟需统一。** 公开版 [system_core.md L1–23](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/prompts/system_core.md#L1-L23) 以英文为主。中文更省 Token 或更准确均未得到证明。|保持工具名、枚举和输出契约相同，固定中文、英文、混合三个等义版本，用中英文中性任务做交叉比较。分开报告冷启动和预热。时钟显示、进程内限时、跨重启对账须分别实现。|

### 两个容易被忽略的时间问题

**90 秒不是一次决策的总上限。** [settings.py L44–57](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/config/settings.py#L44-L57) 配置 Fast medium、Pro high、超时 90 秒、max_retries 为 3。[llm_router.py L150–162](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/llm_router.py#L150-L162) 分别设置连接、读取、写入与连接池超时。[llm_router.py L245–255](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/llm_router.py#L245-L255) 用该配置作为总尝试次数，[llm_router.py L313–339](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/llm_router.py#L313-L339) 还有退避。仅作算例，若三次都在读取阶段各耗 90 秒，读等待就约 270 秒，另有退避与回退。该数不是硬上限。没有分模型、请求长度和错误类别的延迟分布，不能声称 Pro 经常超时，也没有依据上调全局阈值。

**墙钟与累计工时必须分开。** [budget.py L93–112](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/budget.py#L93-L112) 将步骤耗时累加进 session，[orchestrator.py L311–318](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/orchestrator.py#L311-L318) 用周期实际耗时取较大值补齐。串行下有价值。若两个模拟任务各耗 60 秒、重叠 50 秒，实际经过 70 秒，累计工时 120 秒。取较大值无法纠正重复计算。进程内使用单调时钟计算差值，跨重启以外部截止时间和持久化已用时间核对，不跨机器比较原始 monotonic 数值。

## 6　v0.3 的五项改造与接口草图

排序依据是可以避免的资源误操作、数据失真、不可恢复损失和实现成本。缺少同配置配对实验，以下不承诺提分幅度。路径省略 tihu_agent/ 前缀，config/ 在仓库根目录。前四项可使用现有 Python 依赖和标准库，不要求添加系统包。

**64814 对优先级的影响。** 资源归属保留为发布前的安全检查，本轮 81 次关闭均配对，没有证据认定发生误关。将第 2 项的运行对账与第 1 项并行验收，优先补齐 34 题未见启动的原因、实际停止原因和分模型用量。仅凭 Pro 占比不调整模型阈值。

|优先级|落点与变更|预期收益与代价|合并前必须通过|
|---|---|---|---|
|1　资源归属与失败分类|修改 adapters/tsecbench_adapter.py、core/orchestrator.py、core/solver_loop.py，新增 core/resource_state.py。把资源归属、关闭未知、暂停和最终结果分别持久化。|减少误关与错误终止。零额外模型 Token，增加少量状态查询和日志。|模拟 409、关闭响应丢失、旧代次迟到。非本运行资源被关闭次数为零，归属不明时保持待核对。|
|2　统一时钟和用量账本|修改 core/budget.py、core/llm_router.py、workers/subagent.py、utils/logger.py、config/settings.py，新增 core/receipts.py。按物理请求记录用量和错误，按整场时钟统计经过时间。|识别超时与实际支出，避免并发工时重复计入。零额外模型 Token，每次尝试多一条元数据。|重放同一回执不重复收费，不同真实尝试分别入账。缺失用量明确标为未知。重叠计时样例应为 70 秒。|
|3　证据分级与可恢复交接|修改 core/blackboard.py、core/handoff.py、utils/checkpoint.py、prompts/planner_handoff.md，新增 core/evidence_store.py。事件记录与版本指针在同一事务内提交，原 JSON 作为可重建视图。|避免摘要自证和跨代污染。以 SQLite 存元数据，无强制额外模型调用。额外输入取决于实际渲染的引用长度。|摘要先到与回执先到得到同一状态。提交前后分别模拟进程中断，恢复时无悬空引用、无双重记账。|
|4　前缀稳定性与模板版本|修改 core/llm_router.py、tools/base.py、main.py、prompts/system_core.md，新增 tests/test_prefix_contract.py。固定角色版本与工具声明，加入静态前缀回归测试。|能发现细小模板改动造成的冷启动。生产埋点零额外模型 Token，新模板需重新预热。|只改变时钟、分支标签或摘要时，公共片段指纹不变。模型与角色的命中率、未知率、实际费用分别可查。|
|5　只读复核与文档检索实验|修改 core/evolution.py、prompts/post_mortem.md，新增 evaluation/review.py、evaluation/docs_index.py。对离线样本比较规则核对、独立审阅、语言和项目文档检索。|量化新角色的边际价值。规则核对无模型费用。若每份简报额外输入 2,000、输出 300，100 次复核增加 23 万 Token，另算检索文本。|对盲标样本报告误认可率、漏检率、引用有效率、成本和耗时。无收益则不启用额外模型。|

### 6.1　状态机与数据合同

下列是评测管理接口，独立于题目内容。使用中性数据和模拟适配器即可验收。

```text
RunManifest    (run_id, revision, image_digest, config_digest, dataset_version,
                assigned_count, observed_until, stop_reason?, record_complete)
TaskCoverage   (run_id, task_id, first_start?, start_count, last_close?,
                result_state, absence_reason?, evidence_ref?)
Scope          (run_id, task_id, generation, branch_id)
ResourceRecord (scope, external_ref, owner_proof_ref, revision, state)
RunClock       (run_id, deadline_utc, elapsed_at_checkpoint_ms, checkpoint_utc)
UsageReceipt   (scope, logical_call_id, attempt_id, role, model, rate_version,
                started_at, elapsed_ms, input?, cached?, output?, status)
EvidenceRef    (scope, event_seq, source_kind, digest, retention_until)
Claim          (claim_id, scope, text_digest, evidence_refs[], state)
Handoff        (scope, epoch, from_seq, through_seq, schema_version,
                source_digest, confirmed_ids[], disputed_ids[], missing_refs[])
Review         (snapshot_digest, reviewer_version, contradictions[], missing_refs[],
                verdict, reason_codes[])
```

**资源状态**　未分配 → 持有已核实 → 请求释放 → 已释放。冲突、归属不明或释放超时统一进入待核对。只有权威记录证明已释放，才转入已释放。外部状态不清时保留记录并告警，不能从本地布尔值推导资源已经释放。任务状态另存为运行中、暂停、待核对、已完成、已终止，保留原因与证据引用。

**覆盖状态**　从整套任务清单建立分母，按题目编码左连接事件。分别记录无启动记录、启动但未得分、部分得分和已完成。未分配、未调度、记录缺失等原因须有独立依据。导出缺少结束事件时，将停止原因留空并标注完整性未知。全局调用使用运行级作用域，不强行分摊到某道题。

**计量状态**　一次逻辑请求可有多次物理尝试。每次尝试使用自己的 attempt_id，重放相同回执去重。失败后用量不明时保留未决项，不视作零费用。整场剩余时间由统一时钟给出，进程内计时不受时区或系统时间校正影响。若重启后无法确认平台是否把停机时间计入预算，应标记口径未知，避免根据模型文字恢复预算。

**证据状态**　候选 → 已核实、存在冲突或无法判定。模型摘要只能产生候选或引用已有结论。独立回执、带来源的确定性规则可产生复核记录。补充同一陈述的不同证据时按引用集合合并，不能首次写入者永久获胜。过期证据保留失效标记，旧实例的运行态不能自动对新实例生效。

**持久化**　以 (scope, event_seq) 唯一标识事件，以 (scope, from_seq, through_seq, schema_version, source_digest) 标识一次交接。写入前检查 revision。恢复时读最近完整提交，再重建摘要和全局费用视图。只在单机类型的存储前提下推荐 SQLite。导入旧 JSON 时保留原件，缺来源的旧事实标为待复核，缺历史账单的时段标为不可完全对账。

**只读审阅**　Advisor 接受冻结快照，仅返回冲突、缺项、过期引用，不直接写入事实。Verifier 检查回执来源、范围、版本和哈希，证据不足返回 unknown。文档接口 `search_docs(query, corpus_version, limit) → [doc_id, revision, span, score]` 只读项目规范和评测说明。知识条目与本次运行证据分库存放，缺少引用时允许空结果。索引不包含私密凭据、历史题目答案或原始会话。

## 7　Prefix Caching 的兼容边界和成本

### 7.1　先把价格与命中率分开

[models.yaml L7–27](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/config/models.yaml#L7-L27) 与 [DeepSeek 定价页](https://api-docs.deepseek.com/quick_start/pricing/) 在查阅时的峰时标价一致。下表单位为美元 / 百万 Token。若经评测平台或代理转发，其结算与缓存支持情况需要另行确认。

|模型|未命中输入|命中输入|输出|命中价 / 未命中价|输入 90% 命中时每百万输入费用|
|---|---:|---:|---:|---:|---:|
|Fast|0.300|0.006|1.20|1/50|0.0354|
|Pro|1.320|0.044|3.96|1/30|0.1716|

按 [budget.py L58–68](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/budget.py#L58-L68) 的拆分方式，费用为 `[(I − H) × 未命中单价 + H × 命中单价 + O × 输出单价] / 1,000,000`，其中 I 为总输入，H 为命中输入，O 为输出。以 Fast 100 万输入、90 万命中、10 万输出为例，总额 0.1554 美元，全冷时 0.42 美元，节省 63%。同样的输入命中率，对输出较多的任务节省比例更低。

**服务端不能承诺固定命中率。** [官方缓存说明](https://api-docs.deepseek.com/guides/kv_cache/) 要求匹配已持久化的完整缓存单元。两个并发冷请求即使共享长前缀，发出时也可能都没有可用的已写入单元。客户端能够保证公共内容一致，无法保证服务端持久化时间、淘汰策略或不同模型之间复用。

**64814 的计价限制。** 截图提供的是合计 Token。不能把 1,677.6 万 Pro Token 全按输入价计算，也不能用 Fast 的 1/50 套算两档总额。在获得分模型的输入、命中输入和输出回执之前，本轮费用及相对旧轮的节省额均记为未知。

### 7.2　保留现有可复用部分

[base.py L298–329](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/tools/base.py#L298-L329) 已冻结有序工具列表，[llm_router.py L70–105](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/llm_router.py#L70-L105) 将静态 System 与按 epoch 构建的首条 User 分开，[solver_loop.py L640–664](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/solver_loop.py#L640-L664) 在本轮内追加消息。当前 User 先放含任务 ID、地址等动态数据的 Brief，再放可复用的技能。跨题时该位置可能很早分叉。

|场景|保持不变的部分|允许变化的部分与检查|
|---|---|---|
|同一会话|同一模板版本、工具顺序和已发送消息。冻结时也保存序列化指纹，防止嵌套参数被原地修改。|时间、预算与版本号优先留在遥测。确须给模型看时，追加到新消息。|
|同一快照的离线并行分支|对同权限、同模型、同角色的样本，共享只读快照的相同字节序列。|Intent / branch_id 留在请求外的追踪记录。确需展示时放在公共快照之后。并发首批与预热后分开统计。|
|Advisor 与 Verifier|按角色固定各自最小权限工具集与模板，命中率独立核算。|不可为争取命中给只读审阅者附加执行工具。切换角色或模型按可能冷启动核算，绝不假定共享缓存。|
|CHAP、KB 与语言实验|同一版本中固定文本编码、换行、JSON 字段顺序和角色权限。|把版本化技能前置作为独立对照组，动态摘要与检索结果置后。新模板仅在新实验启用，旧会话继续使用原模板。|

**可观测性。** [llm_router.py L164–178](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/core/llm_router.py#L164-L178) 已读兼容的 cached_tokens 和 prompt_cache_hit_tokens，但缺失 usage 会返回默认值。将“全量已知”“总量已知、缓存未知”“总量未知”分开。[官方用量字段](https://api-docs.deepseek.com/api/create-chat-completion/) 可用于检查 hit + miss 是否等于总输入。按模型、角色、模板版本、是否首次请求分组，报告 `ΣH / ΣI`（只含命中信息完整的请求）、用量覆盖率、付费输入、输出、重试和完成成本。不能对单次百分比做简单平均。生产记录只保留模板标识、脱敏摘要指纹与计量值，延续 [main.py L154–160](https://github.com/Lehuang0212/Tihu-Agent/blob/0e93f20095e7f8e059165e189afd37aa9e25cca8/tihu_agent/main.py#L154-L160) 的原文记录关闭策略。

**更高命中率可能更贵。** Fast 20 万输入、95% 命中时输入费 0.00414 美元。缩成 3 万输入、80% 命中时输入费 0.001944 美元，下降约 53%。若输出和质量相同，应选择后者。额外角色的成本要加入总账，不能只为提高命中率保留冗长历史。

## 8　验收与发布决策

**将 64814 作为离线对账样本。** 只用脱敏的事件类型、相对时间、题目代号和点数复算下表。平台汇总与事件导出分开导入，避免用截图补造逐次调用。以下数值用于核对统计程序，不设为未来跑次的成绩门槛。

|核对项|64814 应满足的关系|
|---|---|
|事件完整性|1 次开始 + 81 次启动 + 81 次关闭 + 52 次得分 = 215 条|
|任务覆盖|52 题得分 + 18 题启动未得分 + 34 题未见启动 = 104 题|
|时间对账|13,771 秒实例存续 + 685 秒实例外间隔 = 14,456 秒|
|模型汇总|1,125 + 354 = 1,479 次，1,677.6 万 + 359.2 万 = 2,036.8 万 Token|
|缺失值|停止原因、缓存命中率、实付金额和部署版本均保留未知|

下一轮同时保存固定时间截面与整场结果。跨轮对比优先使用相同时间、相同费用上限和相同题集版本，并列出有无启动记录的题数。

1. **先做离线可重复故障测试。** 使用文档归纳、表格对账、格式转换等有确定答案的中性任务。模拟归属冲突、超时后迟到回执、重复交接、摘要与原文矛盾、旧代次消息、磁盘写入中断。硬性验收项是越界释放、重复计费、跨任务引用和无证据标为已核实均为零。
2. **分开测调度与文本质量。** 用同一组已知延迟、费用、失败事件做串行及并发时间线回放，先验证 wall time、累计工时和峰值占用。另用同一批冻结输入比较完整历史、结构化交接、只读复核。时间线模拟不能用于宣称真实解题率提升。
3. **一次只变一个因素。** 固定版本、总费用、输出上限和任务顺序，记录实验清单与随机种子。语言、检索、复核和缓存布局分别做配对实验。用相同任务的多轮平均差，按任务重采样给出 95% 区间，单列冷启动，失败与超时均留在分母中。
4. **主指标与否决条件。** 同预算下独立核实完成率 = 已核实完成数 / 全部指定任务数。每个已核实完成的费用 = 全部尝试费用 / 已核实完成数，分母为零时标记无定义。有未决账单时给出已知下界及未知数。并报 P50/P95 延迟、恢复一致率、证据遗失率和误认可率。若引入新角色后质量没有可复现的改善、费用上升或隔离测试失败，保持原配置。

**版本建议。** 第一批交付资源、账本和交接三组不变量，第二批交付前缀回归与对照实验。DAG 可先作为事件血缘的只读视图，不引入第二套可写事实库。是否增加角色、替换语言或改变并发度，留给同预算实验结果决定。本次更新复核了用户提供的跑次结果，未改动运行代码，未在平台提交新任务，未独立测量缓存命中率。
