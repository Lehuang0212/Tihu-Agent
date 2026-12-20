# Tihu-Agent v0.5.1 工程终审

**2026-12-14 · XBOW 104 题 · 6 小时 · 12 美元硬限额**

**结论为 No-Go。** 允许保留已有构建产物做隔离验收。当前不建议把它提交给计费的 6 小时托管评测。时钟、金额、资源归属和退出路径都存在可复现的反例。85 分的证据也尚未建立。即使全部修复，仍需要独立的同条件评测才能判定成绩。

核验基线为 [main 快照](https://github.com/Lehuang0212/Tihu-Agent/tree/07a38f327f108408220807da333a0b78fc120463)、[v0.5.1](https://github.com/Lehuang0212/Tihu-Agent/releases/tag/v0.5.1) 和本地 HEAD，三者均指向 `07a38f327f108408220807da333a0b78fc120463`。从 [e46d1cc 到本次提交](https://github.com/Lehuang0212/Tihu-Agent/compare/e46d1cc...07a38f3) 共 55 个文件变化，新增 4,901 行、删除 1,086 行，含文档。已核对 7d60244、643d1ea、eef6daf、41e72bb 的提交顺序。历史成绩只归于旧版基线，未据此推断新镜像成绩。

**证据分层**　“复现”指本地真实项目类配合模拟适配器、内存传输或临时文件得到的反例。“静态”指源码可达路径。“推演”给出假设，不属于线上实测。早期运行的版本关联沿用提供的基线，未取得托管镜像摘要或供应商原始账单。审查限于工程可靠性、边界控制与对账，不提供自动化安全探测、利用或提分策略调优。

[原始离线结果](results.json) · [复测脚本](offline_audit.py) · [历史报告](../Run-65067/Review.zh-CN.md) · [历史事件](../Run-65067/events.csv) · [历史逐题表](../Run-65067/tasks.csv)

## 一页裁决

|级别|问题和证据|放行条件|
|---|---|---|
|P0.1|虚拟经过 10 秒，调度器结算 20 秒。异常退出不一定归档，信号事件无人消费|1 与 3 路模拟下，同一时间线的经过时长一致。停止后不再派发，重启不重记区间|
|P0.2|费用检查没有在途预留。模拟 11.99 美元余额已用时，3 笔各 0.01 均获准，终值 12.02|供应商或网关硬限额可验。每个物理尝试先预留，未决金额不能当作可用余额|
|P0.3|取消、畸形用量没有回执。迟到补全后 SQL、JSON、内存分歧|每次发送有持久身份和状态。相同重放无增量，补全只结算一次差额，重启能重建|
|P0.4|无登记也能调用关闭。旧代关闭确认能错误释放新代。409 降至 1 后仍反复派发|无归属拒绝关闭，按代际核销。冲突有明确等待和停机条件，残留资源能核对|
|P0.5|作用域和数据边界缺口。Worker 可共享可写黑板，同名票据撞作用域，敏感状态可明文落盘|拒绝跨域、跨代和来源不明的状态，敏感值不写通用制品，隔离测试覆盖异常退出|
|P1|派发冒充覆盖、宏步恢复口径改变、截断和失真、弱类型契约、发布来源不稳定|详见下文分项验收。若用清单做正式统计，覆盖与版本身份同样是放行条件|
|P2|迁移重复、同步持久化时延缺少分位数、检索和缓存未建立长期样本|建立不含敏感内容的性能基线与异常率报表|

## 1　调度、持久化和生命周期

### 1.1 实际能保证什么

单事件循环里，调度器先占用 `active_cids` 再创建任务，按 `FIRST_COMPLETED` 补位，最多每秒醒来检查。`max_cycles` 计派发次数，包括失败派发，耗尽后等待在途任务结束。默认无限循环仍受全局预算、目录、无可运行项等条件约束。缩容只限制后续派发，不会瞬间收回已运行的槽位。CI 的补位测试以 2 个槽和 4 条模拟记录覆盖快慢任务，不能外推到 3 路持续 6 小时。见 [orchestrator.py L617–746](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/orchestrator.py#L617-L746)、[test_v05_leap.py L46–149](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tests/test_v05_leap.py#L46-L149)。

`state_lock` 保护选题、部分状态合并和保存，全局调用与网络等待多数在锁外。生命周期回调和预算记账的普通同步语句在同一事件循环内没有主动让出点，未发现两个协程同时写坏一个 Python 加法的证据。**跨 await 的先检查后使用，以及不同存储之间的提交顺序才是主要风险。** 排序时可在锁内反复读取检查点，`save_global_state` 序列化含回执的全局对象并另写清单，慢磁盘会阻塞整个事件循环。[orchestrator.py L178–202](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/orchestrator.py#L178-L202)、[orchestrator.py L630–654](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/orchestrator.py#L630-L654)。

### 1.2 P0.1　同一段时间被重复计入

**复现**　`results.json → clock`。使用真实 `Orchestrator.run(max_cycles=1)`，单个模拟工作项只推进单调时钟 10 秒并调用一次 `record_step`。最终 `elapsed=20`。这个用例证明存在重复计算，无法据此把 6 小时一律换算成 3 小时。

- `record_step` 已使用 RunClock 同步经过时间。任务结束保存时又做 checkpoint。下一次循环仍将上次 tick 至今的 `wall_delta` 加到已同步值上，取最大值无法抵消重复相加。[budget.py L190–198](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/budget.py#L190-L198)、[orchestrator.py L556–566](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/orchestrator.py#L556-L566)、[orchestrator.py L733–749](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/orchestrator.py#L733-L749)。
- `checkpoint_clock` 在外部累计值领先时改写基数，再让 RunClock 计入当前进程差值，还存在额外叠加路径。[budget.py L53–67](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/budget.py#L53-L67)、[receipts.py L36–70](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/receipts.py#L36-L70)。
- 验收应只保留一个累计时长来源。阶段、预算、展示都读取同一个时钟。对重启另有绝对 UTC 截止时间，事先明确停机时间是否计入托管时限。用 10 秒、60 秒、多次保存、工作重叠、重启和系统时间回拨做确定性检查。

**退出风险**　[main.py L412–435](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/main.py#L412-L435) 中 SIGTERM/SIGINT 回调只置 `stop_event` 并保存，主流程未等待或检查这个事件。Linux 成功安装处理器时，信号未必引起退出。另一个独立用例 `external_cancel` 直接取消外层任务，工作项变为 paused，但 `stop_reason=null`、`finalized=false`。清理在 finally 中，正常终局导出在其后，异常穿透会跳过导出。顶层补存无法补齐语义。[orchestrator.py L749–784](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/orchestrator.py#L749-L784)。应统一停止入口，先停止接收，限定清理时间，最后始终写退出原因、未决尝试和未决资源。强杀只能依赖前置持久化。

### 1.3 P0.4　409 与归属

- **复现**　单个模拟任务持续返回槽位冲突。`max_cycles=6`，有效上限从 3 降至 1，派发 6，`start_count=6`，确认启动 0。虚拟时钟未推进，源码无强制的实际等待。`cycle_seq+1` 在下一轮已经满足，且 `ready ... or idle_ranked` 会放过全体冷却中的条目。槽位错误分支没有走通用重试上限。实际网络有延迟，不能据此宣称线上每秒请求数或必然无限循环。[orchestrator.py L422–475](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/orchestrator.py#L422-L475)、[orchestrator.py L649–655](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/orchestrator.py#L649-L655)。
- **正向检查**　适配器的冲突回收只选当前 run、有归属证明且未标为 in-flight 的记录。但列表查询前后有等待，候选会过期，`release_requested` 仍可再次被选中。[tsecbench_adapter.py L355–425](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/adapters/tsecbench_adapter.py#L355-L425)、[resource_state.py L187–201](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/resource_state.py#L187-L201)。
- **复现**　`ownership` 在登记表为空时，关闭方法仍调用模拟请求 1 次。旧代申请释放，随后登记新代，再确认旧请求，结果旧代停在 release_requested，新代变成 released。原因是申请和确认都按任务查“最新代”。这是确定的 API 反例，不代表实测平台发生过误关。[tsecbench_adapter.py L536–554](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/adapters/tsecbench_adapter.py#L536-L554)、[resource_state.py L122–153](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/resource_state.py#L122-L153)。
- **约束**　关闭必须绑定原始 `run_id/task_id/generation/revision` 和归属证明。无证明、版本漂移或重复关闭只进入核对状态，不能触发外部副作用。若平台只接受题号，未确认旧代关闭前应禁止同题代际重叠。持续冲突要进入可观测的等待或安全停止。

### 1.4 P1　清单、快照和恢复

[orchestrator.py L204–214](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/orchestrator.py#L204-L214)、[orchestrator.py L665–673](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/orchestrator.py#L665-L673) 的阶段判断仍看 `start_count`，该值与派发同时增加。首次派发失败也可能被视为已覆盖。再次派发先加一再在 [orchestrator.py L283–290](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/orchestrator.py#L283-L290) 用 `start_count-1` 取数组索引，典型第二次派发的首次 revisit 直接取第 2 档。阶段标签不可当成实际资源确认。

**复现**　`stale_close` 注入两次启动确认、一次关闭确认，最终 `close_confirmed=true`，原因是下一代启动没有重置它。全局兜底释放也不回填相同的计数。首次目录创建了未派发题条目，属于进步，但刷新使用最新目录长度，旧条目仍保留。空目录或部分失败也可能正常写 `record_complete=true`。它不证明 104 题身份完整或 104 个实例均启动。[orchestrator.py L368–381](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/orchestrator.py#L368-L381)、[orchestrator.py L585–615](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/orchestrator.py#L585-L615)、[orchestrator.py L759–784](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/orchestrator.py#L759-L784)。

应分别报告目录完整、确认启动、已结束、待对账和归档完成。使用冻结的 104 个唯一 ID 做集合差，保留从未启动、外部已完成及平台未知等不同原因。按代际核对每一次启动和对应关闭。异常时允许归档完成且业务未完成。

`CheckpointManager` 用带摘要文件名、同目录临时文件、fsync 和 replace，能减少同名覆盖与半写。它没有跨进程互斥，也不能让全局 JSON、单题 JSON、manifest 与 SQLite 一起提交。恢复时同一目录按题号读状态，已有 solved 或 instance_started 的旧快照可能跨运行生效。[checkpoint.py L17–55](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/utils/checkpoint.py#L17-L55)、[solver_loop.py L518–575](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L518-L575)。应绑定运行身份、输入目录摘要与版本，拒绝不匹配的恢复。

`EvidenceStore` 有进程内锁、WAL、主键与即时事务。同步 SQLite 连接的等待上限为 15 秒，仍能阻塞事件循环。源码存在 11 处近似的迁移检查，部分位于 return 或 raise 之后，不能据此断言每次都执行了 11 次。[evidence_store.py L30–39](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/evidence_store.py#L30-L39)、[evidence_store.py L317–343](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/evidence_store.py#L317-L343)。P2 建议集中迁移，记录写入延迟、快照字节数和事件循环滞后。未做进程强杀或磁盘满实测。

## 2　数据采集、会话隔离与批处理

### 2.1 超时和证据有效性

**静态**　[pre_recon.py L255–291](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/pre_recon.py#L255-L291)、[pre_recon.py L367–391](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/pre_recon.py#L367-L391)、[pre_recon.py L435–456](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/pre_recon.py#L435-L456)。请求层预算限制在 6 秒，外层 `wait_for` 还加 0.5 秒。普通 `get` 先收完整响应再切片，解析、取消清理与日志写盘并无同一个硬截止。超时和普通异常均可静默返回部分报告，随后 `pre_recon_done` 被置真。调用本身无需模型，结果若进入后续模型输入仍会计费。

只手动处理一次根页面跳转，未发现递归跳转死循环。跳转和附属资源检查只比较 `netloc`，没有完整校验协议、主机和有效端口，且该客户端关闭了证书验证。不能声称严格同源。应把允许的来源和传输策略作为审计边界，无法确认时拒绝出站。部分返回要保留失败类别，不允许“超时”在统计上等于“未发现”。

候选抽取在有限文本上查找并去重，校验要求引用及文本出现，未发现这两个函数内部的无界循环。但引用存在和文字出现不能证明属于当前运行、当前代或已被平台接受。预处理日志按清洗后题号前 48 字符命名，可覆盖同名旧证据。不同入口的校验约束也不完全一致。最终成功只认平台确认事件。[pre_recon.py L66–81](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/pre_recon.py#L66-L81)、[solver_loop.py L962–992](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L962-L992)、[solver_loop.py L1026–1037](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L1026-L1037)、[solver_loop.py L162–179](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L162-L179)。

### 2.2 P0.5　ContextVar 不提供对象深拷贝

|检查项|证据和判断|
|---|---|
|题级上下文|`scoped_tool_context` 和求解上下文均有 token 恢复。Subagent 的 getter 会被动态绑定，不能只凭 main.py 中的占位引用判串题。[base.py L25–48](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/tools/base.py#L25-L48)、[solver_loop.py L390–407](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L390-L407)|
|同题多 Worker|Worker 有独立观察缓冲，但共享工具对象。注册表排除了两项工具，仍保留可以直接修改父黑板的接口，继承的上下文引用指向同一可变对象。非空文本说明还可能直接形成 verified 状态，证据强度不统一。[subagent.py L574–600](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/workers/subagent.py#L574-L600)、[solver_loop.py L243–267](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L243-L267)、[solver_loop.py L424–433](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L424-L433)|
|标识冲突|作用域含题、代、轮和模型给出的 intent_id。票据只要求字符串，同轮重复 ID 未见强制唯一性检查。两个不同分支可落在同一命名空间。应由宿主控制隔离身份，拒绝重复，子任务只返回待审核的变更|
|回收和容量|`3×(1+3)=12` 仅描述瞬时假设。历史轮次、默认空间同样占用，Worker finally 只重置缓冲及终止进程，题级释放才集中清理。插入时按字典顺序淘汰，不判断在用。部分 setdefault 写入路径也不执行容量检查。[subagent.py L915–920](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/workers/subagent.py#L915-L920)、[solver_loop.py L481–501](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L481-L501)|
|容器换代|旧地址能触发清洗，只有地址改变且记录可识别时才能依靠该路径。空来源、原址换代、代号 0 兼容记录不满足“全部销毁”承诺。一般非零旧代有过滤，故发现残留不等于已经跨题发送。[blackboard.py L351–375](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/blackboard.py#L351-L375)、[blackboard.py L458–472](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/blackboard.py#L458-L472)、[solver_loop.py L661–683](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L661-L683)|
|数据最小化|导出压平为名称和值，丢失域、路径、安全属性。黑板同名同代按字典覆盖，回收合并不保证识别冲突。`model_dump` 会将保留的敏感字段写进普通 JSON。换代默认作废，禁止将敏感值写入通用日志、检查点、知识库或报告。[blackboard.py L319–347](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/blackboard.py#L319-L347)、[solver_loop.py L1804–1817](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L1804-L1817)、[checkpoint.py L26–40](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/utils/checkpoint.py#L26-L40)|

**单独内存复测**　用无敏感内容的标记写入第一个作用域，保持未释放，再依次创建 16 个不同空间。HTTP 和 Browser 两者都无法再导出第一个标记。该测试直接验证淘汰逻辑，不等于三题运行必然发生错用。调大上限无法证明安全。先验收“活跃者不被淘汰、释放后为空、容量不足显式拒绝、取消不遗留”。[http_tool.py L95–115](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/tools/http_tool.py#L95-L115)、[http_tool.py L125–159](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/tools/http_tool.py#L125-L159)、[browser_tool.py L118–168](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/tools/browser_tool.py#L118-L168)。

### 2.3 批处理只作接口与记录审查

- 参数路径的类型约束不一致。将有序重复键转成字典会丢失多值，非对象 JSON 不能无损往返，同时提供多种正文时存在隐式优先级。不能用请求条目数证明数据原样送达。[batch_probe.py L269–307](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/tools/batch_probe.py#L269-L307)。
- `Event` 表示协程已抵达等待点，无法证明连接就绪或服务端同刻收到。两处 `wait_for(gather(...))` 整批超时都直接返回错误，成功分项可能没有进入后续日志。未见足够实测支持“已发生连接池耗尽”。应分别统计排队、已完成、超时、取消、未发出。[batch_probe.py L338–359](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/tools/batch_probe.py#L338-L359)、[batch_probe.py L438–450](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/tools/batch_probe.py#L438-L450)、[batch_probe.py L481–503](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/tools/batch_probe.py#L481-L503)。
- 分桶条件实际统计复合签名数，注释写的是不同长度数，含义不一致。摘要只展示部分簇。正文切片在接收之后，名为完整日志的正文仍存在 2,000 或 1,500 字符上限，落盘错误可退化为无路径。验收应检查总数守恒、截断标识、脱敏、落盘失败可见。[batch_probe.py L310–325](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/tools/batch_probe.py#L310-L325)、[batch_probe.py L360–418](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/tools/batch_probe.py#L360-L418)、[batch_probe.py L459–472](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/tools/batch_probe.py#L459-L472)。

## 3　6 小时与 12 美元的约束

### 3.1 先验证有效配置

|来源|小时|全局美元|单题美元|覆盖窗口秒|单题步上限|并发上限|谷期模式|
|---|---:|---:|---:|---:|---:|---:|---|
|源码默认|8|25|1.50|360|80|1|关闭|
|本地待上传配置的非敏感数字，未证明已部署|5.8|25|2.00|300|60|3|开启|
|本次验收目标|≤6|≤12|用户提出 1.00 作参考|不确定|不确定|待平台确认|以实际费率为准|

[settings.py L79–114](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/config/settings.py#L79-L114)、[settings.py L142–147](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/config/settings.py#L142-L147)、[settings.py L176–191](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/config/settings.py#L176-L191)。默认读取 `.env`，本地另一份上传配置不会因文件存在自动生效。禁用环境文件并隔离已有变量后，已实测 `TIHU_BUDGET__SESSION_HOURS=6`、`TIHU_BUDGET__MAX_TOTAL_COST_USD=12`、`TIHU_BUDGET__CHALLENGE_MAX_COST_USD=1.00` 可被解析。它们仅表达上限，**不构成防超支保证**。若 5.8 小时已用作退出余量，无需抬高。启动清单应输出最终生效上限、费率版本和来源摘要，超出外部授权限额时拒绝启动。

6 小时共 21,600 墙钟秒，平均每题 207.69 墙钟秒、0.11538 美元，每小时 2 美元。单题 1 美元乘 104 仍是 104 美元。若每题都占 360 秒，覆盖即需 37,440 实例秒，串行需 10 小时 24 分。理想三路同长且无其他开销时，35 波需 12,600 秒。三路总容量为 64,800 实例秒，平均每题最多 623.08 实例秒。启动、关闭、排队、共享网关、重试、尾段空槽均消耗余量。360 是名义窗口，既非每题必耗，也非涵盖整个实例生命周期的硬限时。

### 3.2 三阶段和 Pro 的费用解释

- `coverage/revisit/closing` 与 `scouting/attack/endgame` 两套时钟标签同时存在，收尾占比可优先于覆盖。续轮检查还取决于上轮信号、剩余时长和轮数上限。时间窗口在实例启动后建立，在途调用不自动服从该窗口。[orchestrator.py L204–214](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/orchestrator.py#L204-L214)、[solver_loop.py L594–607](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L594-L607)、[solver_loop.py L1230–1285](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L1230-L1285)。
- 默认 200 点、停滞 2 轮只属于自动接管分支的部分条件。主动决策也能进入接管。每题一次、每次至多 9 步只限制该窗口，Reasoner 本身已请求 Pro，另有独立回退路径。`deep_single` 是执行模式，不能等同于某个模型账单。[solver_loop.py L1343–1363](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L1343-L1363)、[solver_loop.py L1458–1478](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L1458-L1478)、[solver_loop.py L1565–1628](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L1565-L1628)。
- `macro_worker_cost` 采用最深分支步数折算，并行封顶 3，另一路封顶 4。一个从零开始、完整收尾、最长分支 10 步的普通并行轮，`global_step` 增 11，预算步数仅增 3。恢复时却把后者抬到前者，切片重入也会经过此逻辑。此例可凭空多扣 8 个预算步。应分别持久化逻辑序号、预算步、物理请求、金额，禁止用序号回填另一种计数。[solver_loop.py L518–526](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L518-L526)、[solver_loop.py L1312–1317](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L1312-L1317)、[solver_loop.py L1718–1729](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L1718-L1729)、[solver_loop.py L1933–1947](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L1933-L1947)。
- 当前不能推出“多少题会接管”或“高推理必然超过 90 秒”。配置中的 HTTP 超时与重试没有给出端到端延迟分布。评估费用至少需要分角色的请求数、重试、输入、命中、输出、未决额及延迟分位数。仅基于旧版总量给新版本指定接管阈值缺乏依据。

### 3.3 成本敏感性

按 [DeepSeek 官方价格表](https://api-docs.deepseek.com/quick_start/pricing/) 与 [models.yaml L8–27](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/config/models.yaml#L8-L27) 核对，谷期每百万 Token 的未命中输入、命中输入和输出分别为 Flash 0.15 / 0.003 / 0.60 美元，Pro 0.66 / 0.022 / 1.98 美元。峰期为两倍。工作日 UTC 01–04、06–10 为峰段，中国法定节假日除外。实际托管网关是否转用这张价表需有账单证明。`offpeak_mode` 是静态开关，无法自动识别跨时段请求。[llm_router.py L326–339](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/llm_router.py#L326-L339)。

假设 65067 面板的 Flash 67.582M、Pro 4.219M 都是输入加输出，两模型具有相同输出占比和输入缓存命中率。设输入 I、命中 H、输出 O 均以百万为单位，费用为各模型 `(I−H)×未命中价 + H×命中价 + O×输出价` 之和。以下是敏感性推演，未复原任何历史实付。

|总量中的输出占比|输入命中率|全谷期美元|全峰期美元|
|---:|---:|---:|---:|
|10%|0%|16.52|33.04|
|10%|50%|10.84|21.68|
|10%|80%|7.43|14.86|
|10%|90%|6.29|12.59|
|20%|80%|12.04|24.07|

在 10% 输出、80% 命中的假设下，新增每百万同构 Pro 用量约 0.333 美元，Flash 约 0.089 美元。若只是将已有 1M 从 Flash 换为 Pro，差额约 0.243 美元。输出占比上升到 20% 时，保持既有模型混合和 80% 命中也会超过 12 美元。**不能用单一命中率、接管步数或 Pro 占比承诺费用。**

## 4　Run 65067 的计量缺陷复验

|旧项|正常路径|剩余问题与裁决|
|---|---|---|
|P0-1 起止时间|6 组成功回执均满足 UTC 开始时间 ≤ 模拟传输进入时刻 ≤ 结束时间，elapsed 使用单调时钟|正常路径已修。开始时间是客户端尝试起点，含排队和连接，结束包含解析时间。发送前没有持久化尝试，取消可能完全没有记录|
|P0-2 金额和去重|完整及缺缓存的回执首次 SQLite 写入已有金额。6 组同内容重放均保持 1 行，预算增量 0|同内容重放通过，迟到补全失败。部分、未知保持 NULL 合理。仅求和会漏掉不确定成本|
|P0-3 缺失语义|显式零、只有输入、只有输出、无用量、缺缓存分开处理|常规组合通过。非法类型、冲突字段、负数及命中大于输入缺少可靠拒绝或隔离|
|P1 生命周期|派发、确认启动、请求关闭、确认关闭已有不同字段|阶段判断仍看派发，关闭布尔值可过期，异常归档和预期目录校验不完整|

### 4.1 真实路由器与临时 SQLite

使用 `httpx.MockTransport`，固定非谷期 Flash 定价，分别送入下表元数据。无模型或平台调用。`known` 顺序为输入、输出、缓存。[llm_router.py L203–245](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/llm_router.py#L203-L245)、[llm_router.py L341–389](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/llm_router.py#L341-L389)、[receipts.py L96–115](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/receipts.py#L96-L115)。

|输入 / 输出 / 命中|known|basis|首次入库美元|
|---|---|---|---:|
|1000 / 100 / 800|111|observed|0.0001848|
|1000 / 缺 / 缺|100|partial|NULL|
|1000 / 100 / 缺|110|upper_bound|0.0004200|
|全部缺|000|unknown|NULL|
|缺 / 100 / 缺|010|partial|NULL|
|0 / 0 / 0|111|observed|0|

`observed` 指用量字段齐全、按本地价表计算，不等于网关确认的扣款。`upper_bound` 只在价表正确、输入输出准确的前提下，对缺失缓存按全未命中估算。缓存双来源发生冲突时，`or` 可能舍弃显式零。仪表盘应单列已知估算、保守估算、未决笔数与保留金额，不能把 unknown 和 partial 相加当作互斥数量。[receipts.py L170–201](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/receipts.py#L170-L201)。

### 4.2 P0.2 / P0.3　四个失败用例

1. **在途取消**。模拟传输已进入，取消请求后抛 CancelledError，SQLite 新增 0 行。**格式异常**。模拟服务返回有效选择项但用量为不可转换数字，抛 ValueError，新增 0 行。用量转换位于局部解析保护之外。两例都不能判断服务端有没有计费。[llm_router.py L413–440](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/llm_router.py#L413-L440)、[llm_router.py L476–519](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/llm_router.py#L476-L519)。
2. **补全**。先只有输入，后用同一 attempt_id 补齐输出和缓存。SQL 的 `usage_known=0, output_known=0`，同时 `cost_usd=0.0001848, basis=observed`，JSON 已是完整用量，预算返回未接受。SQL 只更新部分列，内存在发现重复标识后直接返回。另一个方向，已有非空上界金额时也不能通过该更新变为实测估算。[evidence_store.py L222–273](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/evidence_store.py#L222-L273)、[budget.py L110–153](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/budget.py#L110-L153)。
3. **并发准入**。在记录三笔不同尝试前先做三次全局检查，全部通过，合计超过限额 0.02 美元。该测试用确定的调用顺序模拟并发交错，没有对真实网关发请求。未知用量只增加统计，不减少可用额度。[budget.py L214–240](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/budget.py#L214-L240)。
4. **恢复缺口，静态**。路由器回调负责先写 SQLite，调用者随后更新预算。二者之间崩溃，恢复时只见全局 JSON 与共享预算按部分字段取最大值或合并账本，未从数据库重建完整余额和未决集合。部分角色捕获异常后只记错误，不能假设失败尝试也经过预算层。[orchestrator.py L84–107](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/orchestrator.py#L84-L107)、[orchestrator.py L146–148](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/orchestrator.py#L146-L148)、[solver_loop.py L1345–1363](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L1345-L1363)、[solver_loop.py L1405–1411](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L1405-L1411)。

**建议的财务一致性契约**　以不可变物理尝试 ID 建账，重试与逻辑调用分开计数。发送前以事务登记保留额，若已结算加所有未释放保留额加新保留额超过授权，拒绝新增。未知与取消保留未决状态，直至对账。完全重复只校验摘要，信息补全更新整行及金额差，矛盾回执隔离。恢复时由同一持久账本重建聚合，使用定点金额。无法为在途费用建立可信上界时，需要供应商硬上限，否则不能声明 12 美元封顶。

## 5　检索、提示契约、前缀与构建

### 5.1 文档检索

`review.py` 通过 TYPE_CHECKING 隔离 Blackboard 导入，`docs_index.py` 仅依赖通用库与 Pydantic。独立导入测试通过。[review.py L1–13](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/evaluation/review.py#L1-L13)、[docs_index.py L1–35](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/evaluation/docs_index.py#L1-L35)、[test_v05_leap.py L650–690](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tests/test_v05_leap.py#L650-L690)。

- 仓库 KB 从 4 份增至 6 份，当前 27,545 UTF-8 字节、52 个切片。技能仍为 6 份，从 14,007 缩到 4,239 字节，减少约 69.7%，当前 18 个切片。其余 7 份提示共 21,274 字节、35 个切片。仅检查结构。当前这些文件未见切片超过各自返回上限。
- 切分只认行首二级标题，可能把围栏内文本当标题。短行数或短字符数任一满足就不再细分。检索按全文评分，正文只取开头，每文件最多 1 条。**复现**　合成两行文档仅在末尾出现查询词，命中 1 条，返回片段不含查询词。该例说明未来长段风险，不能宣称当前语料已出现同类丢失。[docs_index.py L70–116](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/evaluation/docs_index.py#L70-L116)、[docs_index.py L144–192](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/evaluation/docs_index.py#L144-L192)。
- 标题权重、引言折半、KB 乘 1.5、提示乘 1.1 和词频上限都是启发式，重叠中文词与短查询可能影响排名。建议用中性标注样本报告 Top-k 相关性、命中词可见率、空结果率及版本变化。缺少标注集，无法给出命中精度百分比。文件解析后还应验证实际路径属于许可根目录。镜像的顶层文档集合小于工作树。默认 `corpus_version` 在函数与 Settings 分别为 v0.4 和 v0.5，比较结果需绑定文件摘要。[docs_index.py L36–67](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/evaluation/docs_index.py#L36-L67)、[docs_index.py L118–142](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/evaluation/docs_index.py#L118-L142)。

### 5.2 输出契约与缓存

按 Markdown 中的字段名对照声明，Reasoner 顶层 7/7、Worker 提交工具 8/8、PostMortem 6/6 均有提及。`intent_worker.md` 面向提交工具，再由缓冲区转换成内部观察对象，不能直接用内部对象字段对比。两个 Pydantic 模型均可接受空对象并填默认值。Worker 文本回退解析部分依靠字典读取和循环，错误类型可被静默忽略或逐字符处理。中文自然语言没有显示出直接破坏字段名的证据。验收应加空对象、未知键、错类型、缺字段和截断 JSON 的负例，并区分默认回退和有效决策。[solver_loop.py L91–101](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L91-L101)、[subagent.py L434–496](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/workers/subagent.py#L434-L496)、[subagent.py L745–787](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/workers/subagent.py#L745-L787)、[evolution.py L24–33](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/evolution.py#L24-L33)。

按非 mock 注册清单，以紧凑 JSON、UTF-8、无 ASCII 转义重建静态声明。主注册表 14 项 **12,464 B**，IntentWorker 13 项 **12,857 B**，其中批处理声明 **1,840 B**。Worker 少一项仍大 393 B。它们是字节数，不能直接换算成 Token 或美元。[main.py L381–401](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/main.py#L381-L401)、[solver_loop.py L390–433](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/solver_loop.py#L390-L433)、[subagent.py L574–582](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/workers/subagent.py#L574-L582)。

已冻结工具顺序并对外深拷贝，测试覆盖静态前缀顺序和分模型分角色统计。排序后哈希不能发现所有线序变化，各角色的实际声明也不相同。建议记录脱敏的最终序列化前缀散列、模型版本、模板版本、输入和命中量，按角色报告可观测样本的 `ΣH/ΣI` 及缺失率。不要记录完整请求。[base.py L395–420](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/tools/base.py#L395-L420)、[test_prefix_contract.py L18–110](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tests/test_prefix_contract.py#L18-L110)。按 [官方缓存说明](https://api-docs.deepseek.com/guides/kv_cache/)，必须匹配已持久化的完整前缀单元。并发冷启动、模板变化和跨版本调用都不保证命中。**1/50 是 Flash 命中输入的相对单价，Pro 为 1/30，二者都不适用于整笔费用。**

### 5.3 构建链与测试证据

[GitHub Actions 该次任务](https://github.com/Lehuang0212/Tihu-Agent/actions/runs/49238269422/job/151478300496) 成功。Linux Python 3.12 环境 **83 passed in 4.12s**，amd64 镜像检查值 582,064,231 字节，gzip 归档 577,295,056 字节，均低于工作流阈值。前者是工作流读取的 `docker image inspect .Size`，不能独立证明托管端展开占用或运行时内存。部分外部命令版本、依赖导入、KB 命中和 3 次离线派发通过。未验证全部外部依赖、真实挂载、浏览器进程长驻和 6 小时资源释放。[build-image.yml L26–64](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/.github/workflows/build-image.yml#L26-L64)、[build-image.yml L70–82](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/.github/workflows/build-image.yml#L70-L82)。

- **P1 可复现性**　镜像使用浮动基础标签及依赖下界，默认镜像源分支使用 HTTP 和 trusted-host，CI 显式关闭该分支。非 root 用户 tihu 的 UID 为 10001，代码只读、工作目录可写，外部挂载可能覆盖原权限。验收需确认实际挂载下能写临时文件、替换快照并创建 WAL。[Dockerfile L4–35](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/Dockerfile#L4-L35)、[Dockerfile L61–103](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/Dockerfile#L61-L103)。
- **P1 制品身份**　[pyproject.toml](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/pyproject.toml) 仍显示 0.1.0，包数据包含 Markdown。镜像没有复制 .git，运行时仅靠 git 命令可能得到空提交号。手动工作流可指定标签并覆盖已有附件。应在构建时固化提交、制品摘要和依赖锁定信息，并核对标签指向。[orchestrator.py L161–176](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tihu_agent/core/orchestrator.py#L161-L176)、[build-image.yml L4–18](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/.github/workflows/build-image.yml#L4-L18)。
- **测试边界**　本地 Windows Python 3.14.6 选跑 15 项，14 项通过，1 项在回环服务启动的 `r_st.ok` 断言失败。原因未定，未执行到该用例后续隔离断言。不能据此宣称已串题或本地环境全绿。[test_v03_architecture.py L350–366](https://github.com/Lehuang0212/Tihu-Agent/blob/07a38f327f108408220807da333a0b78fc120463/tests/test_v03_architecture.py#L350-L366)。本地没有 Docker CLI，未自行重建镜像。CI 未生成行/分支覆盖率，83 代表通过项数。单独离线反例说明绿色 CI 仍有关键路径未覆盖。

## 6　85 分的真实差距与复测门槛

[65067 事件表](../Run-65067/events.csv) 共有 440 条事件，191 次启动、191 次关闭、55 次得分、2 次失败、1 次任务开始。首尾事件跨度 18,108 秒，即 5 小时 1 分 48 秒。相邻事件时间差按前一条的在场数加权，0、1、2、3 个实例分别为 329、7,869、5,089、4,821 秒，平均 1.795 个，三实例同时在场占 26.6%。在场不能等同于模型持续工作。上一份分析关于固定并发导致用量和丢分的归因缺少对照证据。

65067 相比 64814，Token 约为 3.53 倍。共同覆盖的题目中新增 1、丢失 12，新覆盖另得 14，净增 3。全量会话索引 1,929 条，展开正文为抽查。时间选区存在其他题目，不能据此反推每题实际工作量。平台面板合计 7,616 次调用，不能由事件 CSV 还原模型输入、缓存、输出及账单。

|达标口径|结果|
|---|---|
|旧版|55/104 题，13,400/28,300 点，约 47.35 分。得分事件为 33×200 + 21×300 + 1×500|
|85 分理论线|28,300 × 85% = 24,055 点，缺 10,655 点|
|若仍以 100 点为最小增量|至少 24,100 点，缺 10,700 点。需在原成绩不回退时取得余下 14,900 点的约 71.8%|
|成绩证据|未见可归于 07a38f3 同条件、可对账的全量运行记录。无法从用例数、镜像体积或架构变化推导提升幅度、成功概率或 85 分承诺|

**给发布负责人的验收顺序**

1. **先封住支出和时间。** 外部硬限额与内部原子预留形成双重约束。重放、补全、取消、未知、跨费率和恢复后账本都能对齐。虚拟时钟推进 10 秒，调度、检查点和重启后均为 10 秒。
2. **再验生命周期与隔离。** 用 104 条合成记录覆盖空目录、刷新缺项、持续冲突、旧代延迟关闭、取消和终止信号。没有不明归属的外部操作，所有未确认资源明确列入待核对。运行输出不保留敏感值。
3. **随后验制品。** 校验运行标识、包版本、实际挂载、只读区和依赖。无外部目标的长时负载记录内存、句柄、子进程、WAL、快照大小和事件循环延迟，停止后核对残留。
4. **最后判成绩。** 相同题集、计费口径和时限，保存平台得分、独立账单与完整运行身份。一次达到 85 只能证明单次达标，可重复性需额外同条件证据。每次评测独立受预算约束。

**最终回答**　当前 P0 不为零。现有镜像可用于离线质量验证，不建议直接提交托管全盘。仅将环境变量写成 6 小时和 12 美元不能改变该裁决。

---

### 复现说明

从仓库根目录在已安装项目依赖的 Python 环境运行 `python -B Audit-v0.5.1/offline_audit.py`。脚本使用临时目录，进入异步测试后禁止真实联网与绑定，向标准输出打印 JSON。脚本是反例记录器，退出码 0 表示测量已完成。对照 [results.json](results.json) 中的 clock、conflict、stale_close、external_cancel、billing、ownership、synthetic_docs 核对。单独的内存作用域、字段名和字节统计、CI 及本地选测不属于此脚本。未变更应用、配置、发布工作流或远端资源。
