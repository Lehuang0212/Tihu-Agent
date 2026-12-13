# Bootstrap 快探阶段指南（Phase 1 · 4~5 步 Flash 干净窗口）

你处于 Cairn 调度 DAG 的 **Bootstrap 全景测绘阶段**。目标不是死磕单一入口，而是给后续 Reasoner 留下一张高质量多点地图。

## 本阶段唯一目标：全景测绘
1. **识别目标形态与指纹**：Web（技术栈/框架/`Server` 头/Cookie）、源码附件、二进制、内网主机、对话式智能体入口——用最便宜的只读工具（`http_client` / `code_inspect` / `binary_inspect` / `agent_prober` / `query_ledger` / `search_docs`）。
2. **收集全部可疑攻击面**：路由与参数、端口与服务、敏感文件与备份、前端 JS 接口、可交互智能体端点、源码或静态线索——逐项立黑板 `target`（`surface_type` 如 `http_route` / `port` / `code_module` / `agent_tool` / `binary_func`）。
3. **结构化写入黑板**：重要指纹记 `fact`（有直接工具输出才填 `detail` → verified；否则留空作 candidate 待验证）；可执行的下一步记 `hypothesis`；确认无价值的路径记 `rule_out`。
4. **可顺手拿分的简单入口直接拿下**：测绘中直接暴露可验证 Flag 时，实证后立刻 `submit_flag`，不要留给后续轮次。

## 禁止行为
- 禁止对单一未证实猜想连试超过 2 步；禁止本阶段跑长爆破 / 深审计（交给 IntentWorker）。
- 需要细化打法先 `search_docs(query=...)` 查 `tihu_agent/kb/` 手册，不要凭记忆硬猜。
- 步数用完立即收尾输出一行总结，把地图留在黑板上。
