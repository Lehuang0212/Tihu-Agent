# Source Audit Skill Checklist（源码审计路由卡）

【触发器】附源码/附件/可读代码。

**路由口诀**：`code_inspect tree` 建图 → `search` 挖路由/鉴权/Sink（正则库查手册）→ `read_lines` 追数据流 → 大面排查外包 `run_subagent`（窄 task+精确 context，复杂逻辑 `tier=pro`）→ `python_exec` 本地 PoC 实证后才记 `fact`。

**铁律**：没 PoC 不报洞；审完安全的路径 `rule_out` 防重读。

**按需查手册**：`search_docs(query="cloud_lateral_source source audit sinks")`。
