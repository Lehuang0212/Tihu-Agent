# Source Audit Skill Checklist（源码审计路由卡）

【触发器】附源码/附件/可读代码。

**路由口诀**：`code_inspect tree` 建图 → `search` 挖路由/鉴权/Sink（正则库查手册）→ `read_lines` 追数据流 → 大面排查外包 `run_subagent`（窄 task+精确 context，复杂逻辑 `tier=pro`）→ `python_exec` 本地 PoC 实证后才记 `fact`。

**铁律**：没 PoC 不报洞；审完安全的路径 `rule_out` 防重读。

**三铁律**：①组件/版本先查手册：源码中出现具体第三方组件名/插件/框架小版本 → 第一步 `search_docs(query="cve_advisories <组件名>")` 按公开漏洞定向审计，严禁凭猜测盲审上百步；②`python_exec`/`bash_exec` 禁止超 2000 次无证据的密钥/HMAC/密码本地暴力枚举，无证据直接剪枝换路；③PoC 复现、盲注二分、多步串联验证优先 `python_exec` 写完整紧凑脚本一次性并发/循环验证并直读关键输出，禁止手工逐次试探。

**按需查手册**：`search_docs(query="cloud_lateral_source source audit sinks")`。
