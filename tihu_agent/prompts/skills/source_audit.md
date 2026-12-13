# Source Audit Skill Checklist（源码审计 触发器 + Top 6 检查清单）

**触发器**：题目附源码 / 附件 / 可读代码（Web 后端、脚本、容器项目）。优先工具：`code_inspect`（`tree`/`search`/`read_lines`）、`run_subagent`（大面排查外包）、`python_exec`（PoC 实证）、`query_ledger`/`search_docs`。

**Top 6 高命中检查清单**
1. **建图**：`code_inspect action=tree`（max_depth 3，热点目录加深）定语言/框架；先 `search` 配置与密钥：`SECRET|password|token|api_key|BEGIN RSA|PRIVATE KEY`。
2. **路由与入口**：`search`（regex=true）路由注册（`@app\.route|@router\.|app\.(get|post|put|delete)|router\.(get|post)|urlpatterns|Route\("`）；建「路由→鉴权要求」表，缺守卫路由立 `target`。
3. **鉴权链审计**：`search` 中间件/守卫（`middleware|login_required|is_authenticated|require_|jwt|session|authorization|permission`）后 `read_lines` 精读顺序；每路由三问：签名真校验？每分支都查角色？默认放行还是拒绝？
4. **Sink 检索**：`search` 各语言危险函数（exec：`os\.system|subprocess|exec\(|eval\(|shell_exec|child_process`；反序列化：`pickle\.loads|yaml\.load|unserialize|ObjectInputStream`；模板：`render_template_string|ejs\.render`；SQL：`SELECT.*%s|execute\(.*\+|\.format\(.*SELECT|raw\(|f"SELECT`；文件：`open\(|readFile|file_get_contents|include\s*\(`；SSRF：`requests\.(get|post)|urllib|http\.request|axios`）→ 命中点 `read_lines` ±60 行确认「用户可控 + 未过滤」。
5. **大面外包（run_subagent）**：任务模板——"列出 <目录> 全部路由：handler 文件:行号 + 鉴权要求"；"找出 <目录> 字符串拼接且含用户输入的 SQL：文件:行号 + 输入来源"；`tier=pro` + `max_steps 6-8` 给复杂逻辑；子代理只有 code_inspect / 只读 http_client / binary_inspect / python_exec（无 bash）。
6. **实证记账**：`python_exec` 本地复现（导入漏洞函数喂构造输入或起最小副本打 exploit），观察到实际效果（RCE 回显/SQL 出数据/文件读取）才记 `fact`（必须带 `detail` 证据）；审完安全的路径 `rule_out` 防重读。

**按需查手册**：`search_docs(query="cloud_lateral_source ...")` 拉 Sink 正则库与审计顺序细节。
