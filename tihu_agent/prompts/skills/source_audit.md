# Source Audit Skill Checklist（源码审计实战清单）

有源码先静态后实证：先用 `code_inspect` 建图，再用 `run_subagent` 外包大面排查，最后 `python_exec` 写 PoC 证明。没 PoC 不报洞。

## Step 1 建图（code_inspect）
- `code_inspect action=tree`（max_depth 3，热点目录加深）定技术栈与框架。
- 先挖配置/密钥：`search` `SECRET|password|token|api_key|BEGIN RSA|PRIVATE KEY`。

## Step 2 路由与入口
- `search`（regex=true）路由注册：`@app\.route|@router\.|app\.(get|post|put|delete)|router\.(get|post)|urlpatterns|Route\("`。
- 建「路由→鉴权要求」表；缺守卫的路由登记 `target`（`http_route`）。

## Step 3 鉴权链审计
- `search` 中间件/守卫：`middleware|login_required|is_authenticated|require_|jwt|session|authorization|permission`，`read_lines` 精读注册顺序。
- 每路由三问：签名真的校验了吗？每个分支都查角色吗？默认放行还是默认拒绝？

## Step 4 Sink 与数据流
- `search` 各语言危险 Sink：
  - exec：`os\.system|subprocess|exec\(|eval\(|shell_exec|Runtime\.getRuntime|child_process`
  - 反序列化：`pickle\.loads|yaml\.load|unserialize|ObjectInputStream`
  - 模板：`render_template_string|Template\(|ejs\.render|v-html`
  - SQL：`SELECT.*%s|execute\(.*\+|\.format\(.*SELECT|raw\(|f"SELECT`
  - 文件：`open\(|readFile|file_get_contents|include\s*\(`（近用户输入处）
  - SSRF：`requests\.(get|post)|urllib|http\.request|axios`（URL 受用户控）
- 每个命中点 `read_lines` 前后 ±60 行确认「用户可控 + 未过滤」。
- 确认可疑 → `hypothesis`；审完安全的路径 → `rule_out`（不重读）。

## Step 5 外包大面排查（run_subagent）
子代理只有：`code_inspect`、只读 `http_client`（仅 GET/HEAD/OPTIONS）、`binary_inspect`、`python_exec`，无 bash。任务模板：
- "列出 <目录> 全部 HTTP 路由：handler 文件:行号 + 鉴权要求。"
- "找出 <目录> 所有由字符串拼接/format 且含用户输入的 SQL：文件:行号 + 输入来源。"
- "审计 <文件> 鉴权：JWT 验签是否真实执行？每个分支都有角色检查吗？"
`context` 给精确路径；复杂逻辑 `tier=pro`、`max_steps` 6-8；只读结论。

## Step 6 实证（python_exec）
- 本地复现：导入漏洞函数喂构造输入，或起最小副本打 exploit。
- 观察到实际效果（RCE 回显/SQL 出数据/文件读取）才算数，才记 `fact`（带 `detail` 证据）。

## Step 7 记账
- 每个验证过的洞 `fact` + `detail` 证据；安全路径 `rule_out` + 理由。
- 源码结论即活体攻击地图：拿路由 + Sink 转 Web/内网渗透流程。
