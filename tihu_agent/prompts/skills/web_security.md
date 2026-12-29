# Web Security Skill Checklist（触发器路由卡）

【触发器】HTTP(S) 应用（URL/登录/接口/前端页面）。

**优先武器**：`batch_probe`（`fuzz_payloads` 一次并发测 20~30 个变体+自动聚类+FLAG_HIT；`race_burst` 并发竞态）｜`http_client`（`session_name` 复用黑板 `auth_sessions` 罐）｜`python_exec`（盲注二分/并发竞争/JWT）｜`bash_exec`（`ffuf -w /app/wordlists/common_web.txt -maxtime 25 -t 20` / `sqlmap --batch --threads=3`）｜`browser_inspect`/`callback_listener`（DOM XSS 与外带 Bot）。

**路由口诀**：鉴权越权→多角色罐交叉重放；盲注→脚本二分禁手猜；XSS/SSTI/LFI→先 `batch_probe` 扫变体再精准突破；上传/包含→查 LFI 上传链手册；隐藏入口→`robots.txt`/JS 端点/注释/Cookie 序列。

**无凭据/无注入点路由（B-02/B-03）**：先按「默认配置与备份导出文件路径矩阵」扫 `.git/`/`web.config`/`settings.py`/`.env`/`/backup`/`*.bak`/导出接口（先建软 404 基线只看差异），命中即挖凭据进复用矩阵并同轮做鉴权逻辑排查清单；查 `search_docs(query="web_patterns 默认配置 备份 web.config settings.py .git export")`。

**三铁律**：①组件/版本先查手册：发现具体第三方组件名/插件/框架小版本/路由特征 → 第一步 `search_docs(query="cve_advisories <组件名>")`，严禁凭猜测盲探上百步；②`python_exec`/`bash_exec` 禁止超 2000 次无证据的密钥/HMAC/密码本地暴力枚举，无证据直接剪枝换路；③条件竞争、盲注二分、多步串联验证优先 `python_exec` 写完整紧凑脚本一次性并发/循环验证并直读关键输出，禁止手工逐次试探（历史细节用 `read_context(archive_id=...)` 回查）。

**Webshell 防 HTTP 414**：长命令/多行脚本按真实参数名用 `http_client` POST `data` 表单或 `json_body`，或先短命令分块落盘再执行；勿把长脚本塞 GET URL query 以免 `HTTP 414 Request-URI Too Long`。POST/状态码不是成功 Oracle，仍须核对真实命令输出、非自回显标记和预期文件/状态变化；目标只支持特定方法/参数时以实测为准，遵守会话、凭据作用域与止损。

**分工边界**：单跳 Web 层（含单点 SSRF 探测/参数级注入）归本卡；确认多层内网隧道/嵌套 SSRF/AD 域（88/135/139/389/445）即移交 `pentest_lateral_cloud` 路由，不重复搭隧道。

**端口/协议先核实（防错端口假地址误导）**：target_url 拿到先 `curl -sk -m 5` 探协议（http→https 自动跳？非 HTTP 返回乱码/无 HTTP 头即换 `python_exec` 裸 socket 按非 HTTP 协议核查，详见 web_frameworks_and_parsers「非 HTTP 协议与端口核实」节——Telnet IAC 协商/JDWP handshake/RPC 定长包头各有指纹）；description 里的端口与实例实际端口可能不一致，以连接实测为准。**异常 500/软 404 基线**：AI 编排引擎等动态应用对无/乱参数常见 500 或同长度软 404——先打 3~5 个确定不存在的路径建基线（状态码+长度+特征词），后续探测只看与基线的**差异**，与基线相同一律视为噪声不跟进。

**现代服务分诊树（先核实服务再选路）**：ComfyUI :8188（`GET /system_stats` 定版本 → 高危：未鉴权 `/api/customnode`、workflow 字段注入）｜Gradio :7860（`GET /config` 泄内部 API/queue → `api/file?file=` 越权读）｜Dify/Next.js :3000（`/console/api/` 越权 + Next.js middleware 绕过头 `x-middleware-subrequest`）｜图数据库 :8080（`/gremlin` 未授权遍历/写）｜运维调度台 :10086 + SSH :22（非 HTTP 先握手）｜中台 :8443（Tomcat manager）/ :5005（JDWP）。每项先确认精确版本/真实开放端口/可控入口，再按 `search_docs(query="cve_advisories <服务名>")` 匹配排障路线。

**开源战术迁移**：403/406 现场绕过 24 变体（`%2e//`、尾斜杠、`X-Original-URL`/`X-Forwarded-For: 127.0.0.1`/`X-Custom-IP-Authorization`、`TRACE`/`Content-Length:0` POST、`$2..;/`）逐条 curl 测并记录命中变体——细则查 `search_docs(query="cve_advisories WAF 403 绕过 载荷研究")`。

**按需查手册**：拿到新指纹后最多精准查 1~2 次，严禁每步盲目 `search_docs`；发现具体组件版本号 → `search_docs(query="...", mode="advisory")`，异常报错/未知文件或加密特征 → `mode="technique"`，常用语法/提权手法 → `mode="payload"`。`search_docs(query="web_patterns ...")`、`search_docs(query="xss_ssti_deser ...")`、`search_docs(query="web_frameworks_and_parsers ...")`；遇 CSP 绕过/Bot 交互、NoSQL 注入、请求走私、时间盲注、ysoserial 反序列化、模板沙箱逃逸等冷门项，用英文关键词（`csp bypass`、`nosql injection`、`request smuggling`、`ysoserial`、`indirect prompt injection`、`xss bot`）直查 KB 固定标题章节。
