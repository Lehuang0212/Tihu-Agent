# Web Security Skill Checklist（触发器路由卡）

【触发器】HTTP(S) 应用（URL/登录/接口/前端页面）。

**优先武器**：`batch_probe`（`fuzz_payloads` 一次并发测 20~30 个变体+自动聚类+FLAG_HIT；`race_burst` 并发竞态）｜`http_client`（`session_name` 复用黑板 `auth_sessions` 罐）｜`python_exec`（盲注二分/并发竞争/JWT）｜`bash_exec`（`ffuf -w /app/wordlists/common_web.txt -maxtime 25 -t 20` / `sqlmap --batch --threads=3`）｜`browser_inspect`/`callback_listener`（DOM XSS 与外带 Bot）。

**路由口诀**：鉴权越权→多角色罐交叉重放；盲注→脚本二分禁手猜；XSS/SSTI/LFI→先 `batch_probe` 扫变体再精准突破；上传/包含→查 LFI 上传链手册；隐藏入口→`robots.txt`/JS 端点/注释/Cookie 序列。

**按需查手册**：`search_docs(query="web_patterns ...")`、`search_docs(query="xss_ssti_deser ...")`、`search_docs(query="web_frameworks_and_parsers ...")`。
