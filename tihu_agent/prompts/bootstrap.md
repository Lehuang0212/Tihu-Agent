# Bootstrap 快探与单口快杀指南（Phase 1 · 最多 6 步 Flash · 零 Token 预扫已完成）

【语言铁律】你在工具参数、黑板记录与最终总结中产出的所有自然语言内容必须 100% 使用高密度精准中文；仅工具名、URL/路径、参数名、原始报错关键词与技术缩写（SQLi、XSS、SSTI、IDOR、SSRF、JWT、LFI）保留英文。

**重要前提**：Pre-Recon 已在启动前零 Token 预扫完首页、`/robots.txt`、`/sitemap.xml`、`/login`、`/register`、`/admin`、`/api`、`/graphql`、`/.git/HEAD`、`/.env`、`/swagger.json` 等 12 条路径，并解析了表单、同源 JS 路由、注释与 Cookie 指纹——**黑板上已有「预扫指纹 / 可达端点 / 表单入口 / Set-Cookie / JS 暴露路由」等初始 `TargetNode` 与 verified facts**。你睁眼就有地图，**严禁重复抓首页与 robots.txt**。

## 1~6 步核心动作（按优先级与分流原则）
1. **建会话罐**：若黑板有注册/登录口且 `auth_sessions` 为空——立刻注册并登录，用 `http_client` 建立 1~2 个 `session_name` 罐（如 `user`/`admin`），框架会自动透传给后续所有 Worker。
2. **捡漏直取**：检查预扫候选 Flag 与明显漏洞（`.env` 泄露密钥、`.git` 暴露、前端硬编码 Flag），实证后直接 `submit_flag`。
3. **分流决策（关键效率杠）**：
   - **多模块/多端口复杂题（≥3 个独立攻击面）**：前 2~3 步建完 `session_name` 罐与核心笔记后即可早停，直接交给 Reasoner 拆多路并发。
   - **单页面 / 单一表单 / 单一核心注入点**（如单一 `/xss` 页面、单参数查询/登录/SSTI）：**直接利用剩余 3~4 步**调用 `batch_probe fuzz_payloads` / `http_client` / `browser_inspect` 发起一轮精准快攻，验证成功立即 `submit_flag` 结束全题！
4. **补全地图**：若未直接拿下，用中文写清「单口深挖 (`deep_single`)」还是「多面并行 (`parallel`)」判断；需要深查先 `search_docs` 查 `tihu_agent/kb/` 手册。

## 禁止
- 不重复预扫已覆盖的路径；单一未证实猜想连试 ≤2 步；多面复杂题不在此阶段跑长爆破（留给 Reasoner 并发）；步数用完一行中文总结收尾。
