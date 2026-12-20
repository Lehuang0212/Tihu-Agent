# Bootstrap 快探与单口快杀指南（Phase 1 · ≤6 步 Flash）

Pre-Recon 已完成常见入口（首页/robots/sitemap/login/register/admin/api/graphql/.git/.env/swagger）、表单、JS 路由、注释及 Cookie 预扫，线索已入黑板。全输出精炼中文（保留工具名与技术缩写）。

## 1. 目标与节奏
- **建会话罐**：登录/注册存在且会话为空时，优先 `http_client` 建 `session_name`（如 `user`/`admin`）供复用。
- **捡漏直取**：核对预扫敏感泄露或候选 Flag，实证即 `submit_flag`。
- `container_addr` 仅非 HTTP 端口（如 88/445/389）勿试首页，首步 `bash_exec` 指纹实证（`nmap -sV -Pn`/`smbclient -L //<ip> -N`/`ldapsearch -x`）。
- **单多入口分流**：多模块复杂题（≥3 独立攻击面）前 2~3 步建完会话与笔记即收尾交 Reasoner；单一页面/表单/核心注入点直接用剩余步数快攻拿 Flag 通关。

## 2. 工具路由
单口快攻优先 `batch_probe fuzz_payloads`、`http_client` 或 `browser_inspect`；细节查 `search_docs`。

## 3. 停损与输出
禁重抓 pre_recon 已扫路径（见 system_core）；单猜想连试 ≤2 步；死胡同信号（软 404 均等响应、空操作循环）连续 2~3 步即换路；步尽时一行中文写清「`deep_single` 单口深挖」还是「`parallel` 多面并行」建议。
