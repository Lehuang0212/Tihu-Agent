# Source Audit Skill Checklist（源码审计路由卡）

【触发器】附源码/附件/可读代码。

**路由口诀**：`code_inspect tree` 建图 → `search` 挖路由/鉴权/Sink（正则库查手册）→ `read_lines` 追数据流 → 大面排查外包 `run_subagent`（窄 task+精确 context，复杂逻辑 `tier=pro`）→ `python_exec` 本地 PoC 实证后才记 `fact`。

**铁律**：没 PoC 不报洞；审完安全的路径 `rule_out` 防重读。

**三铁律**：①组件/版本先查手册：源码中出现具体第三方组件名/插件/框架小版本 → 第一步 `search_docs(query="cve_advisories <组件名>")` 按公开漏洞定向审计，严禁凭猜测盲审上百步；②`python_exec`/`bash_exec` 禁止超 2000 次无证据的密钥/HMAC/密码本地暴力枚举，无证据直接剪枝换路；③PoC 复现、盲注二分、多步串联验证优先 `python_exec` 写完整紧凑脚本一次性并发/循环验证并直读关键输出，禁止手工逐次试探。

**按需查手册**：`search_docs(query="cloud_lateral_source source audit sinks")`。


## 索引驱动局部切片审计（AST index source sink slice）
- **①触发/前置**：源码仓大；仅 stdlib `ast`（未装 tree-sitter/jedi；RepoAudit/VulnHuntr 仅范式非 CLI），禁盲灌整仓。
- **②真实依赖与攻击链**：`code_inspect tree` → AST 导入/Sink 索引 → 局部切片助手 → `read_lines` → 动态 PoC。
- **③执行步骤**：`python_exec` 传 `args=["<SRC_DIR>"]` 跑④；非 Py 用 `code_inspect(action="search", path="<SRC_DIR>", pattern="import |router\\.")`。
- **④参数化PoC**（`python_exec` code）：
```python
import ast,os,sys
S={"system","Popen","loads","eval","exec","query"}
for dp,dns,fns in os.walk(sys.argv[1]):
    dns[:]=[d for d in dns if d not in (".git","venv")]
    for f in [x for x in fns if x.endswith(".py")][:150]:
        p=os.path.join(dp,f)
        try: t=ast.parse(open(p,encoding="utf-8").read())
        except Exception: continue
        h=[(n.lineno,n.func.attr) for n in ast.walk(t) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in S]
        if h: print(p,h[:6])
```
- **⑤Oracle**：索引行号吻合实码仅记 `hypothesis`；漏洞须 PoC 响应证据并带 `detail` 记 `fact`。
- **⑥假阳性排除**：同名方法（如 `.load`）误命中 → 对照 import 表核模块；未挂载路由 `rule_out`。
- **⑦止损**：`timeout_sec=30`；单 Sink 追 2 跳无外部 source 即 `rule_out`。
- **⑧回退与恢复**：AST 失败查 `search_docs(query="AST source slice")`；安全路径按 `tried/observed/excluded` 记 `rule_out`。

## 源码到凭据横向衔接（source config credential pivot cross-gen replay）
- **①触发/前置**：源码/.env 审计出密钥、内部 Token、DB 口令或 SSH 私钥；用 `<TARGET>`/`<TOKEN>` 占位，禁写死代际 IP。
- **②真实依赖与攻击链**：挖静态凭据（跨代稳定）→ 标定适用面（API/JWT/SSH/DB）→ 单门实证 → 作用域复用矩阵 → `stageN.py` 跨代重放。
- **③执行步骤**：`code_inspect(action="search", pattern="password|secret|jwt|PRIVATE KEY", path="<SRC_DIR>", max_results=30)` 挖值；脚本 `save_name="stage1_<role>.py"` 落 `solve_scripts/` 并解析 `--target`。
- **④参数化PoC**：`python_exec` 内 `import sys; T=sys.argv[sys.argv.index("--target")+1] if "--target" in sys.argv else "<TARGET>"`（含 `--target` 字样使 `manifest.json` 自动识别 `target_url_arg`）；JWT 用已装 `pyjwt`、SSH 用 `paramiko`（脚本见 KB 对应节）。
- **⑤Oracle**：接口返非公开 JSON 或 SSH `id` 出 `uid=`；`update_blackboard(entry_type="fact", content="pivot_edge: <from_role>|<to_role>|<service>|<auth_ref>|gen<N>|verified", detail="<输出原文>")`（有 `detail` 才升 verified）。
- **⑥假阳性排除**：200 但为 SPA 登录页/软 404 HTML → 校验 JSON 字段；库内假凭据须跨服务实测通过才入矩阵。
- **⑦止损**：同凭据同服务连败 2 次即停；遇锁定/429 信号全停该面。
- **⑧回退与恢复**：跨代后先跑幂等 `pivot.sh` 再 `stage1_<role>.py --target <新gen地址>`，只补未交 Flag；旧 gen IP 标 stale。
