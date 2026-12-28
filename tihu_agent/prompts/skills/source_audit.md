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
- **①触发/前置**：源码/.env 出现密钥、Token、DB 口令或 SSH key；明文与哈希并存时先验证明文，仍有未测源码凭据时不跑通用字典。
- **②真实依赖与攻击链**：`code_inspect` 挖值→Broker `cred://`→真实认证→`update_blackboard(entry_type="fact")` 留证→可选 `pivot_edge`→`stageN.py`；JWT 用已装 pyjwt，SSH 用 paramiko。
- **③执行步骤**：`code_inspect(action="search",path="<SRC_DIR>",pattern="password|secret|jwt|PRIVATE KEY",max_results=30)`；传 `cred_ref="cred://<id>"` 与真实 `cred_purpose`，禁止复制明文。`http_client` 是唯一自动生成 verified Capability 的公共工具，须 `auth_oracle` 命中受保护响应并通过无凭据对照；`bash_exec/python_exec` 仅负责 `cred_ref` 注入与脱敏，不自动生成 verified Capability，省略 `auth_oracle`。
- **④参数化PoC**：脚本 `save_name="stage1_<role>.py"`，解析 `--target <TARGET>`；文件头写 `@stage/@role/@requires/@produces/@last_verified_gen`，`requires` 可指脚本名或 produces token。
- **⑤Oracle**：接口返回非公开 JSON 或 SSH `id` 出 `uid=`；后者供模型判断真实认证，不会被 Bash 自动转成 Capability。真实 SSH/FTP/DB 认证成功后，用 `update_blackboard(entry_type="fact", content=..., detail=..., evidence_refs=["<当前代真实引用>"])` 留证。PivotEdge 必填 `content`，可传 `evidence_refs/from_role/to_role/service/cred_id/oracle/priority`；`pivot_edge` 只登记横向关系，状态服从真实黑板校验，调用本身不生成 verified Capability 或 verified PivotEdge。
- **⑥假阳性排除**：200 登录页/SPA、无关命令零退出均非认证；自回显不算 Oracle。静态凭据可 `cross_gen_static` 保存，但当前代必须重认证。
- **⑦止损**：同凭据同服务连败 2 次即停；`cred_ref_unauthorized/expired/not_found` fail-closed；`dag_valid=false` 禁止宣称可重放。
- **⑧回退与恢复**：先重绑角色并跑幂等 `pivot.sh`，再按 DAG 执行必要阶段；已接受 FlagSlot 不重复利用，旧 gen IP 标 stale，不生成复制旧地址的 genN 脚本。
