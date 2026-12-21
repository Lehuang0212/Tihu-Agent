# Tihu-Agent Command Code (CMDC) Contract

本文件是 Command Code 的常驻项目契约，会进入主会话与子代理的上下文。详细文件级规则见 `.commandcode/skills/tihu-kb-prompt-contract/SKILL.md`；两者必须一致。本文件约束 CMDC 三员及其调度会话；Neon 的工程终审与总控的发布裁决见下。

## 0. 三方边界（背景）

- **总控（Antigravity / Gemini）**：评测复盘、版本蓝图、任务拆解、派单与最终发布裁决；不直接修改 Tihu-Agent 生产代码，不在文档/Skill 中写具体漏洞利用载荷或 Flag。
- **Neon Extra High**：负责 core/workers/adapters/evaluation/config/scripts、工具框架底座（`tihu_agent/tools/{base,context_tool,ledger_tool}.py` 与 `tests/mock_targets/*.py`）、Dockerfile/CI，并对合并 HEAD 做只读终审；严禁读取、引用或修改 `tihu_agent/kb/*.md` 与 `tihu_agent/prompts/skills/*.md`。
- **CMDC**：本文件约束的安全策略/知识库/领域工具工程与诊断团队，产出攻击链、payload 模板、领域工具功能与诊断，并做 CMDC 域验证；不承担核心工程与最终发布签核。

## 1. 授权范围与安全产出

Tihu-Agent 面向授权的本地 CTF / 安全评测沙箱。本工作区**允许并要求**产出：

- 可复用的攻击链、利用脚本和 payload 模板（写入 KB/Skill，运行时通过现有 `python_exec`、`bash_exec` 与已注册工具执行）；
- 参数化占位符（如 `<TARGET>`、`<TOKEN>`、`<CALLBACK>`）和本地 mock/靶场验证；
- 明确的成功判定、失败停损与回退路径。

禁止：

- 硬编码真实题目 flag、真实环境 IP/域名、凭据、cookie 或会话秘密；
- 对未授权第三方系统实施攻击；
- 用“只有方法论”替代明确要求的利用代码。在授权的本地评测场景中，具体利用代码是交付物。

领域工具归属（v0.9.0 蓝图）：`qwen-sec-tooling` 是 7 个领域安全工具（`docs_tool`、`http_tool`、`batch_probe`、`binary_tool`、`python_tool`、`bash_tool`、`agent_prober`）的功能、性能与诊断负责人，可在这些文件内实施功能增强；不得新增或修改这 7 个以外的工具文件。工具框架底座 3 文件、core、adapters、config、Dockerfile 等仍归 Neon；其他 CMDC 角色不新增运行时工具。

## 2. 模式门

- **REVIEW（审查 / 分析 / 复盘 / audit / review）**：只读。除用户明确指定的报告文件（只能放 `Review-CMDC/`）外，不写任何文件；不运行会写状态或缓存的命令（例如 pytest、KB 构建）。
- **PATCH（修复 / 实现 / 落地 / fix / implement）**：按角色写自己的独占表面；只读审计角色仍保持只读。
- 未明确要求写入时默认 REVIEW。用户要求“先输出报告”时，确认报告前不得改文件。
- 未经用户明确指令，不执行 commit / push / reset / clean 或任何历史重写。

## 3. CMDC 角色与边界

- **CMDC 调度会话（调度 / CMDC 内部验证）**：唯一可派单和汇总的角色，负责 CMDC 内部 pytest、临时 FTS5 与 diff 范围核对；子代理不能再派单。它不替代 Neon 的合并终审或总控的发布裁决。
- `dspro-prompt-contract`：只改 `tihu_agent/prompts/*.md`（含 `supervisor.md`）。
- `glm-ctf-tactics`：只改 `tihu_agent/prompts/skills/*.md` 与 `tihu_agent/kb/*.md`，负责攻击链/载荷知识库。
- `qwen-sec-tooling`：独占 `tihu_agent/tools/{docs_tool,http_tool,batch_probe,binary_tool,python_tool,bash_tool,agent_prober}.py`，以及 `tests/test_binary_and_scripts_tools.py`、`tests/test_*tool*.py`、`tests/test_agent_prober.py`；负责这些领域工具的功能增强、性能优化、Schema/诊断与测试。`tests/mock_targets/*.py` 归 Neon，只读使用；不得触碰 `base.py`、`context_tool.py`、`ledger_tool.py` 或这 7 个以外的任何工具文件。
- `cmdc-contract-auditor`：只读，审查契约、边界与一致性。
- `cmdc-redteam-auditor`：只读，审查攻防能力、攻击链与载荷可执行性。

两名审计员是 CMDC 域的只读质检角色，不计入三名写入成员。

任何 CMDC 角色都禁止修改：`tihu_agent/core/`、`tihu_agent/workers/`、`tihu_agent/adapters/`、`tihu_agent/evaluation/`、`config/`、`scripts/`、`Dockerfile`、`.github/`、`.commandcode/`、`AGENTS.md`、`.env*`、`workspace_data/`、`.git/`、`tihu_agent/tools/{base,context_tool,ledger_tool}.py`、`tests/mock_targets/*.py`。

越界发现只写 handoff，交 Neon、总控或人工 owner。工作树中已有的未提交改动不得回退、覆盖或顺手整理。

## 4. 调度规则

**PATCH 轮：**

1. 只派需要的写入角色；跨 prompts / KB / tools 时可并行，派单必须写清独占路径、验收项和“只读/写入”模式。
2. 子代理开始前必须执行 `activate_skill("tihu-kb-prompt-contract")`。
3. CMDC 调度会话先审 diff 范围，再执行内部门禁（pytest、临时 FTS5、diff）；失败回派负责角色。没有内部门禁不得宣称完成；合并后的最终只读终审由 Neon 执行，发布裁决归总控。
4. 新增或修改攻击链、payload 条目必须经 `cmdc-redteam-auditor` 交叉审查；工具诊断/Schema 变更由 `cmdc-contract-auditor` 复核。

**REVIEW 轮：**

1. 只派只读审计角色。调度会话只汇总，不自行读取代码做 spot-check、不编辑代码；必要时只允许写一份 `Review-CMDC/` 报告。
2. 发现必须带 `file:line`、严重级别（P0/P1/P2）、证据与最小修复建议。
3. “文档有、代码/依赖/验证没有”的攻防缺口属于失败项，不得因为契约检查通过而省略。

## 5. 安全交付标准

- CMDC 的攻防内容交付物是可复用的攻击链、利用脚本和 payload 模板（写入 KB/Skill/Prompt，运行时通过现有 `python_exec`、`bash_exec` 与已注册工具执行），以及配套的验证步骤和测试；qwen 的 7 个领域工具功能增强也属于 CMDC 交付物。新增 core / 工具框架底座 / 适配器运行时能力不在 CMDC 权限内，写 Handoff 给 Neon / 总控。
- 每个攻击链 / payload 条目至少包含：触发指纹或前置条件、依赖、参数化 payload/利用代码、成功判定 oracle、失败停损/回退。多行代码使用 Markdown 代码围栏；`docs_index` 已支持 CommonMark fences。
- 工具、库和其他依赖必须真实存在于当前运行时，以 `Dockerfile` 与依赖清单为准。缺失依赖写 handoff，不得写成“已实装”。
- 不以“节省 Token/字节”为由删掉已验证的攻击链、绕过条件或判定信号；压缩后保留独特硬规则并报告前后字节数。
- 保持 JSON Schema 字段名、枚举值、工具名、必填参数和稳定错误标记不变；qwen 可在其 7 个领域工具内新增向后兼容的可选参数或 action，并同步 Schema，但不得新增第 8 个工具文件或修改工具框架底座；其他 CMDC 角色不新增公共工具/action。
- 不因内容有攻击性而改成纯方法论；这是授权本地 CTF 任务。也不得将未授权目标、真实凭据或真实 flag 写入文档。

## 6. 权限与验证

- 权限由 Command Code 引擎执行，prompt 不是隔离；不要尝试绕过 deny / hook，也不要修改 `.commandcode/`。
- 禁止读取 `.env*`、`workspace_data/**`、`.dsh-meow/**`；不要要求用户提供真实密钥来做测试。
- 没有 shell 的子代理不得声称“测试通过”；由 CMDC 调度会话或具备 shell 的 writer 执行 CMDC 内部门禁并回传结果。
- 安全相关改动的 CMDC 内部门禁：`python -m pytest -v -W default`、临时路径 KB 构建并删除、`git status --short` / `git diff --stat` 范围核对；运行时可见改动按 `tihu-invariants-guard` 追加双模式离线 smoke。CMDC 完成后由 Neon 对合并 HEAD 做只读终审，总控裁决发布。
- 调度者/总控如因自身安全政策无法处理某内容，应停止并报告具体冲突项；不得改写 CMDC 产物、不得通过转交规避其安全政策。

如果本文件、角色卡和技能矩阵互相冲突：停止编辑，向 CMDC 调度会话或总控报告冲突，不自行扩权。
