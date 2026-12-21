# Binary & Reverse Skill Checklist（二进制/逆向/PWN 路由卡）

【触发器】ELF/PE/Mach-O/固件或本地程序/远程服务。

**路由口诀**：`binary_inspect overview/checksec` 定保护选路 → **首选静态入口：`decompile_func`（r2ghidra 伪代码）反编译先行，`disasm_func` 切片殿后，严禁 objdump 硬啃**；`function_name` 只传纯函数名或十六进制地址（如 `main`、`0x401122`）→ `strings`/`nm` 辅助定位 → `python_exec`（pwntools/z3-solver）复现算法或约束求解 → 本地跑真二进制验证 → exploit `save_name` 后打远程。

**Go/无符号/Stripped 分诊**（详见手册 binary_crypto「Go ELF」节）：`strings | grep go.buildinfo`、`readelf -S | grep -E 'gopclntab|gosymtab'`、`.gopclntab`+`.go.buildinfo` 即 Go ELF → Golang 函数按 `main.*` 命名规则重建（`disasm_func function_name=list` 列表筛 `main.` 前缀；`main.main` 常不止一个，按地址反编译），逻辑多藏在 goroutine/defer 中。Stripped C 二进制：从 `main` 地址起步沿调用图标注（rename 对照伪代码语义），`strings` 里的 `%s`/提示语定位关键分支。

**诱饵假循环甄别**（自定义 VM/加解密常见陷阱）：反编译出死循环但**状态变量从不更新**、循环内只有常数返回/对输入不敏感 → 是诱饵；真校验循环必有输入依赖（数组下标随 i 推进、比较结果影响跳转）。先小输入 `python_exec` 跑动态对照（strace/输出差异），再回静态精读真分支。

**迷你/干扰 VM 纪律（F2-05 教训）**：迷你/干扰 VM 先用 2~3 组具体样本输入跑真实二进制观察「输入→输出」差异，定位真校验后再做字节级/约束级（z3）求解；**禁止盲爆字节/穷举 key 或全篇只啃 objdump 代替反编译**。

**多级反编译+动态配合**：伪代码看不懂的结构（自定义解释器/状态机）→ `gdb`/`strace` 动态观察单步循环（opcode→handler 分发表），把 handler 逐个 `decompile_func` 建语义表后回填伪代码；每轮只固化 1~2 个函数语义，`fact` 记录后 `run_subagent` 外包批量标注。

**多维绕过假设切换与验证闭环（F2 二进制通用）**：诱饵/反调试/加壳判断只作假设不当作事实——候选假设（校验在别处/常量参与运算/函数序言反调试/异或表）逐个单维切换验证，用 `python_exec` 跑最小输入对照真分支输出，假设连败 2 次即 `rule_out` 换维，不为单一假设硬啃反汇编；每个已证结论落 `fact` 防重复推翻。

**铁律：单个函数未找到/反编译某地址报"not found" ≠ 工具损坏，禁止拉黑 `binary_inspect`**——函数名换成 `disasm_func function_name=list` 列出的真实符号或十六进制地址重试；r2 缺失才降级 strings→nm→objdump 切片，切换工具前先换参重试 2 次。

**止损**：同校验 2 步无进展换入口；大段反汇编外包 `run_subagent`。

**按需查手册**：每道题最多精准查 1~2 次，严禁每步盲目 `search_docs`；发现具体组件版本号 → `search_docs(query="...", mode="advisory")`，异常报错/未知文件或加密特征 → `search_docs(query="...", mode="technique")`，常用语法/提权手法 → `mode="payload"`（如 `search_docs(query="binary_crypto Go ELF pclntab 诱饵假循环")`）。
