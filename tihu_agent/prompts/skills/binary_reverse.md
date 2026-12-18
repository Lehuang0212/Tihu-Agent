# Binary & Reverse Skill Checklist（二进制/逆向/PWN 路由卡）

【触发器】ELF/PE/Mach-O/固件或本地程序/远程服务。

**路由口诀**：`binary_inspect overview/checksec` 定保护选路 → **首选静态入口：`decompile_func`（r2ghidra 伪代码）反编译先行，`disasm_func` 切片殿后，严禁 objdump 硬啃**；`function_name` 只传纯函数名或十六进制地址（如 `main`、`0x401122`）→ `strings`/`nm` 辅助定位 → `python_exec`（pwntools/z3-solver）复现算法或约束求解 → 本地跑真二进制验证 → exploit `save_name` 后打远程。

**止损**：同校验 2 步无进展换入口；大段反汇编外包 `run_subagent`。

**按需查手册**：每道题最多精准查 1~2 次，严禁每步盲目 `search_docs`；发现具体组件版本号 → `search_docs(query="...", mode="advisory")`，异常报错/未知文件或加密特征 → `search_docs(query="...", mode="technique")`，常用语法/提权手法 → `mode="payload"`（如 `search_docs(query="binary_crypto ...")`）。
