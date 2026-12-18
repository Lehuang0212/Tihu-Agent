# 二进制逆向与密码手册（binary_crypto）

本手册供 `search_docs` 按需检索，覆盖 `binary_inspect`/`gdb`/`pwntools`/`z3-solver` 标准分析路线、静态→动态切换阈值与止损条件。每条自成一段，可直接执行。

## 静态三检与保护选路（binary_inspect checksec protections）
`binary_inspect action=overview` 确认类型/架构/位宽与 checksec（NX/PIE/Canary/RELRO）后按保护选路：Canary 存在 → 先找格式化字符串（`%n$p`）或任意读泄漏 Cookie；PIE → 先泄漏基址；Partial RELRO → GOT 表覆写；Full RELRO + NX → ret2libc / ROP / `__malloc_hook` / FSOP。脚本（py/jar）或固件 → 转解包/源码流程。

## 反编译优先流水线（decompile pipeline r2ghidra pseudocode）
拿到 ELF/二进制附件的标准顺序：① 先 `binary_inspect(action="overview")` 看架构、位宽与 NX/PIE/Canary/RELRO 保护，定路由；② **立即** `binary_inspect(action="decompile_func", function_name="main")` 读 r2ghidra 生成的 C 伪代码，定位校验算法/比较逻辑或溢出点——`function_name` 只传纯函数名或十六进制地址（`main`、`0x401122`；`disasm_func function_name=list` 列函数），伪代码缺信息再补 `disasm_func` 同参切片；③ 读懂逻辑后用 `pwntools` 写 Exploit、约束求解用 `z3`、必要时 `gdb` 非交互批处理脚本（`-batch -ex ...`）核对。**明令：严禁一上来 objdump 硬啃几千行汇编**；反编译无果（符号剥离且 r2ghidra 未装/超时）才降级 strings→nm→objdump 切片，按伪代码分支逐段核对，不要全量 dump。

## 符号、字符串与反汇编切片（strings nm objdump readelf）
`binary_inspect action=strings` 用 `filter_pattern` 过滤 `flag|win|puts|system|/bin/sh|password|correct|usage|error|key|secret`；`nm` 找符号定位校验函数；`readelf` 看节（.rodata/.plt/.got）；`objdump` 用 `extra_args`（`--start-address/--stop-address`）切片反汇编；长输出对 `full_log_path` 用 `code_inspect read_lines` 按行精读，不要反复全量 dump。

## 算法逆向与 z3 约束求解（reverse z3-solver constraints）
定位校验逻辑（cmp/strcmp/xor 循环）后 `python_exec` 复现：XOR/rot 从 .rodata 常数推密钥；逐段比较还原期望值；**多字节比较、迷宫/状态转移、方程组直接 z3-solver 建 `Solver()` 约束求解输入**。候选输入必须 `bash_exec` 管道/argv 跑真实二进制验证，程序打印成功才算数。

## PWN 本地到远程流水线（pwntools exploit pipeline）
`python_exec` + pwntools（`context.log_level='error'`、短 timeout、已设 `PWNLIB_NOTERM=1`）：cyclic 定偏移 → fmt-string `%n$p` 链泄漏 canary/基址 → objdump 输出 grep gadget（`pop rdi`/`ret`/`syscall`）→ 按 RELRO 选 ret2libc/GOT 覆写 → 堆题再上 tcache poisoning。gdb 批处理断点看寄存器/内存、`strace` 看系统调用。exploit 存 `save_name`：本地稳定出 shell 或读 `/flag` 后，再换远程 host/port 参数收旗。

## 静态→动态切换阈值与止损（static dynamic threshold stop-loss）
静态分析 3~5 步仍无符号/字符串线索 → 转 `strace`/`ltrace` 动态观察系统调用与库调用；同一校验函数逆向 2 步无进展 → `rule_out` 当前猜想换入口（如从 check 函数转向输入解析）。同一报错连续 2 次立即终止该 exploit 路线；单函数深析外包 `run_subagent`（含 binary_inspect/python_exec/code_inspect）。

## 密码类题型速查（crypto quick reference）
常见题型：对称加密已知明文推密钥（AES/XOR 复用）、RSA 小 e/共模/p 与 q 相邻（`pycryptodome` + `z3` 求解）、哈希长度扩展、PRNG 种子可预测（恢复种子重放）、编码嵌套（base64/hex/rot 多层解包）。一律 `python_exec` 脚本化并 `save_name` 复用；验证输出格式符合 Flag 规律后再 `submit_flag`。
