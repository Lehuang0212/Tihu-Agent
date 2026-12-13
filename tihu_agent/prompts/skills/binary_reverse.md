# Binary & Reverse Skill Checklist（二进制/逆向/PWN 触发器 + Top 6 检查清单）

**触发器**：题目给 ELF/PE/Mach-O/固件或要求攻破本地程序/远程服务。优先工具：`binary_inspect`（静态）、`bash_exec`（运行/gdb/strace/ltrace）、`python_exec`（pwntools/z3-solver/pycryptodome）、`code_inspect`（精读反汇编日志）、`search_docs`。

**Top 6 高命中检查清单**
1. **三检定路**：`binary_inspect action=overview` 看架构与 checksec（NX/PIE/Canary/RELRO）——Canary→先泄漏；PIE→先泄漏基址；部分 RELRO→GOT 覆写；全 RELRO→`__malloc_hook`/FSOP/ROP。脚本/固件 → 转解包/源码流程。
2. **静态情报**：`strings` 加 `filter_pattern`（`flag|win|puts|system|/bin/sh|password|correct|usage|error|key|secret`）；`nm` 找符号；`readelf` 看节；`objdump` 用 `extra_args`（`--start-address/--stop-address`）切片，长输出对 `full_log_path` 用 `code_inspect read_lines` 精读。
3. **逆向求解**：定位校验函数（cmp/strcmp/xor 循环）后 `python_exec` 复现：XOR/rot 从 .rodata 常数推密钥；逐段比较还原期望值；**约束式校验直接 z3-solver 建模求解**。候选输入必须跑真实二进制验证（`bash_exec` 管道/argv），打印成功才算数。
4. **PWN 脚本化**：`python_exec`+pwntools（`context.log_level='error'` + 短 timeout）先打本地：cyclic 定偏移、fmt-string（`%n$p`）泄漏 canary/基址、objdump 输出 grep gadget（`pop rdi`/`ret`/`syscall`）、按 RELRO 选 ret2libc/GOT 覆写；堆题再上 tcache poisoning；gdb 批处理断点看寄存器、strace 看系统调用。
5. **本地→远程闭环**：exploit 存 `save_name`，本地稳定出 shell/`/flag` 后再换远程 host/port 参数；Flag 只在真实输出里出现才 `submit_flag`。
6. **记账与止损**：常数/地址/算法结论记 `fact`（带 `detail`）；失败路线 `rule_out`（如 "main 无 fmt-string 漏洞"）；单函数深析外包 `run_subagent`；同方向 2 步无增益即换路。

**按需查手册**：`search_docs(query="binary_crypto ...")` 拉 gdb/pwntools/z3 标准路线与静态→动态切换阈值。
