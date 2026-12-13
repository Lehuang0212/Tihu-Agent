# Binary & Reverse Skill Checklist（二进制/逆向/PWN 实战清单）

工具箱：`binary_inspect`（静态）、`bash_exec`（运行/gdb/strace/ltrace 批处理）、`python_exec`（pwntools/z3-solver/pycryptodome，脚本 `save_name`）。

## Step 1 三检（binary_inspect overview）
- `overview` 看类型/架构/checksec（NX/PIE/Canary/RELRO）决定路线：
  Canary → 先泄漏；PIE → 先泄漏基址；部分 RELRO → GOT 覆写；全 RELRO → `__malloc_hook`/FSOP/ROP。
- 脚本（py/jar）/固件 → 转解包/源码流程。

## Step 2 静态情报
- `strings` 加 `filter_pattern`：`flag|win|puts|system|/bin/sh|password|correct|usage|error|key|secret`。
- `nm` 找符号；`readelf` 看节（.rodata/.plt/.got）；`objdump` 反汇编，用 `extra_args`（`--start-address/--stop-address`）切片，或对 `full_log_path` 用 `code_inspect read_lines` 精读。

## Step 3 逆向求解
- 定位校验函数（cmp/strcmp/xor 循环），`python_exec` 复现算法：
  - XOR/rot → 从 .rodata 常数推密钥；
  - 逐段比较 → 逐段还原期望值；
  - **约束式校验 → z3-solver**：把校验逻辑写成 SMT 约束直接求解输入。
- 候选输入必须**跑真实二进制验证**（`bash_exec` 管道/argv 输入），打印成功才提交。

## Step 4 PWN（python_exec + pwntools）
- 先本地：`bash_exec` 运行，`gdb -batch` 断点看寄存器/内存、`strace` 看系统调用。
- 偏移用 cyclic；泄漏：fmt-string（`%n$p` 链）拿 canary/基址；gadget 用 objdump 输出 grep（`pop rdi`/`ret`/`syscall`）；按 RELRO 选 ret2libc/GOT 覆写；堆题再考虑 tcache poisoning。
- exploit 存 `save_name`：本地打通 → 换远程 host/port 参数 → 收 Flag → `submit_flag`。

## Step 5 记账与外判
- 常数/地址/算法结论记 `fact`（带证据）；失败路线 `rule_out`（如 "main 无 fmt-string 漏洞"）。
- 大段反汇编/单函数深析外包 `run_subagent`（含 binary_inspect + python_exec + code_inspect）。
