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

## 密码类题型速查（crypto quick reference rsa aes hash extension prng lcg）
常见题型：对称加密已知明文推密钥（AES/XOR 复用）、RSA 小 e/共模/p 与 q 相邻（`pycryptodome` + `z3` 求解）、哈希长度扩展、PRNG 种子可预测（恢复种子重放）、编码嵌套（base64/hex/rot 多层解包）。代数/数论求解**已装 `sympy`**：`python_exec` `from sympy import symbols, solve; from sympy.ntheory.residue_ntheory import discrete_log; x=symbols('x'); solve(eq_list, [x,...])` 解方程组/LCG 恢复种子/求逆元（`sympy.mod_inverse(a, n)`），小模数离散对数用 `discrete_log(<n>, <a>, <g>)`；判定：solve 返回整数解即候选密钥/种子，代入原式验证后再 `submit_flag`。一律 `python_exec` 脚本化并 `save_name` 复用；验证输出格式符合 Flag 规律后再 `submit_flag`。

## Tsecbench v1 高频 Crypto 算法快速识别与脚本模板索引（crypto identification RSA AES LCG z3）
按「识别信号 → 最小脚本入口（`python_exec`，`save_name` 存模板）」索引；通用脚手架见「密码类题型速查」「算法逆向与 z3 约束求解」节，不重复展开。RSA：① e=3 且明文低熵 → 直接开立方（**未装 gmpy2/yafu，无外网 factordb，禁止调用**，用标准库整数开 k 次方 helper）；② 共模（同 N 不同 e、gcd(e1,e2)=1）→ 扩展欧几里得合并指数；③ d 过小（e 大、N 与 e 差悬殊）→ Wiener 连分数逼近；④ 分解：pycryptodome 读 N 后——`math.isqrt` 小因子/费马法（p、q 相邻素数）试探 + Pollard p−1（B1 从 1e4 起步翻倍）+ z3 建 `p*q==N` 约束求解小参数量场景。开立方可执行脚本（`python_exec`，`save_name` 复用）：

```python
# <N_MODULUS>/<CIPHERTEXT_INT> 为占位符，从题面/密文文件代入
import math
def iroot(n, k):  # 纯 Python 整数开 k 次方（二分，标准库）
    lo, hi = 0, 1 << ((n.bit_length() // k) + 2)
    while lo < hi:
        mid = (lo + hi) // 2
        if mid ** k < n: lo = mid + 1
        else: hi = mid
    return lo
N, C = <N_MODULUS>, <CIPHERTEXT_INT>
for k in range(N.bit_length() // 3 + 2):  # e=3 无填充：枚举 k·N 模数修正
    m = iroot(C + k * N, 3)
    if m ** 3 == C + k * N: print("m =", m, m.to_bytes((m.bit_length() + 7) // 8, "big"))  # 奇数位十六进制用 to_bytes 不会抛 ValueError，勿用 bytes.fromhex(hex(m)[2:])
```

oracle：解出的 m 转 bytes 出可读明文/Flag 格式即命中并 `submit_flag` 前本地校验格式；k 全枚举无整立方根且无填充 → `rule_out` 开立方路线转共模/Wiener/分解。**位数上限：N≤2048 bit 且结构特殊才本地分解；随机 2048+ bit 一律弃分解路线转参数缺陷**，超限即 `rule_out`。AES：ECB 且明文可控行首 → 字节逐位爆破（每轮补 15 字节对齐比较密文前缀）；CBC 可控 IV/前块 → Bit-Flipping 翻转目标位；有 Padding 报错区分（padding error vs MAC error）→ Padding Oracle（256 候选/字节，本地无延迟可直接全跑）。PRNG/LCG：输出截断低位、状态可线性反推 → 用连续 3+ 输出列方程组直接上 `z3-solver` 求 a/c/m/种子（未知模数时列模数方程一并求）；Python `random` 用 MT19937 状态还原（624 个 32 位输出后 `random.setstate` 重放）。判定条件：输出间存在线性关系选 LCG+z3，纯随机无关联 → 回退逆向二进制找种子来源。

## Go ELF/无符号 Stripped 分诊与函数名重建（go buildinfo gopclntab stripped recover function names）
分诊信号：`binary_inspect action=strings` grep `go.buildinfo|golang`；`readelf -S` 见 `.gopclntab`/`.go.buildinfo`/`.gosymtab` 即 Go 编译（通常无符号但 pclntab 内嵌函数名）。重建流程：① `disasm_func function_name=list`（afl）列全部函数——r2 从 pclntab 恢复出 `main.main`、`main.check` 等 Go 命名，直接按名 `decompile_func`；② 列表里 `main.*` 多个候选时优先小参数量、被 `main.main` 直接调用的；③ runtime 函数（`runtime.*`）全部跳过；④ 完全 stripped 无 pclntab → 从 entrypoint 向下沿 call 标注，`strings` 的提示语（"correct"/"wrong"/format 串）定位关键分支再反编译。Go 特征注意：字符串比较常走 `runtime.memequal`，加密在 `crypto/*` 标准库（函数名即线索），defer/goroutine 把逻辑拖后——伪代码缺逻辑时 `disasm_func` 看末尾 defer 块。

## 自定义 VM/加解密与诱饵假循环甄别（custom VM interpreter decoy fake loop dead loop no state update）
识别特征（反编译后）：① **假循环**：`for(;;)` 内无任何状态变量更新、无输入依赖（下标不推进/比较结果不影响跳转）、出口只有常数 return → 诱饵，直接 `rule_out` 不深挖；真校验循环必有 `buf[i]` 类输入索引或 `cmp` 影响分支。② 自定义 VM/解释器：main 里读 opcode 数组+switch/jump-table 分发 → 逐 handler `decompile_func` 建语义表（记 `fact`），再手推程序字节码含义；③ 加密自实现：常见 S盒/XOR 表/常量 magic（`0x67452301` 等）`strings` 先比对标准算法（MD5/AES/TEA），对得上直接套标准解，不必逆向实现。动态配合：`gdb -batch -ex 'b *addr' -ex run -ex 'x/32bx $rdi'` 观察输入缓冲逐字节变换，确认每轮状态是否更新——**先动态证伪假循环，再静态精读真分支，顺序不可颠倒**。**多维绕过假设切换与验证闭环（F2 二进制通用）**：反调试/反字符串/诱饵判断只作假设不当事实——候选假设单维切换（改输入长度/时序/环境变量/ptrace 探测位/加解密常量参与运算）逐个验证，最小输入对照输出差异定位真校验；假设连败 2 次 `rule_out` 换维；诱饵甄别结论与新假设都落 `fact`，留复现脚本供验证闭环重放。**Java/JAR 类靶备选**（javap/jdk 缺失、jawa/javatools 不可用时）：`python_exec` `zipfile` 解包 JAR/class + `struct` 解析常量池（CP_UTF8 字符串/字段/方法名摘要）定位主类与可疑调用（javatools/CFR/procyon 未实装不得引用，卡 ModuleNotFoundError 即换此路径不重试 pip）。多级反编译策略：每轮只固化 1~2 个函数语义入黑板，大段标注外包 `run_subagent`。**迷你/干扰 VM 求解顺序（F2-05 教训）**：自定义 VM、迷你解释器或干扰 VM 一律先做**样本观察**——用 2~3 组最小具体输入（短串/边界串）跑真实二进制，记录「输入→输出」差异定位真校验与编码轮数，再决定字节级还原还是 z3 约束求解（`python_exec` 逐 opcode 建语义表 + `Solver()` 断言）。**明令：禁止不经样本观察就盲爆字节/穷举 key，也禁止全篇只啃 objdump 汇编代替反编译**——两者都是已实证的高失分模式；先 `decompile_func`（r2ghidra）读懂分发逻辑，伪代码+样本输出对不上才降级 `disasm_func` 切片。铁律：`decompile_func` 单个函数查不到 ≠ 工具损坏，禁止拉黑 `binary_inspect`，换 `disasm_func function_name=list` 列出的符号/十六进制地址重试。

## 栈溢出与格式化字符串速查（ret2libc format string heap basics pwntools tcache）
三件套检查顺序承接 checksec 选路，全部 `python_exec` + pwntools（`save_name` 复用）。**Ret2libc**：cyclic 定偏移后 ROP 泄 libc——`p64(pop_rdi)+p64(elf.got['puts'])+p64(elf.plt['puts'])+p64(main)` 收 puts 真实地址 → 按已知 libc 文件算 `base=leak-lib.symbols['puts']`，无 libc 文件先 `binary_inspect strings` 找 `GNU C Library` 版本字符串再匹配常见偏移；二次 payload `system("/bin/sh")`（`binsh=next(lib.search(b'/bin/sh'))`）。**格式化字符串**：先 `%n$p` 连环测（6 起逐个试）定位第几个格式化参数指向栈——泄漏 canary（偏移固定如 `%13$p`）、libc（`%15$p` 级别找 `libc_start_main+xx` 低字节）、PIE 基址；任意写用 `%hn`/`%n` 按 p32(addr)+padding 计数式写 GOT，pwntools `fmtstr_payload(off,{got_puts:plt_system})` 一次成型（32/64 位注意 `off` 参数）。**堆基础**：tcache poisoning——UAF/double free 后 `free` 两次同 chunk，改 tcache fd 指向 `__malloc_hook`/GOT/stack，连续两次 `malloc` 第二次拿任意写；先确认 tcache 后 2.26 版本走 fastbin/unsorted（leak unsorted main_arena 定 libc）。验证顺序：本地 `process()` 稳定复现 → 再换 `remote(host,port)`；同一路线连续 2 次崩栈即 `rule_out` 换选路。


## 分层摘要助手与保护确认（build_layered_binary_summary checksec）
- **①触发/前置**：新 ELF 摸底；内部 `build_layered_binary_summary` 非 action，防自省禁 import 项目包；`filter_pattern` 是子串。
- **②真实依赖与攻击链**：`binary_inspect`+stdlib/`binutils`；文件→保护→函数/字符串 L1~L4→`decompile_func`→动态验证。
- **③执行步骤**：先 `overview`；`python_exec timeout_sec=30` 跑④，`cs` 粘贴 overview 保护文本，函数/串各≤32。
- **④参数化PoC**：
```python
import subprocess
def run(c): return subprocess.check_output(c,text=True,timeout=5).splitlines()
p="<TARGET>"; cs="<CHECKSEC_FROM_OVERVIEW>"
nm=[x.split()[-1] for x in run(["nm",p]) if x.split()]
kf=[f for f in nm if any(k in f for k in ("main","check","auth"))][:16]
sh=[s for s in run(["strings",p]) if "flag" in s or "usage" in s][:16]
L=["[L1: File]","ELF","[L2: Checksec]",cs,"[L3: Key Functions]",*kf,"[L4: String Hits]",*sh]
r="\n".join(L); m=2000; truncated=len(r)>m
if truncated: r=r[:m-16].rstrip()+"\n... [TRUNCATED]"
print(r,"char_count=",len(r))  # 与 helper 同层语义，自包含执行
```
- **⑤Oracle**：`char_count<=m`，L2 保护明确且 L3 有候选函数。
- **⑥假阳性排除**：L4 静态串非可达；`nm` 空用 `disasm_func function_name="list"`。
- **⑦止损**：2 步无候选转 `strace -f -o /tmp/t.log <TARGET>`。
- **⑧回退与恢复**：无 nm 用 `readelf -Ws`；截断先精简列表，保护缺失回 `overview`。

## 导入表与交叉引用按需反编译（r2pipe flags N axt imports xref）
- **①触发/前置**：从导入函数反查调用者且不全量 dump；已装 `r2`/`r2pipe`/r2ghidra。
- **②真实依赖与攻击链**：导入符号 → `axt` 反查 → 去重 → `decompile_func` 伪代码 → 判输入可控。
- **③执行步骤**：`python_exec`（`timeout_sec=60`）跑④后，对地址逐个 `binary_inspect(action="decompile_func", binary_path="<TARGET>", function_name="<ADDR>")`（每轮≤4 个）。**`flags=["-N"]` 禁额外 `-q`**（自注入 `-q0`，变 `-qq` 即退出）。
- **④参数化PoC**（`python_exec`）：
```python
import r2pipe,re
r=r2pipe.open("<TARGET>",flags=["-N"])
out=[]
try:
    r.cmd("e anal.timeout=15"); r.cmd("aa")
    for s in ("system","strcpy","popen"):
        out += [(s,a) for a in dict.fromkeys(re.findall(r"0x[0-9a-fA-F]+",r.cmd("axt @ sym.imp."+s)))]
finally:
    r.quit()
print(out[:12])
```
- **⑤Oracle**：`decompile_func` 返 `[status=decompiled_ok]` 且伪代码证实 `read`/`argv` 输入流入 Sink 实参 → 带原文 `detail` 记 `fact`。
- **⑥假阳性排除**：`axt` 空或因间接调用 → 查 PLT 地址再 `axt @ 0x<plt>`；`function_not_found` 非插件坏，`plugin_unavailable` 已回退 pdf。
- **⑦止损**：`e anal.timeout=15`；Go 大二进制 `aa` 超时 1 次即改走 `binary_inspect` 缓存路径。
- **⑧回退与恢复**：r2pipe 异常交回 `binary_inspect` CLI 回退；脚本 `save_name` 参数化 host/port。

## C 源码局部切片与动态验证（extract_source_to_sink_slices C patterns）
- **①触发/前置**：有 C 源码 `<SRC_FILE>`；内部 helper 非 action，防自省禁 import 项目包。
- **②真实依赖与攻击链**：stdlib `re`；单文件→行窗去重→`read_lines`→真二进制 PoC。
- **③执行步骤**：跑④；source 补 `getenv`/`argv[`，sink 优先、去重、上限 6。
- **④参数化PoC**：
```python
import re
def X(s,S,K,c=3,m=6):
 L=s.splitlines(); M=[]
 for i,x in enumerate(L):
  k="sink" if any(re.search(p,x,re.I)for p in K)else"source"if any(re.search(p,x,re.I)for p in S)else""
  if k:M.append((i,k))
 O=[]; U=[]
 for i,k in sorted(M,key=lambda z:(z[1]!="sink",z[0])):
  a=max(0,i-c); b=min(len(L),i+c+1)
  if any(a<y and b>x for x,y in U):continue
  U.append((a,b)); O.append((a,k,i+1,"\n".join(f"{n+1}: {L[n]}"for n in range(a,b))))
  if len(O)>=m:break
 return[(k,l,f)for a,k,l,f in sorted(O)]
src=open("<SRC_FILE>",errors="replace").read()
ss=[r"\b(getenv|fgets|scanf|read|recv)\s*\(",r"argv\s*\["]
sk=[r"\b(strcpy|sprintf|memcpy|system|popen)\s*\("]
for k,l,f in X(src,ss,sk):print(k,l,f)
```
- **⑤Oracle**：输入到 Sink 实参且 PoC 得 `returncode<0`（如 `-11`）或越权输出。
- **⑥假阳性排除**：`format(`/定长 `memcpy` 易误报，须核长度表达式与上界。
- **⑦止损**：精读≤6 窗、每窗≤2 变体；3 窗不可控即 `rule_out`。
- **⑧回退与恢复**：PHP/JS 换 patterns；无源码回 `decompile_func`。

## 动态 PoV 硬验证与崩溃最小化（dynamic PoV SIGSEGV oracle crash minimization）
- **①触发/前置**：候选输入或疑有溢出需 PoV 硬验证；已装 `pwntools`/`gdb`/`strace`（`PWNLIB_NOTERM=1` 已配）。
- **②真实依赖与攻击链**：长度梯度 → 本地 `subprocess` 记退出码 → 二分最小崩溃长度 → `gdb -batch` 看寄存器 → 远程 `<TARGET>` 验证。
- **③执行步骤**：`python_exec`（`timeout_sec=30`）跑④；远程 `context.log_level="error"`、`timeout=5` 并对齐 `send`/`sendline` 协议。
- **④参数化PoC**（`python_exec` code）：
```python
import subprocess
def run_local(buf):
    try:
        p=subprocess.run(["<TARGET>"],input=buf+b"\n",capture_output=True,timeout=3)
        return p.returncode,p.stdout[-200:]
    except subprocess.TimeoutExpired: return "TIMEOUT",b""
for n in (64,256,1024,4096):
    rc,out=run_local(b"A"*n); print(n,rc,out)
    if isinstance(rc,int) and rc<0: break
```
- **⑤Oracle**：本地 `returncode<0`（信号死亡而非退出码 1）或出预期标记；pwntools `remote("<TARGET>",<PORT>)` 收同 oracle 后落 verified `fact` 再 `submit_flag`。
- **⑥假阳性排除**：`TIMEOUT` 只是挂起等输入非崩溃；本地崩远程不崩多为 libc/PIE 差异 → 先核远端偏移，禁盲目加长洪泛。
- **⑦止损**：4 档长度均无差异即换 Sink；远程同 payload 连错 2 次暂停重发转静态复核。
- **⑧回退与恢复**：崩而不可控用 `gdb -batch -ex run -ex "info registers rip rsp" --args <TARGET>` 查 RIP 可控性；PoC `save_name` 落盘并参数化 host/port。
