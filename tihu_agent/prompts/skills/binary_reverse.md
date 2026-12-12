# Binary & Reverse Skill Checklist

You have an ELF/PE/Mach-O binary (or firmware/image). Static analysis first, scripted dynamic verification second, submit only proven flags.

## Step 1 — Triage (binary_inspect overview)
- Start with `binary_inspect action=overview` on the binary: file type, bits, architecture, plus checksec (NX/PIE/Canary/RELRO/ASLR hints). The protection profile decides your route:
  - Canary present -> leak it first in PWN. PIE -> leak base. Partial RELRO -> GOT overwrite. Full RELRO -> __malloc_hook / FSOP / ROP alternative.
- `binary_inspect action=file` for exact type; note if it is a script, archive, or firmware (then switch approach).

## Step 2 — Cheap Wins: strings & symbols
- `binary_inspect action=strings` with `filter_pattern` targeting: `flag|win|puts|system|/bin/sh|password|correct|usage|error|key|secret`.
- `binary_inspect action=nm` (or `extra_args=["-a"]`) for symbol tables — function names often reveal the check routine (`check`, `validate`, `verify`, `encrypt`, `decrypt`, `win`).
- `binary_inspect action=readelf` (headers/sections) to locate .rodata, .plt/.got, and interesting section addresses.

## Step 3 — Disassembly & Algorithm Recovery
- `binary_inspect action=objdump` (defaults to `-d -M intel`) to disassemble; use `extra_args=["-d","-M","intel","--start-address=...","--stop-address=..."]` for slices, or `extra_args=["-s","-j",".rodata"]` for data.
- Locate the validation routine (strcmp/xor/compare loops). Recover the algorithm: read constants from disassembly, reimplement in `python_exec`, then invert or brute-force:
  - XOR/rot ciphers -> derive key from .rodata constants.
  - Comparison chains -> extract expected values byte-by-byte.
  - Length checks and error strings pin down each stage.
- If output is truncated, use `code_inspect action=read_lines` on the returned `full_log_path` to read specific address ranges — do not re-dump the whole binary repeatedly.

## Step 4 — Dynamic Verification & PWN
- Run the binary locally first: `bash_exec` with crafted input (echo/printf piped in), observe exact behavior/crash/leak.
- For PWN: build the exploit in `python_exec` using `pwntools` if available (else plain `subprocess`/socket scripts):
  - Leak canary/base via format string or output overflow; compute offsets with cyclic patterns (`pwn.cyclic`).
  - ROP: hunt gadgets via `binary_inspect action=objdump` + `grep` in `python_exec` (`pop rdi; ret`, `syscall`, `ret`), or `ROPgadget` via `bash_exec` if installed.
  - one_gadget / ret2libc / GOT overwrite depending on RELRO; keep the final payload in a `save_name` script.
- Verify the exploit WORKS locally end-to-end (shell obtained / flag function called) before touching the remote or submitting.

## Step 5 — Remote & Flag
- Remote: same `python_exec` exploit with target host/port args; capture the flag; `submit_flag` it.
- If the binary is a reversing-only challenge, the flag is usually the recovered plaintext/key — verify by running the binary with it (it should print success) before submitting.

## Step 6 — Bookkeeping & Isolation
- Record constants, addresses, and algorithm findings as `fact`; failed routes (e.g. "no format string vulnerability in main") as `rule_out`.
- Delegate deep single-function analysis or huge disassembly review to `run_subagent` to protect your context.
