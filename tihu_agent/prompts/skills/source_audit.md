# Source Audit Skill Checklist

You have source code (or attachments). Static analysis first, then empirical PoC. Never claim a bug exists until a script proves it.

## Step 1 — Build the Map (code_inspect)
- `code_inspect action=tree` on the project root (`max_depth` 3, then deeper on interesting dirs) to learn layout and stack (framework, language, config files, migrations, tests).
- Identify framework & entrypoints from filenames and headers (Django/Flask/Spring/Gin/Express...).

## Step 2 — Routes, Middleware & Auth Model
- `code_inspect action=search` for route registration patterns, e.g.: `@app\.route|@router\.|router\.(get|post|put|delete)|app\.(get|post)|urlpatterns|routes\.`, `include_glob=*.py` or the relevant extension.
- Search auth middleware & guards: `middleware|require_|login_required|is_authenticated|session|jwt|authorization|permission`.
- Build the route -> auth requirement table. Routes with missing/weak guards are prime targets. Record routes as Blackboard `target` nodes (`surface_type=http_route`).

## Step 3 — Hunt Dangerous Sinks
- `code_inspect action=search` across the codebase for sink patterns (pick the language-appropriate ones):
  - Command exec: `os\.system|subprocess|exec\(|eval\(|shell_exec|Runtime\.getRuntime|child_process`
  - Deserialization: `pickle\.loads|yaml\.load|unserialize|ObjectInputStream|json\.loads.*object_hook`
  - Template injection: `render_template_string|Template\(|ejs\.render|v-html`
  - SQL: string-built queries `SELECT.*%s|\.format\(.*SELECT|execute\(.*\+|raw\(|f"SELECT`
  - File/path: `file_get_contents|open\(|readFile|include\s*\(|require\s*\(` near user input
  - SSRF: `requests\.(get|post)|urllib|http\.request|axios` fed by user-controlled URLs
- Use `regex=true` with OR-alternations; keep `max_results` low (60) and narrow with `include_glob`.

## Step 4 — Trace Dataflow to Confirmation
- For each hit: `code_inspect action=read_lines` around the match (e.g. 60 lines before/after) to see whether input is truly user-controlled and unfiltered.
- Ask for each candidate: Where does input enter? What validation/filtering happens? Does it reach the sink unsanitized?
- Record confirmed candidates as `hypothesis`; record audited-but-safe code paths as `rule_out` to avoid re-reading them.

## Step 5 — Delegate Bulk Work (run_subagent)
Outsource wide scans so your context stays clean. Example tasks:
- "List every HTTP route in <dir> with its auth requirements and handler file:line."
- "Find every SQL query in <dir> built by string concatenation/format with user input; report file:line and input source."
- "Analyze the auth flow in <file>: is the JWT signature verified? Is there a role check on each endpoint?"
Use `tier=pro` for complex logic analysis, `max_steps` 6-8; read only the returned conclusion.

## Step 6 — Proof-by-Exploitation (python_exec)
- Write a `python_exec` script that reproduces the bug locally: import the vulnerable function with crafted input, or start a minimal local copy of the app and fire the exploit request.
- Confirm the observable effect (RCE echo, SQL dump, file read) — only then is the finding a fact.
- Save good exploit scripts with `save_name` for cross-challenge reuse.

## Step 7 — Bookkeeping
- `fact` for each verified vulnerability with evidence; `rule_out` for each tested-and-safe path (with reason) so later epochs don't re-audit it.
- If the target is a real deployment, pivot to web/pentest flow with the routes+sinks from code as the precise attack map.
