# Offline Local Agent Bridge Guide

> **Important Reality Check:** Connecting a GitHub repository alone does **not** give an LLM terminal execution, file access, or live network access. Executing `sxrt` requires running it inside your own local Python environment (or through a local MCP/tool wrapper you explicitly operate).

## Safe Offline Workflow

`sxrt` exposes a deterministic, approval-gated **offline** runtime (`sxrt/runtime/`):

1. **Discover real implemented tools** (JSON Schema output):
   ```bash
   python3 -m sxrt registry
   ```
2. **Initialize an isolated engagement workspace** (rejects raw secrets/tokens/keys; never mixes client contexts):
   ```bash
   python3 -m sxrt engagement-init --workspace ./sxrt-workspaces --id acme-q1 --name "ACME Q1 Export Review" --platform hackerone
   ```
3. **Create an approval-gated offline plan** (zero network requests, zero remote AI calls):
   ```bash
   python3 -m sxrt plan-create --workspace ./sxrt-workspaces --id acme-q1 ./exports/ --program ./examples/programs/hackerone.example.json
   ```
   Plan status starts as `awaiting_approval`.
4. **Execute ONLY after explicit human approval** (`--approved`):
   ```bash
   python3 -m sxrt run-plan --workspace ./sxrt-workspaces --id acme-q1 --plan <PLAN_ID> --approved
   ```
   - Runs **only** an explicit in-process allowlist of offline Python functions (`OFFLINE_DISPATCH`).
   - Uses zero `subprocess` calls, zero shell commands, zero `eval`/`exec`, and zero external network requests.
   - Records any non-offline or unallowlisted step (including loopback-only `lab-check`/`lab-api-check`) as `blocked_by_scope` inside the offline runner.
   - Automatically writes correlated findings (`correlated.sxrt.json`) and a redacted executive summary (`executive_summary.md`).
5. **Inspect run status & generated reports:**
   ```bash
   python3 -m sxrt run-status --workspace ./sxrt-workspaces --id acme-q1 --run-id <RUN_ID>
   python3 -m sxrt engagement-list --workspace ./sxrt-workspaces
   ```

## Run Lifecycle States

`planned` -> `awaiting_approval` -> `running` -> `completed` | `failed` | `stopped` | `blocked_by_scope`

## Stdio MCP Server (`sxrt mcp-serve`)

`sxrt` now ships a dependency-free, stdlib-only JSON-RPC 2.0 **stdio MCP server** (`sxrt/runtime/offline_mcp_server.py`):

```bash
python3 -m sxrt mcp-serve --workspace ./sxrt-workspaces
```

Exposed MCP tools (strictly offline & confined to `--workspace`):
- `sxrt_registry`
- `sxrt_kb_lookup`
- `sxrt_engagement_init` / `sxrt_engagement_list`
- `sxrt_plan_create`
- `sxrt_run_plan` (requires `"approved": true`)
- `sxrt_run_status`
- `sxrt_run_offline_tool` (restricted strictly to `OFFLINE_DISPATCH`; blocks `lab-check`, `lab-api-check`, and unknown tools)

Example MCP client JSON config:

```json
{
  "mcpServers": {
    "sxrt-offline": {
      "command": "python3",
      "args": ["-m", "sxrt", "mcp-serve", "--workspace", "./sxrt-workspaces"]
    }
  }
}
```

## Explicit Exclusions

- No remote LLM provider uploads raw cookies, credentials, access tokens, or client data.
- No external active Web/API scanning, exploit execution, payload generation, or offensive scanner wrappers are exposed through the runtime.
