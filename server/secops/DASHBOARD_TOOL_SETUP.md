# Dashboard Management Tool — Setup Guide

> **Prerequisite:** You already have the `google-secops` MCP configured and working on your Mac.
> This guide adds the new dashboard management tool on top of that existing setup.
> Takes ~5 minutes.

---

## What you're getting

7 new tools in Claude that let you create and manage Chronicle dashboards directly from chat:

| Tool | What it does |
|---|---|
| `create_dashboard` | Create a new dashboard (public or private) |
| `list_dashboards` | List all dashboards in your Chronicle tenant |
| `get_dashboard` | Get full chart and query details for a dashboard |
| `add_chart_to_dashboard` | Add a chart/widget to an existing dashboard |
| `update_dashboard` | Rename or update a dashboard description |
| `delete_dashboard` | Delete a dashboard |
| `remove_chart_from_dashboard` | Remove a specific widget |

---

## Step 1 — Download the new tool file

Open Terminal and run:

```bash
curl -o dashboard_management.py \
  https://raw.githubusercontent.com/MHarsh24/mcp-security/feat/dashboard-management-tools/server/secops/secops_mcp/tools/dashboard_management.py
```

Then move it into your secops tools folder:

```bash
mv dashboard_management.py \
  ~/path/to/mcp-security/server/secops/secops_mcp/tools/dashboard_management.py
```

> **Note:** Replace `~/path/to/mcp-security` with wherever you cloned the repo.
> If you're not sure, run: `find ~ -name "secops_mcp" -type d 2>/dev/null`

---

## Step 2 — Register it in `__init__.py`

Open this file:
```
mcp-security/server/secops/secops_mcp/tools/__init__.py
```

Add this one line (alphabetically, after `curated_rules_management`):

```python
from .curated_rules_management import *
from .dashboard_management import *     # ← add this line
from .data_table_management import *
```

---

## Step 3 — Verify your MCP config has the right Chronicle credentials

Open `~/.claude.json` and confirm your `google-secops` block looks like this
(with **your team's** Chronicle project and customer IDs):

```json
{
  "mcpServers": {
    "google-secops": {
      "type": "stdio",
      "command": "uv",
      "args": [
        "--directory", "/path/to/mcp-security/server/secops",
        "run", "secops_mcp/server.py"
      ],
      "env": {
        "CHRONICLE_PROJECT_ID": "your-project-id",
        "CHRONICLE_CUSTOMER_ID": "your-customer-id",
        "CHRONICLE_REGION": "us"
      }
    }
  }
}
```

> Ask your team lead for the correct `CHRONICLE_PROJECT_ID` and `CHRONICLE_CUSTOMER_ID` values.

---

## Step 4 — Restart Claude Code

```bash
# If using Claude Code CLI — just restart it
claude

# If using Claude Desktop — quit and reopen the app
```

---

## Step 5 — Test it works

In Claude, type:

```
list all Chronicle dashboards
```

You should see a list of dashboards from your Chronicle tenant.
Then try:

```
show me the AWS Cloud Security Master Overview dashboard
```

---

## Quick usage examples

Once set up, just talk to Claude naturally:

```
Create a new private dashboard called "My SOC Overview"

Add a bar chart showing findings by severity to dashboard <id>

List all dashboards in Chronicle

Delete dashboard <id>
```

---

## Troubleshooting

**"Tool not found" after restart**
→ Double-check Step 2 — the `from .dashboard_management import *` line must be present in `__init__.py`

**"Permission denied" or 403 error**
→ Your Chronicle credentials in `~/.claude.json` may be wrong. Ask your team lead for the correct `CHRONICLE_PROJECT_ID` and `CHRONICLE_CUSTOMER_ID`.

**"gcloud auth" error**
→ Run `gcloud auth application-default login` in Terminal and follow the browser login.

**uv not found**
→ Install it: `curl -LsSf https://astral.sh/uv/install.sh | sh`

---

## Reference links

- **Tool source code:** https://github.com/MHarsh24/mcp-security/blob/feat/dashboard-management-tools/server/secops/secops_mcp/tools/dashboard_management.py
- **Full PR:** https://github.com/MHarsh24/mcp-security/pull/1
- **Original google/mcp-security repo:** https://github.com/google/mcp-security
