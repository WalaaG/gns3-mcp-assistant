# GNS3 MCP Assistant

A safe, Human-in-the-Loop Python **MCP Server** (`stdio` transport) that connects **Antigravity** to a live **GNS3 v2** lab (Option 1: **GNS3 v2 REST API + live TCP Telnet console ports**).

## Architecture

```
Antigravity ──(MCP stdio)──> server.py ──(GNS3 v2 REST API + Basic Auth)──> GNS3 Server (:3080)
                                 │
                                 └──(Pure-stdlib async TCP Telnet)──> Router Console Ports (e.g. 5034..5040)
```

- **No hardcoded credentials:** `GNS3_URL`, `GNS3_USER`, and `GNS3_PASSWORD` are read exclusively from environment variables.
- **Python 3.14 ready:** Uses a pure-stdlib async Telnet client (`ios_console.py`) instead of the removed `telnetlib` module, handling Telnet IAC negotiation, ANSI escapes, `--More--` paging, and per-port locking.
- **Human-in-the-Loop safety:**
  - `list_routers` — read-only discovery via `/v2/projects` and `/v2/projects/{id}/nodes`.
  - `run_show` — strict read-only allowlist (`show`, `ping`, `traceroute`) with safe output pipes only (`include`, `exclude`, `begin`, `section`, `count`, `format`). Blocks newlines, `;`, config commands, and file-writing pipes (`redirect`, `tee`, `append`).
  - `push_config` — defaults to `approved=False` (dry-run preview only — never opens a console socket). Highlights risky commands (e.g., `shutdown`, `no router`, `no crypto`, ACL denies) and blocks destructive exec commands (`reload`, `erase`, `write erase`, `delete`, `format`). Only pushes commands when `approved=True` after explicit user review.
  - `backup_all` — saves `show running-config` from all started routers into `backups/backup_YYYYMMDD_HHMMSS/`.

## Setup

```bash
python3 -m venv --without-pip .venv
/usr/bin/python3 -m pip --python .venv/bin/python install -r requirements.txt
```

## Antigravity MCP Configuration

Add to `~/.gemini/config/mcp_config.json` (replace placeholders with your GNS3 server credentials; never commit real passwords):

```json
{
  "mcpServers": {
    "gns3-network-assistant": {
      "command": "/home/walaa/.gemini/antigravity/scratch/gns3-mcp-assistant/.venv/bin/python",
      "args": [
        "/home/walaa/.gemini/antigravity/scratch/gns3-mcp-assistant/server.py"
      ],
      "env": {
        "GNS3_URL": "http://127.0.0.1:3080",
        "GNS3_USER": "<YOUR_GNS3_USERNAME>",
        "GNS3_PASSWORD": "<YOUR_GNS3_PASSWORD>"
      }
    }
  }
}
```

## Run Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```
