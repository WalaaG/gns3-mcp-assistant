# GNS3 MCP AI Network Assistant + NileLog AWS Hybrid Extension — Project Context

## Goal
Build a clean, portfolio-worthy **3-in-1 project** combining:
1. **Networking (CCNP / GNS3):** Extend the existing **NileLog** multi-branch WAN lab with a simulated AWS Virtual Private Gateway (`AWS-VGW`, AS `64512`) linked to `ISP1` & `ISP2` via eBGP and to `CAI` via an IPsec Site-to-Site VPN tunnel (`10.10.0.0/16` AWS VPC space — zero overlap with `10.1..10.4.10.0/24`).
2. **AWS / Hybrid Cloud:** Map on-prem Cisco concepts (`ACL`, `NAT`, `IP SLA`, `IPsec`, `Internal DNS`, `Syslog`) to AWS equivalents (`NACL/SG`, `NAT GW/IGW`, `Route 53`, `Site-to-Site VPN`, `CloudWatch`), paired with Walaa's idempotent VPC script (`/home/walaa/Downloads/study/aws/vpc.sh`) adapted for `10.10.0.0/16`.
3. **AI / Automation (`MCP`):** Build a **Python MCP Server** (Option 1: **GNS3 v2 API + Live TCP Console ports**) registered in `~/.gemini/config/mcp_config.json` so Antigravity can inspect live GNS3 routers and propose configs safely with **Human-in-the-Loop approval**.

## Verified Local Environment (Checked Dec 30, 2026)
- **GNS3 Server:** Running on `http://127.0.0.1:3080` (`GNS3/2.2.64`).
  - `/v2/projects` returns `HTTP/1.1 401 Unauthorized` (`Basic realm="GNS3 server"`).
  - Read credentials from environment variables (`GNS3_URL`, `GNS3_USER`, `GNS3_PASSWORD`) — **never hardcode credentials in code or git**.
- **Python:** `Python 3.14.4` (`mcp`, `fastmcp`, and `uv` are not yet installed globally — use a dedicated `.venv` inside this project folder).
- **Routers:** Were not started yet when checked (no active Dynamips console ports listening). Ask Walaa to start the routers in GNS3 before live testing.
- **Antigravity MCP Config:** `~/.gemini/config/mcp_config.json` (Stdio transport pointing to `.venv/bin/python server.py` with `env`).

## Planned MCP Tools (Human-in-the-Loop Safety)
1. `list_routers(project_name?)` — Uses GNS3 v2 API to discover all projects/nodes dynamically (including newly added `AWS-VGW`), returning name, status, node type, and console port.
2. `run_show(router_name, command)` — **Read-only** console execution with a strict allowlist (`show ...`, `ping ...`, `traceroute ...`) so it can never accidentally mutate device configs.
3. `push_config(router_name, commands, approved=False)` — **Human-in-the-Loop:**
   - When `approved=False`: returns a clear dry-run preview of every exact IOS line to be pushed.
   - Only sends commands to the router console when `approved=True` after Walaa reads and explicitly approves them.
4. *(Optional extension)* `backup_all(project_name?)` — Pulls `show running-config` from all running routers into a timestamped backup folder.

## Existing NileLog Lab Reference (Do NOT break existing baseline configs!)
- Repo path: `/home/walaa/.gemini/antigravity/scratch/nilelog-enterprise-wan-lab`
- Existing routers & console ports (baseline `scripts/routers.txt`): `CAI` (`5036`), `CAI-CORE` (`5037`), `ALX` (`5020`), `DUI` (`5021`), `GIZ` (`5015`), `ISP1` (`5035`), `ISP2` (`5034`).
- Existing `ISP1.cfg` (`AS 100`): free serial interface **`Serial0/1`** (already has `clock rate 2000000`). Loopback0 `8.8.8.8/32`.
- Existing `ISP2.cfg` (`AS 200`): free serial interface **`Serial0/1`**. Loopback0 `1.1.1.1/32`.
- Existing `CAI.cfg`: already has `crypto isakmp policy 10` (`aes 256`, `pre-share`, `group 5`), `transform-set DMVPN` (`esp-aes 256 esp-sha-hmac`, `mode transport`), `ipsec profile PROF`, `Tunnel0` (`172.16.0.1/24` via `f1/0` `198.51.100.2`), `Tunnel1` (`172.16.1.1/24` via `f0/1` `198.51.100.6`).

## Agreed Hybrid Addressing Plan for `AWS-VGW` (Zero Overlap!)
- `AWS-VGW` BGP ASN: **`64512`** (AWS default private ASN for VGW).
- `ISP1 Serial0/1` (`192.0.2.5/30`) ↔ `AWS-VGW Serial0/0` (`192.0.2.6/30`) — eBGP (`AS 100` ↔ `AS 64512`).
- `ISP2 Serial0/1` (`192.0.2.9/30`) ↔ `AWS-VGW Serial0/1` (`192.0.2.10/30`) — eBGP (`AS 200` ↔ `AS 64512`).
- Simulated AWS VPC (`10.10.0.0/16`) on `AWS-VGW` (kept private — **not** advertised over public eBGP!):
  - `Loopback0`: `10.255.0.10/32` (Router-ID)
  - `Loopback1`: `10.10.1.1/24` (Public Subnet — ALB/Bastion)
  - `Loopback3`: `10.10.3.1/24` (Private Subnet — App/DB)
- **Step 1:** Underlay + eBGP (`AWS-VGW` ↔ `ISP1` & `ISP2`), verify `show ip bgp summary` and `ping 198.51.100.2 source 192.0.2.6`.
- **Step 2:** IPsec Site-to-Site VPN Tunnel (`Tunnel2`) between `CAI` and `AWS-VGW`, routing `10.1.10.0/24` ↔ `10.10.3.0/24`.
- **Note:** Walaa already wired `AWS-VGW` in GNS3 with two serial links to `ISP1` and `ISP2` — confirm exact interface names via `list_routers` / console once started!
