"""GNS3 MCP Server (Option 1: GNS3 v2 REST API + Live TCP Console Ports).

Provides safe, Human-in-the-Loop Cisco IOS inspection and configuration tools
over stdio transport for Antigravity / MCP clients.

Required environment variables (never hardcoded):
  - GNS3_URL      (default: http://127.0.0.1:3080)
  - GNS3_USER     (HTTP Basic Auth username, if auth is enabled on GNS3 server)
  - GNS3_PASSWORD (HTTP Basic Auth password, if auth is enabled on GNS3 server)

Optional environment variables:
  - GNS3_PROJECT       (default project name filter)
  - GNS3_CONSOLE_HOST  (override console host if GNS3 reports 0.0.0.0 or NAT IP)
"""

from __future__ import annotations

import logging
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

# Ensure sibling modules resolve regardless of the working directory used by the MCP client
PROJECT_DIR = Path(__file__).resolve().parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from gns3_client import GNS3Client, GNS3Error, RouterInfo
from ios_console import ConsoleError, execute_config, execute_show
from safety import (
    CommandValidationError,
    find_risky_commands,
    sanitize_config_commands,
    validate_show_command,
)

# IMPORTANT: Never log to stdout under stdio MCP transport — use stderr only.
logging.basicConfig(
    level=logging.INFO,
    stream=sys.stderr,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("gns3-mcp-assistant")

mcp = MCPServer(
    name="gns3-network-assistant",
    title="GNS3 Network Assistant",
    version="0.1.0",
    instructions=(
        "Safe GNS3 lab assistant for Cisco IOS routers. "
        "Always inspect live topology with list_routers and read-only state with run_show first. "
        "For any configuration change, ALWAYS call push_config with approved=False first, show the "
        "full dry-run preview (and any warnings) to the user, and ONLY call push_config with "
        "approved=True after the user explicitly approves those exact commands."
    ),
)

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _require_started_telnet_router(router: RouterInfo) -> tuple[str, int]:
    """Ensure the target GNS3 node is started and exposes a TCP Telnet console port."""
    if router.status != "started":
        raise ToolError(
            f"Router '{router.name}' in project '{router.project_name}' is currently "
            f"'{router.status}'. Start it in GNS3 before connecting to its console."
        )
    if router.console_type != "telnet" or router.console_port is None:
        raise ToolError(
            f"Router '{router.name}' does not expose a Telnet console port "
            f"(console_type={router.console_type!r}, console_port={router.console_port!r})."
        )
    return router.console_host, router.console_port


def _safe_filename(name: str) -> str:
    cleaned = _SAFE_FILENAME_RE.sub("_", name).strip("._")
    return cleaned or "router"


@mcp.tool(
    annotations=ToolAnnotations(
        title="List GNS3 Routers",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    )
)
async def list_routers(
    project_name: str | None = None,
    include_all: bool = False,
) -> dict[str, Any]:
    """Discover GNS3 projects and nodes dynamically via the GNS3 v2 API.

    Args:
        project_name: Optional exact project name (case-insensitive) to filter by.
        include_all: If False (default), returns router-class nodes (dynamips, iou, qemu).
            If True, returns all nodes including switches, VPCS, clouds, etc.
    """
    client = GNS3Client()
    try:
        routers = await client.list_routers(project_name=project_name, include_all=include_all)
    except GNS3Error as exc:
        raise ToolError(str(exc)) from exc
    return {
        "gns3_url": client.base_url,
        "project_filter": project_name or client.default_project,
        "count": len(routers),
        "routers": [r.to_dict() for r in routers],
    }


@mcp.tool(
    annotations=ToolAnnotations(
        title="Run Read-Only IOS Command",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    )
)
async def run_show(
    router_name: str,
    command: str,
    project_name: str | None = None,
    timeout: float = 20.0,
) -> dict[str, Any]:
    """Execute a strictly read-only command on a running GNS3 Cisco IOS router.

    Allowed prefixes: `show ...`, `ping ...`, `traceroute ...`.
    Safe read-only pipes (`include`, `exclude`, `begin`, `section`, `count`, `format`) are allowed;
    file-writing pipes (`redirect`, `tee`, `append`), newlines, semicolons, and config commands
    are rejected.

    Args:
        router_name: Node name in GNS3 (case-insensitive), e.g. `AWS-VGW`, `ISP1`, `CAI`.
        command: Single read-only IOS command, e.g. `show ip interface brief`.
        project_name: Optional project name if multiple open projects share router names.
        timeout: Seconds to wait for the IOS prompt (clamped to 5-120s).
    """
    try:
        safe_command = validate_show_command(command)
        bounded_timeout = max(5.0, min(float(timeout), 120.0))

        client = GNS3Client()
        router = await client.find_router(router_name, project_name=project_name)
        host, port = _require_started_telnet_router(router)

        logger.info("run_show router=%s (%s:%s) cmd=%r", router.name, host, port, safe_command)
        result = await execute_show(host, port, safe_command, timeout=bounded_timeout)
    except (CommandValidationError, GNS3Error, ConsoleError) as exc:
        raise ToolError(str(exc)) from exc

    return {
        "router": router.name,
        "project_name": router.project_name,
        "console": f"{host}:{port}",
        "command": safe_command,
        "prompt": result.prompt,
        "ios_errors": result.errors,
        "output": result.output,
    }


@mcp.tool(
    annotations=ToolAnnotations(
        title="Preview or Push IOS Config",
        read_only_hint=False,
        destructive_hint=True,
        idempotent_hint=False,
        open_world_hint=False,
    )
)
async def push_config(
    router_name: str,
    commands: list[str],
    approved: bool = False,
    save_config: bool = False,
    project_name: str | None = None,
) -> dict[str, Any]:
    """Preview (dry-run) or apply Cisco IOS configuration commands with Human-in-the-Loop safety.

    Pass configuration-mode lines only — `configure terminal` and `end` are added automatically.
    When `approved=False` (default), NO TCP connection is opened and NO commands are sent; only
    a full dry-run preview and risk warnings are returned. Only set `approved=True` after the
    user has reviewed and explicitly approved every single line.

    Args:
        router_name: Node name in GNS3 (case-insensitive), e.g. `AWS-VGW`.
        commands: List of IOS configuration-mode lines to apply in order.
        approved: Safety gate. False = dry-run preview only; True = send to router console.
        save_config: If True, runs `write memory` after exiting config mode.
        project_name: Optional project name if multiple open projects share router names.
    """
    try:
        clean_commands = sanitize_config_commands(commands)
        warnings = find_risky_commands(clean_commands)

        client = GNS3Client()
        router = await client.find_router(router_name, project_name=project_name)
    except (CommandValidationError, GNS3Error) as exc:
        raise ToolError(str(exc)) from exc

    cli_transcript = ["configure terminal", *clean_commands, "end"]
    if save_config:
        cli_transcript.append("write memory")

    if not approved:
        return {
            "mode": "DRY_RUN_PREVIEW",
            "applied": False,
            "router": router.name,
            "project_name": router.project_name,
            "status": router.status,
            "console": f"{router.console_host}:{router.console_port}",
            "save_config": save_config,
            "command_count": len(clean_commands),
            "cli_transcript": cli_transcript,
            "risk_warnings": warnings,
            "next_step": (
                "Review every line in cli_transcript and any risk_warnings. "
                "Re-call push_config with approved=True ONLY after explicit user approval."
            ),
        }

    host, port = _require_started_telnet_router(router)
    logger.warning(
        "push_config APPLIED router=%s (%s:%s) lines=%d save=%s",
        router.name,
        host,
        port,
        len(clean_commands),
        save_config,
    )

    try:
        step_results, save_result = await execute_config(
            host,
            port,
            clean_commands,
            save_config=save_config,
        )
    except ConsoleError as exc:
        raise ToolError(str(exc)) from exc

    serialized_steps = [
        {
            "command": cmd,
            "prompt": res.prompt,
            "output": res.output,
            "ios_errors": res.errors,
        }
        for cmd, res in step_results
    ]
    all_errors = [err for step in serialized_steps for err in step["ios_errors"]]
    save_payload = None
    if save_result is not None:
        all_errors.extend(save_result.errors)
        save_payload = {
            "command": "write memory",
            "prompt": save_result.prompt,
            "output": save_result.output,
            "ios_errors": save_result.errors,
        }

    return {
        "mode": "APPLIED",
        "applied": True,
        "router": router.name,
        "project_name": router.project_name,
        "console": f"{host}:{port}",
        "save_config": save_config,
        "has_errors": bool(all_errors),
        "ios_errors": all_errors,
        "risk_warnings": warnings,
        "results": serialized_steps,
        "save_result": save_payload,
    }


@mcp.tool(
    annotations=ToolAnnotations(
        title="Backup Running Configs",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    )
)
async def backup_all(
    project_name: str | None = None,
    output_dir: str | None = None,
) -> dict[str, Any]:
    """Pull `show running-config` from all started GNS3 routers into a timestamped folder.

    Args:
        project_name: Optional exact project name filter.
        output_dir: Optional parent directory for the timestamped backup folder.
            Defaults to `<project_dir>/backups`.
    """
    client = GNS3Client()
    try:
        routers = await client.list_routers(project_name=project_name, include_all=False)
    except GNS3Error as exc:
        raise ToolError(str(exc)) from exc

    base_dir = Path(output_dir).expanduser().resolve() if output_dir else (PROJECT_DIR / "backups")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_folder = base_dir / f"backup_{timestamp}"
    backup_folder.mkdir(parents=True, exist_ok=True)

    saved: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []
    failed: list[dict[str, str]] = []

    for router in routers:
        if router.status != "started":
            skipped.append({"router": router.name, "reason": f"status is '{router.status}'"})
            continue
        if router.console_type != "telnet" or router.console_port is None:
            skipped.append({"router": router.name, "reason": f"console_type is '{router.console_type}'"})
            continue

        try:
            res = await execute_show(
                router.console_host,
                router.console_port,
                "show running-config",
                timeout=30.0,
            )
            file_path = backup_folder / f"{_safe_filename(router.name)}.cfg"
            file_path.write_text(res.output + "\n", encoding="utf-8")
            saved.append({"router": router.name, "file": str(file_path)})
        except Exception as exc:
            failed.append({"router": router.name, "error": str(exc)})

    return {
        "backup_dir": str(backup_folder),
        "saved_count": len(saved),
        "skipped_count": len(skipped),
        "failed_count": len(failed),
        "saved": saved,
        "skipped": skipped,
        "failed": failed,
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")
