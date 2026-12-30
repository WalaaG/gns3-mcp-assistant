"""Async client for the GNS3 v2 REST API (reads credentials solely from environment)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import httpx

DEFAULT_GNS3_URL = "http://127.0.0.1:3080"
ROUTER_NODE_TYPES = {"dynamips", "iou", "qemu"}


class GNS3Error(RuntimeError):
    """Raised on GNS3 API, authentication, or node-lookup errors."""


@dataclass(frozen=True)
class RouterInfo:
    """Normalized metadata for a discovered GNS3 node."""

    name: str
    project_name: str
    project_id: str
    node_id: str
    node_type: str
    status: str
    console_type: str | None
    console_host: str
    console_port: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "project_name": self.project_name,
            "project_id": self.project_id,
            "node_id": self.node_id,
            "node_type": self.node_type,
            "status": self.status,
            "console_type": self.console_type,
            "console_host": self.console_host,
            "console_port": self.console_port,
        }


def resolve_console_host(raw_host: str | None, gns3_url: str, override_host: str | None = None) -> str:
    """Translate GNS3 wildcard bind addresses (0.0.0.0 / ::) into a connectable host."""
    if override_host:
        return override_host.strip()
    if raw_host and raw_host.strip() not in {"0.0.0.0", "::", "[::]"}:
        return raw_host.strip()
    parsed = urlparse(gns3_url)
    return parsed.hostname or "127.0.0.1"


class GNS3Client:
    """Minimal GNS3 v2 REST API client using HTTP Basic Auth from env vars."""

    def __init__(
        self,
        base_url: str | None = None,
        username: str | None = None,
        password: str | None = None,
        console_host_override: str | None = None,
        default_project: str | None = None,
        timeout: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = (base_url or os.environ.get("GNS3_URL") or DEFAULT_GNS3_URL).rstrip("/")
        self.username = username if username is not None else os.environ.get("GNS3_USER")
        self.password = password if password is not None else os.environ.get("GNS3_PASSWORD")
        self.console_host_override = (
            console_host_override
            if console_host_override is not None
            else (os.environ.get("GNS3_CONSOLE_HOST") or None)
        )
        self.default_project = (
            default_project
            if default_project is not None
            else (os.environ.get("GNS3_PROJECT") or None)
        )
        self.timeout = timeout
        self._transport = transport

    def _build_auth(self) -> httpx.BasicAuth | None:
        if self.username and self.password is not None:
            return httpx.BasicAuth(self.username, self.password)
        return None

    async def _get_json(self, path: str) -> Any:
        url = f"{self.base_url}{path}"
        auth = self._build_auth()
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout,
                auth=auth,
                transport=self._transport,
            ) as client:
                response = await client.get(url)
        except httpx.ConnectError as exc:
            raise GNS3Error(
                f"Cannot connect to GNS3 Server at {self.base_url}. "
                "Make sure GNS3 is running and GNS3_URL is correct."
            ) from exc
        except httpx.TimeoutException as exc:
            raise GNS3Error(f"Timed out talking to GNS3 Server at {url}.") from exc
        except httpx.HTTPError as exc:
            raise GNS3Error(f"HTTP error talking to GNS3 Server at {url}: {exc}") from exc

        if response.status_code == 401:
            raise GNS3Error(
                "GNS3 Server returned 401 Unauthorized. "
                "Set GNS3_USER and GNS3_PASSWORD environment variables in your MCP config "
                "(or shell) and restart the MCP server."
            )
        if response.status_code == 403:
            raise GNS3Error(
                f"GNS3 Server returned 403 Forbidden for {path}. Check user permissions."
            )
        if response.status_code >= 400:
            raise GNS3Error(
                f"GNS3 Server returned HTTP {response.status_code} for {path}: {response.text[:300]}"
            )
        try:
            return response.json()
        except ValueError as exc:
            raise GNS3Error(f"Invalid JSON from GNS3 Server for {path}.") from exc

    async def list_projects(self) -> list[dict[str, Any]]:
        data = await self._get_json("/v2/projects")
        if not isinstance(data, list):
            raise GNS3Error("Unexpected response format from /v2/projects.")
        return data

    async def list_nodes(self, project_id: str) -> list[dict[str, Any]]:
        data = await self._get_json(f"/v2/projects/{project_id}/nodes")
        if not isinstance(data, list):
            raise GNS3Error(f"Unexpected response format from /v2/projects/{project_id}/nodes.")
        return data

    async def list_routers(
        self,
        project_name: str | None = None,
        include_all: bool = False,
    ) -> list[RouterInfo]:
        """Discover nodes across GNS3 projects.

        By default returns router-class nodes (`dynamips`, `iou`, `qemu`) so
        passive hubs/switches/clouds don't clutter output; set `include_all=True`
        to list every node in the project.
        """
        target_project = project_name or self.default_project
        projects = await self.list_projects()

        if target_project:
            wanted = target_project.strip().lower()
            matched = [p for p in projects if str(p.get("name", "")).lower() == wanted]
            if not matched:
                available = ", ".join(sorted(str(p.get("name", "")) for p in projects)) or "(none)"
                raise GNS3Error(
                    f"Project '{target_project}' not found in GNS3. Available projects: {available}"
                )
            projects = matched

        routers: list[RouterInfo] = []
        for proj in projects:
            pid = str(proj.get("project_id", ""))
            pname = str(proj.get("name", ""))
            if not pid:
                continue
            # Closed projects may return 404 or empty nodes; skip closed projects only when scanning all
            if proj.get("status") == "closed" and not target_project:
                continue
            nodes = await self.list_nodes(pid)
            for node in nodes:
                node_type = str(node.get("node_type", "")).lower()
                if not include_all and node_type not in ROUTER_NODE_TYPES:
                    continue
                console_port = node.get("console")
                port_int = int(console_port) if isinstance(console_port, int) else None
                host = resolve_console_host(
                    node.get("console_host"),
                    self.base_url,
                    self.console_host_override,
                )
                routers.append(
                    RouterInfo(
                        name=str(node.get("name", "")),
                        project_name=pname,
                        project_id=pid,
                        node_id=str(node.get("node_id", "")),
                        node_type=node_type,
                        status=str(node.get("status", "unknown")),
                        console_type=node.get("console_type"),
                        console_host=host,
                        console_port=port_int,
                    )
                )

        routers.sort(key=lambda r: (r.project_name.lower(), r.name.lower()))
        return routers

    async def find_router(
        self,
        router_name: str,
        project_name: str | None = None,
    ) -> RouterInfo:
        """Find a single node by case-insensitive name."""
        # Search all nodes first if project specified, otherwise router types then all.
        wanted = router_name.strip().lower()
        routers = await self.list_routers(project_name=project_name, include_all=False)
        matches = [r for r in routers if r.name.lower() == wanted]
        if not matches:
            all_nodes = await self.list_routers(project_name=project_name, include_all=True)
            matches = [r for r in all_nodes if r.name.lower() == wanted]
            if not matches:
                available = ", ".join(r.name for r in routers) or "(no open-project routers found)"
                raise GNS3Error(
                    f"Router '{router_name}' not found. Available routers: {available}"
                )

        if len(matches) > 1:
            projects = ", ".join(sorted({m.project_name for m in matches}))
            raise GNS3Error(
                f"Router name '{router_name}' exists in multiple projects ({projects}). "
                "Please pass project_name explicitly."
            )

        return matches[0]
