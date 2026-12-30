"""Unit and mock-console integration tests for gns3-mcp-assistant."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

PROJECT_DIR = Path(__file__).resolve().parent.parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

import server
from gns3_client import GNS3Client, GNS3Error, resolve_console_host
from ios_console import DO, IAC, WILL, WONT, DONT, execute_config, execute_show, process_telnet_bytes
from safety import (
    CommandValidationError,
    detect_ios_errors,
    find_risky_commands,
    sanitize_config_commands,
    validate_show_command,
)


class SafetyTests(unittest.TestCase):
    def test_valid_show_commands(self) -> None:
        cases = [
            "show ip interface brief",
            "SHOW IP BGP SUMMARY",
            "show running-config | section router bgp",
            "show ip route | include 10.10",
            "ping 198.51.100.2 source 192.0.2.6",
            "traceroute 8.8.8.8",
        ]
        for cmd in cases:
            with self.subTest(cmd=cmd):
                self.assertEqual(validate_show_command(cmd), cmd)

    def test_blocked_show_commands(self) -> None:
        bad_cases = [
            "",
            "   ",
            "configure terminal",
            "conf t",
            "reload",
            "write memory",
            "erase startup-config",
            "show version\nconf t",
            "show version; reload",
            "show running-config | redirect flash:leak.cfg",
            "show running-config | tee tftp://1.2.3.4/x",
            "show running-config | append disk0:x",
            "show version | bogusfilter foo",
        ]
        for cmd in bad_cases:
            with self.subTest(cmd=cmd):
                with self.assertRaises(CommandValidationError):
                    validate_show_command(cmd)

    def test_config_sanitization_and_warnings(self) -> None:
        cleaned = sanitize_config_commands(["  hostname AWS-VGW  ", "", "interface s0/0", "no shutdown"])
        self.assertEqual(cleaned, ["hostname AWS-VGW", "interface s0/0", "no shutdown"])
        self.assertEqual(find_risky_commands(cleaned), [])

        risky = sanitize_config_commands(["interface s0/0", "shutdown", "no router bgp 64512"])
        warnings = find_risky_commands(risky)
        self.assertEqual(len(warnings), 2)

        for blocked in (["do reload"], ["do erase startup-config"], ["reload"], ["delete flash:x"]):
            with self.subTest(blocked=blocked):
                with self.assertRaises(CommandValidationError):
                    sanitize_config_commands(blocked)

    def test_ios_error_detection(self) -> None:
        sample = "   ^\n% Invalid input detected at '^' marker.\nOK"
        self.assertEqual(detect_ios_errors(sample), ["% Invalid input detected at '^' marker."])


class GNS3ClientTests(unittest.IsolatedAsyncioTestCase):
    def test_resolve_console_host(self) -> None:
        self.assertEqual(resolve_console_host("0.0.0.0", "http://127.0.0.1:3080"), "127.0.0.1")
        self.assertEqual(resolve_console_host("::", "http://10.0.0.5:3080"), "10.0.0.5")
        self.assertEqual(resolve_console_host("192.168.1.9", "http://127.0.0.1:3080"), "192.168.1.9")
        self.assertEqual(resolve_console_host("0.0.0.0", "http://127.0.0.1:3080", "127.0.0.2"), "127.0.0.2")

    async def test_401_error_message(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(401, text="Unauthorized")

        client = GNS3Client(transport=httpx.MockTransport(handler))
        with self.assertRaises(GNS3Error) as ctx:
            await client.list_routers()
        self.assertIn("401 Unauthorized", str(ctx.exception))
        self.assertIn("GNS3_USER", str(ctx.exception))

    async def test_list_and_find_routers(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v2/projects":
                return httpx.Response(200, json=[{"project_id": "p1", "name": "NileLog", "status": "opened"}])
            if request.url.path == "/v2/projects/p1/nodes":
                return httpx.Response(
                    200,
                    json=[
                        {
                            "node_id": "n1",
                            "name": "AWS-VGW",
                            "node_type": "dynamips",
                            "status": "started",
                            "console_type": "telnet",
                            "console_host": "0.0.0.0",
                            "console": 5040,
                        },
                        {
                            "node_id": "n2",
                            "name": "SW1",
                            "node_type": "ethernet_switch",
                            "status": "started",
                            "console_type": "none",
                            "console": None,
                        },
                    ],
                )
            return httpx.Response(404)

        client = GNS3Client(
            base_url="http://127.0.0.1:3080",
            username="admin",
            password="secret",
            transport=httpx.MockTransport(handler),
        )
        routers = await client.list_routers()
        self.assertEqual(len(routers), 1)
        self.assertEqual(routers[0].name, "AWS-VGW")
        self.assertEqual(routers[0].console_host, "127.0.0.1")
        self.assertEqual(routers[0].console_port, 5040)

        all_nodes = await client.list_routers(include_all=True)
        self.assertEqual(len(all_nodes), 2)

        found = await client.find_router("aws-vgw")
        self.assertEqual(found.node_id, "n1")


class MockIOSConsoleTests(unittest.IsolatedAsyncioTestCase):
    def test_telnet_iac_processing(self) -> None:
        raw = bytes((IAC, DO, 24, IAC, WILL, 1)) + b"AWS-VGW#"
        clean, replies = process_telnet_bytes(raw)
        self.assertEqual(clean, b"AWS-VGW#")
        self.assertEqual(replies, bytes((IAC, WONT, 24, IAC, DONT, 1)))

    async def test_mock_router_show_and_config(self) -> None:
        received: list[str] = []
        mode = "exec"

        async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            nonlocal mode
            # Send initial telnet option negotiation
            writer.write(bytes((IAC, WILL, 1, IAC, DO, 24)))
            await writer.drain()
            while True:
                data = await reader.readline()
                if not data:
                    break
                # Ignore telnet reply bytes mixed in
                payload, _ = process_telnet_bytes(data)
                line = payload.decode("ascii", errors="ignore").strip()
                if not line:
                    prompt = "AWS-VGW(config)#" if mode == "config" else "AWS-VGW#"
                    writer.write(f"\r\n{prompt}".encode())
                    await writer.drain()
                    continue
                received.append(line)
                if line == "terminal length 0":
                    writer.write(f"{line}\r\nAWS-VGW#".encode())
                elif line == "show ip int brief":
                    writer.write(
                        f"{line}\r\nInterface IP-Address OK? Method Status\r\n --More-- \b\b\b\b\b\b\b\b\b\bSerial0/0 192.0.2.6 YES manual up\r\nAWS-VGW#".encode()
                    )
                elif line == "configure terminal":
                    mode = "config"
                    writer.write(f"{line}\r\nEnter configuration commands, one per line.\r\nAWS-VGW(config)#".encode())
                elif line == "bad command":
                    writer.write(f"{line}\r\n% Invalid input detected at '^' marker.\r\nAWS-VGW(config)#".encode())
                elif line == "end":
                    mode = "exec"
                    writer.write(f"{line}\r\nAWS-VGW#".encode())
                elif line == "write memory":
                    writer.write(f"{line}\r\nBuilding configuration...\r\n[OK]\r\nAWS-VGW#".encode())
                elif line == "show running-config":
                    writer.write(f"{line}\r\nhostname AWS-VGW\r\n!\r\nend\r\nAWS-VGW#".encode())
                else:
                    prompt = "AWS-VGW(config)#" if mode == "config" else "AWS-VGW#"
                    writer.write(f"{line}\r\n{prompt}".encode())
                await writer.drain()
            writer.close()
            await writer.wait_closed()

        srv = await asyncio.start_server(handle_client, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        try:
            res = await execute_show("127.0.0.1", port, "show ip int brief")
            self.assertIn("Serial0/0 192.0.2.6", res.output)
            self.assertNotIn("--More--", res.output)
            self.assertEqual(res.errors, [])

            steps, save_res = await execute_config(
                "127.0.0.1",
                port,
                ["hostname AWS-VGW", "bad command"],
                save_config=True,
            )
            self.assertEqual([s[0] for s in steps], ["configure terminal", "hostname AWS-VGW", "bad command", "end"])
            self.assertEqual(steps[2][1].errors, ["% Invalid input detected at '^' marker."])
            self.assertIsNotNone(save_res)
            self.assertIn("[OK]", save_res.output)

            # Verify push_config dry-run does NOT touch the console
            received.clear()
            fake_router = server.RouterInfo(
                name="AWS-VGW",
                project_name="NileLog",
                project_id="p1",
                node_id="n1",
                node_type="dynamips",
                status="started",
                console_type="telnet",
                console_host="127.0.0.1",
                console_port=port,
            )
            with patch.object(server.GNS3Client, "find_router", return_value=fake_router):
                preview = await server.push_config(
                    "AWS-VGW",
                    ["interface Loopback1", "ip address 10.10.1.1 255.255.255.0"],
                    approved=False,
                )
            self.assertEqual(preview["mode"], "DRY_RUN_PREVIEW")
            self.assertFalse(preview["applied"])
            self.assertEqual(received, [])

            # Verify backup_all saves file properly
            with tempfile.TemporaryDirectory() as tmpdir:
                with patch.object(server.GNS3Client, "list_routers", return_value=[fake_router]):
                    summary = await server.backup_all(output_dir=tmpdir)
                self.assertEqual(summary["saved_count"], 1)
                saved_file = Path(summary["saved"][0]["file"])
                self.assertIn("hostname AWS-VGW", saved_file.read_text(encoding="utf-8"))
        finally:
            srv.close()
            await srv.wait_closed()


if __name__ == "__main__":
    unittest.main()
