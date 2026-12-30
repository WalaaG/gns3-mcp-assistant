"""Pure-stdlib async Telnet console client for Cisco IOS on GNS3 (Python 3.13/3.14 safe)."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass

from safety import detect_ios_errors

# Telnet protocol bytes (RFC 854)
IAC = 255
DONT = 254
DO = 253
WONT = 252
WILL = 251
SB = 250
SE = 240

# ANSI escape sequence stripper
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")

# Cisco IOS prompt matcher (e.g., `CAI#`, `AWS-VGW>`, `CAI(config)#`, `CAI(config-if)#`)
PROMPT_RE = re.compile(r"^[A-Za-z0-9._-]+(?:\([A-Za-z0-9._-]+\))?[#>]\s*$")
MORE_RE = re.compile(r"--More--")
SETUP_DIALOG_RE = re.compile(r"Would you like to enter the initial configuration dialog\?\s*\[yes/no\]:?", re.I)

# Per-(host, port) asyncio locks so concurrent calls do not collide on a single console port
_CONSOLE_LOCKS: dict[tuple[str, int], asyncio.Lock] = {}


def _get_lock(host: str, port: int) -> asyncio.Lock:
    key = (host, port)
    lock = _CONSOLE_LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _CONSOLE_LOCKS[key] = lock
    return lock


class ConsoleError(RuntimeError):
    """Raised when opening or interacting with a router TCP console fails."""


@dataclass
class ConsoleResult:
    """Captured output from one or more IOS console commands."""

    prompt: str
    output: str
    errors: list[str]


def process_telnet_bytes(data: bytes) -> tuple[bytes, bytes]:
    """Strip Telnet IAC commands and generate polite WONT/DONT replies."""
    clean = bytearray()
    replies = bytearray()
    i = 0
    n = len(data)
    while i < n:
        b = data[i]
        if b != IAC:
            clean.append(b)
            i += 1
            continue

        if i + 1 >= n:
            break
        cmd = data[i + 1]
        if cmd == IAC:
            clean.append(IAC)
            i += 2
        elif cmd in (DO, DONT):
            if i + 2 >= n:
                break
            opt = data[i + 2]
            if cmd == DO:
                replies.extend((IAC, WONT, opt))
            i += 3
        elif cmd in (WILL, WONT):
            if i + 2 >= n:
                break
            opt = data[i + 2]
            if cmd == WILL:
                replies.extend((IAC, DONT, opt))
            i += 3
        elif cmd == SB:
            # Skip subnegotiation until IAC SE
            end = data.find(bytes((IAC, SE)), i + 2)
            if end == -1:
                break
            i = end + 2
        else:
            i += 2
    return bytes(clean), bytes(replies)


def _clean_text(raw: str) -> str:
    text = ANSI_ESCAPE_RE.sub("", raw)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    # Remove backspace-erased artifacts produced around `--More--`
    text = re.sub(r" ?--More-- ?", "", text)
    return text.replace("\x08", "")


def _last_nonempty_line(text: str) -> str:
    for line in reversed(text.splitlines()):
        stripped = line.strip()
        if stripped:
            return stripped
    return ""


def _strip_echo_and_prompt(raw_output: str, sent_command: str) -> tuple[str, str]:
    """Remove the echoed command line and trailing IOS prompt line from output."""
    lines = _clean_text(raw_output).splitlines()
    # Drop leading blank lines and echoed command
    while lines and not lines[0].strip():
        lines.pop(0)
    if lines and lines[0].strip() == sent_command.strip():
        lines.pop(0)
    # Extract and drop trailing prompt
    prompt = ""
    while lines and not lines[-1].strip():
        lines.pop()
    if lines and PROMPT_RE.match(lines[-1].strip()):
        prompt = lines.pop().strip()
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines), prompt


class IOSConsoleSession:
    """Async context manager wrapping a raw TCP Telnet session to a Cisco IOS console."""

    def __init__(self, host: str, port: int, connect_timeout: float = 5.0) -> None:
        self.host = host
        self.port = port
        self.connect_timeout = connect_timeout
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._lock = _get_lock(host, port)

    async def __aenter__(self) -> IOSConsoleSession:
        await self._lock.acquire()
        try:
            self._reader, self._writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=self.connect_timeout,
            )
        except Exception as exc:
            self._lock.release()
            raise ConsoleError(
                f"Failed to connect to console {self.host}:{self.port}: {exc}. "
                "Ensure the router is started in GNS3."
            ) from exc
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        try:
            if self._writer is not None:
                self._writer.close()
                try:
                    await asyncio.wait_for(self._writer.wait_closed(), timeout=2.0)
                except Exception:
                    pass
        finally:
            self._reader = None
            self._writer = None
            self._lock.release()

    async def _send_raw(self, payload: bytes) -> None:
        assert self._writer is not None
        self._writer.write(payload)
        await self._writer.drain()

    async def _send_line(self, line: str) -> None:
        await self._send_raw(line.encode("ascii", errors="strict") + b"\r\n")

    async def _read_until_prompt(self, timeout: float = 20.0) -> str:
        assert self._reader is not None
        buffer = ""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout

        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise ConsoleError(
                    f"Timed out after {timeout:.1f}s waiting for IOS prompt on {self.host}:{self.port}. "
                    f"Partial output tail: {buffer[-300:]!r}"
                )
            try:
                chunk = await asyncio.wait_for(self._reader.read(4096), timeout=min(remaining, 0.5))
            except asyncio.TimeoutError:
                # Re-check prompt in case the router is sitting quietly at a prompt
                cleaned = _clean_text(buffer)
                last_line = _last_nonempty_line(cleaned)
                if PROMPT_RE.match(last_line):
                    return buffer
                if SETUP_DIALOG_RE.search(cleaned):
                    raise ConsoleError(
                        f"Router console {self.host}:{self.port} is stuck at the initial setup dialog "
                        "('[yes/no]:'). Answer it manually in GNS3 before automation."
                    )
                continue

            if not chunk:
                raise ConsoleError(
                    f"Console connection {self.host}:{self.port} closed unexpectedly."
                )

            payload, replies = process_telnet_bytes(chunk)
            if replies:
                await self._send_raw(replies)
            if not payload:
                continue

            text = payload.decode("utf-8", errors="replace")
            buffer += text

            # Handle --More-- pager cleanly if encountered
            if MORE_RE.search(text):
                await self._send_raw(b" ")
                continue

            cleaned = _clean_text(buffer)
            if SETUP_DIALOG_RE.search(cleaned):
                raise ConsoleError(
                    f"Router console {self.host}:{self.port} is at the initial configuration dialog "
                    "('[yes/no]:'). Answer it manually in GNS3 before automation."
                )

            # Check if output ends cleanly with an IOS prompt line
            trailing = cleaned.splitlines()[-1].strip() if cleaned.splitlines() else ""
            if PROMPT_RE.match(trailing):
                return buffer

    async def wake_and_prepare(self, timeout: float = 10.0) -> str:
        """Wake the console, confirm a prompt, and disable paging (`terminal length 0`)."""
        # Drain any stale banner briefly
        await self._send_raw(b"\r\n")
        try:
            raw = await self._read_until_prompt(timeout=timeout)
        except ConsoleError:
            # One more CR wake-up for freshly booted Dynamips consoles
            await self._send_raw(b"\r\n")
            raw = await self._read_until_prompt(timeout=timeout)

        prompt = _last_nonempty_line(_clean_text(raw))
        if prompt.endswith(">"):
            # Try entering privileged mode if unpassworded; report clearly if blocked
            await self._send_line("enable")
            en_raw = await self._read_until_prompt(timeout=5.0)
            prompt = _last_nonempty_line(_clean_text(en_raw))
            if not prompt.endswith("#"):
                raise ConsoleError(
                    f"Console {self.host}:{self.port} is in user EXEC mode ('{prompt}') "
                    "and did not enter privileged '#' mode automatically."
                )

        # If stuck in config mode from a previous session, drop back to EXEC cleanly
        if "(" in prompt and prompt.endswith("#"):
            await self._send_line("end")
            end_raw = await self._read_until_prompt(timeout=5.0)
            prompt = _last_nonempty_line(_clean_text(end_raw))

        await self._send_line("terminal length 0")
        prep_raw = await self._read_until_prompt(timeout=5.0)
        return _last_nonempty_line(_clean_text(prep_raw)) or prompt

    async def run_command(self, command: str, timeout: float = 20.0) -> ConsoleResult:
        """Execute a single command and return stripped output, prompt, and IOS errors."""
        await self._send_line(command)
        raw = await self._read_until_prompt(timeout=timeout)
        body, prompt = _strip_echo_and_prompt(raw, command)
        return ConsoleResult(
            prompt=prompt,
            output=body,
            errors=detect_ios_errors(body),
        )


async def execute_show(
    host: str,
    port: int,
    command: str,
    timeout: float = 20.0,
) -> ConsoleResult:
    """Open a console session, disable paging, run a read-only command, and close."""
    async with IOSConsoleSession(host, port) as session:
        await session.wake_and_prepare()
        return await session.run_command(command, timeout=timeout)


async def execute_config(
    host: str,
    port: int,
    commands: list[str],
    save_config: bool = False,
    per_command_timeout: float = 15.0,
) -> tuple[list[tuple[str, ConsoleResult]], ConsoleResult | None]:
    """Push config lines inside `configure terminal`, exit with `end`, optionally save."""
    results: list[tuple[str, ConsoleResult]] = []
    save_result: ConsoleResult | None = None

    async with IOSConsoleSession(host, port) as session:
        await session.wake_and_prepare()
        conf_res = await session.run_command("configure terminal", timeout=per_command_timeout)
        results.append(("configure terminal", conf_res))
        if conf_res.errors:
            return results, None

        try:
            for cmd in commands:
                res = await session.run_command(cmd, timeout=per_command_timeout)
                results.append((cmd, res))
        finally:
            # Always attempt to exit configuration mode back to privileged EXEC
            try:
                end_res = await session.run_command("end", timeout=per_command_timeout)
                results.append(("end", end_res))
            except ConsoleError:
                pass

        if save_config:
            save_result = await session.run_command("write memory", timeout=30.0)

    return results, save_result
