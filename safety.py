"""Security validation and Human-in-the-Loop guardrails for Cisco IOS commands."""

from __future__ import annotations

import re

# Strict top-level read-only command allowlist for run_show
ALLOWED_READ_PREFIXES = ("show", "ping", "traceroute")

# IOS output pipe filters that remain strictly read-only
ALLOWED_PIPE_FILTERS = ("include", "exclude", "begin", "section", "count", "format")

# Blocked substrings / patterns for read-only pipe stages (file writes, redirects)
BLOCKED_PIPE_FILTERS = ("redirect", "tee", "append")

# Blocked privileged exec commands even via `do ...` inside push_config
BLOCKED_CONFIG_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^\s*do\s+(reload|erase|write\s+erase|wr\s+e|delete|format)\b", re.I), "destructive exec command"),
    (re.compile(r"^\s*(reload|erase|write\s+erase|wr\s+e|delete|format)\b", re.I), "destructive exec command"),
)

# Risky commands that remain allowed when explicitly approved, but trigger a prominent warning
RISKY_CONFIG_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bshutdown\b", re.I), "shuts down an interface or process (check for `no shutdown`)"),
    (re.compile(r"^\s*no\s+router\b", re.I), "removes an entire routing process"),
    (re.compile(r"^\s*default\s+interface\b", re.I), "resets an interface to defaults"),
    (re.compile(r"^\s*no\s+ip\s+route\s+0\.0\.0\.0\b", re.I), "removes a default route"),
    (re.compile(r"^\s*no\s+crypto\b", re.I), "removes IPsec/ISAKMP crypto configuration"),
    (re.compile(r"^\s*(username|enable\s+secret|enable\s+password|aaa)\b", re.I), "modifies authentication/access settings"),
    (re.compile(r"^\s*access-list\b.*\bdeny\b", re.I), "adds an ACL deny entry"),
    (re.compile(r"^\s*no\s+ip\s+access-group\b", re.I), "removes an ACL binding"),
)

# IOS error patterns returned on the console
IOS_ERROR_PATTERN = re.compile(
    r"^\s*%\s*(Invalid input|Incomplete command|Ambiguous command|Unknown command|Bad IP address|"
    r"Overlaps with|Error|Cannot|Authorization failed|Permission denied|Failed|Unrecognized)",
    re.IGNORECASE,
)

# Reject ASCII control characters inside single-line commands
CONTROL_CHAR_PATTERN = re.compile(r"[\x00-\x1f\x7f]")


class CommandValidationError(ValueError):
    """Raised when a command violates safety or allowlist rules."""


def validate_show_command(command: str) -> str:
    """Validate that a command is strictly read-only and single-line.

    Allows:
      - `show ...` (with optional safe output pipes: include, exclude, begin, section, count, format)
      - `ping ...`
      - `traceroute ...`

    Rejects:
      - multi-line input, control characters, semicolons
      - mutating commands (conf t, write, copy, reload, etc.)
      - file-writing pipes (| redirect, | tee, | append)
    """
    if not isinstance(command, str):
        raise CommandValidationError("Command must be a string.")

    cleaned = command.strip()
    if not cleaned:
        raise CommandValidationError("Command cannot be empty.")

    if CONTROL_CHAR_PATTERN.search(cleaned):
        raise CommandValidationError(
            "Command contains control characters or newlines; only single-line commands are allowed."
        )

    if ";" in cleaned:
        raise CommandValidationError("Command chaining with ';' is not allowed.")

    # Split on '|' to validate both main command and any IOS output filters
    parts = [part.strip() for part in cleaned.split("|")]
    base_cmd = parts[0]
    if not base_cmd:
        raise CommandValidationError("Base command before '|' cannot be empty.")

    tokens = base_cmd.split()
    first_word = tokens[0].lower()

    if first_word not in ALLOWED_READ_PREFIXES:
        allowed = ", ".join(ALLOWED_READ_PREFIXES)
        raise CommandValidationError(
            f"Blocked non-read-only command '{first_word}'. "
            f"run_show only allows: {allowed}. "
            "Use push_config(approved=False) to preview configuration changes."
        )

    # Extra guard: disallow `ping` / `traceroute` with pipes only when meaningless?
    # Still safe to check all pipe modifiers strictly.
    for pipe_stage in parts[1:]:
        if not pipe_stage:
            raise CommandValidationError("Empty pipe filter after '|'.")
        pipe_word = pipe_stage.split()[0].lower()
        if pipe_word in BLOCKED_PIPE_FILTERS:
            raise CommandValidationError(
                f"Blocked output pipe '{pipe_word}' because it can write or redirect files."
            )
        if pipe_word not in ALLOWED_PIPE_FILTERS:
            allowed_pipes = ", ".join(ALLOWED_PIPE_FILTERS)
            raise CommandValidationError(
                f"Pipe filter '{pipe_word}' is not in the read-only allowlist ({allowed_pipes})."
            )

    return cleaned


def sanitize_config_commands(commands: list[str] | str) -> list[str]:
    """Normalize and validate IOS configuration lines for push_config."""
    if isinstance(commands, str):
        raw_lines = commands.splitlines()
    elif isinstance(commands, list):
        raw_lines = commands
    else:
        raise CommandValidationError("commands must be a list of strings (or a newline-separated string).")

    cleaned_lines: list[str] = []
    for idx, line in enumerate(raw_lines, start=1):
        if not isinstance(line, str):
            raise CommandValidationError(f"Command at line {idx} must be a string.")
        stripped = line.strip()
        if not stripped:
            continue
        if CONTROL_CHAR_PATTERN.search(stripped):
            raise CommandValidationError(
                f"Command at line {idx} contains embedded newlines or control characters."
            )
        # Skip wrapping `configure terminal` / `conf t` / `end`? No — reject `configure terminal`
        # ambiguity clearly or let users pass pure config-mode lines; we strip redundant outer wrappers only if exact.
        for pattern, reason in BLOCKED_CONFIG_PATTERNS:
            if pattern.search(stripped):
                raise CommandValidationError(
                    f"Blocked command at line {idx} ('{stripped}'): {reason}."
                )
        cleaned_lines.append(stripped)

    if not cleaned_lines:
        raise CommandValidationError("No configuration commands supplied.")

    return cleaned_lines


def find_risky_commands(commands: list[str]) -> list[str]:
    """Return human-readable warnings for sensitive lines in a config preview."""
    warnings: list[str] = []
    for idx, cmd in enumerate(commands, start=1):
        # Ignore `no shutdown` when matching `shutdown`
        if re.search(r"\bno\s+shutdown\b", cmd, re.I):
            continue
        for pattern, reason in RISKY_CONFIG_PATTERNS:
            if pattern.search(cmd):
                warnings.append(f"Line {idx} (`{cmd}`): {reason}")
    return warnings


def detect_ios_errors(output: str) -> list[str]:
    """Extract Cisco IOS error lines from command output."""
    errors: list[str] = []
    for line in output.splitlines():
        if IOS_ERROR_PATTERN.search(line):
            errors.append(line.strip())
    return errors
