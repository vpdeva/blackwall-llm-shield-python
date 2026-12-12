"""Inspect a skill bundle or MCP config against an operator-owned approval policy."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, Dict, Optional


MAX_BYTES = 10 * 1024 * 1024
MAX_ENTRIES = 512
MAX_DEPTH = 16
CAPABILITY_NAME = re.compile(r"[a-z][a-z0-9_-]*:[a-z][a-z0-9_-]*")
EXTENSION_ID = re.compile(r"[A-Za-z0-9._-]{1,128}")
DIGEST_PATTERN = re.compile(r"sha256:[a-f0-9]{64}")
HTTP_URL = re.compile(r"https?://[^/\s?#]+", re.IGNORECASE)


def _require(condition: Any) -> None:
    if not condition:
        raise ValueError("Invalid inspection input")


def _sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _read_file(filename: Path, limit: int = MAX_BYTES) -> bytes:
    _require(stat.S_ISREG(filename.lstat().st_mode))
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(filename, flags), "rb") as handle:
        info = os.fstat(handle.fileno())
        _require(stat.S_ISREG(info.st_mode) and info.st_size <= limit)
        data = handle.read(info.st_size + 1)
        _require(len(data) == info.st_size)
        return data


def _read_capabilities(values: Any) -> list:
    _require(isinstance(values, list))
    for value in values:
        _require(isinstance(value, str) and len(value) <= 128 and CAPABILITY_NAME.fullmatch(value))
    unique = sorted(set(values))
    _require(len(unique) == len(values))
    return unique


def _manifest_capabilities(content: bytes) -> list:
    manifest = _parse_json(content)
    _require(isinstance(manifest, dict) and "capabilities" in manifest)
    return _read_capabilities(manifest["capabilities"])


def _reject_constant(value: str) -> None:
    raise ValueError("Expected strict JSON")


def _parse_json(data: bytes) -> Any:
    return json.loads(data.decode("utf-8"), parse_constant=_reject_constant)


def _scan_skill(root: Path) -> tuple:
    files: Dict[str, str] = {}
    entry_count = 0
    remaining = MAX_BYTES
    capabilities = []

    def visit(relative: str, depth: int) -> None:
        nonlocal entry_count, remaining, capabilities
        _require(depth <= MAX_DEPTH)
        with os.scandir(root / relative) as entries:
            for entry in entries:
                entry_count += 1
                _require(entry_count <= MAX_ENTRIES and "\ufffd" not in entry.name)
                key = f"{relative}/{entry.name}" if relative else entry.name
                if entry.is_dir(follow_symlinks=False):
                    visit(key, depth + 1)
                    continue
                _require(entry.is_file(follow_symlinks=False))
                content = _read_file(root / key, remaining)
                remaining -= len(content)
                files[key] = _sha256(content)
                if key == "blackwall.json":
                    capabilities = _manifest_capabilities(content)

    visit("", 0)
    _require("SKILL.md" in files)
    return files, capabilities


def _scan_mcp(target: Path, manifest_path: Optional[Path]) -> tuple:
    content = _read_file(target)
    config = _parse_json(content)
    _require(isinstance(config, dict) and (("mcpServers" in config) != ("servers" in config)))
    servers = config.get("mcpServers", config.get("servers"))
    _require(isinstance(servers, dict) and servers)
    capabilities = set()
    for server in servers.values():
        _require(isinstance(server, dict) and (("command" in server) != ("url" in server)))
        if "command" in server:
            _require(isinstance(server["command"], str) and server["command"].strip())
            capabilities.add("process:execute")
        else:
            _require(isinstance(server["url"], str) and HTTP_URL.match(server["url"]))
            capabilities.add("network:connect")

    files = {"mcp.json": _sha256(content)}
    if manifest_path is not None:
        manifest = _read_file(manifest_path, MAX_BYTES - len(content))
        files["blackwall.json"] = _sha256(manifest)
        capabilities.update(_manifest_capabilities(manifest))
    return files, sorted(capabilities)


def inspect_extension(target: Path, *, policy_path: Path, id: str, manifest_path: Optional[Path] = None) -> Dict[str, Any]:
    _require(EXTENSION_ID.fullmatch(id))
    policy = _parse_json(_read_file(policy_path))
    _require(isinstance(policy, dict) and type(policy.get("version")) in (int, float)
             and policy["version"] == 1 and isinstance(policy.get("approvals"), dict))
    allowed_capabilities = set(_read_capabilities(policy.get("allowedCapabilities")))
    approvals = {}
    for key, entry in policy["approvals"].items():
        _require(EXTENSION_ID.fullmatch(key) and isinstance(entry, dict)
                 and isinstance(entry.get("digest"), str) and DIGEST_PATTERN.fullmatch(entry["digest"]))
        approvals[key] = (entry["digest"], _read_capabilities(entry.get("capabilities")))

    mode = target.lstat().st_mode
    kind = "skill" if stat.S_ISDIR(mode) else "mcp"
    _require(manifest_path is None if kind == "skill" else stat.S_ISREG(mode))
    files, capabilities = _scan_skill(target) if kind == "skill" else _scan_mcp(target, manifest_path)
    fingerprint = hashlib.sha256((kind + "\0").encode("utf-8"))
    for key in sorted(files):
        fingerprint.update(f"{files[key]} {key}\0".encode("utf-8"))
    digest = "sha256:" + fingerprint.hexdigest()
    previous_digest, approved_capabilities = approvals.get(id, (None, []))
    approved_set = set(approved_capabilities)
    added = [capability for capability in capabilities if capability not in approved_set]
    denied = [capability for capability in capabilities if capability not in allowed_capabilities]
    reason = "approval_required"
    if denied:
        reason = "capability_denied"
    elif previous_digest == digest and approved_capabilities == capabilities:
        reason = "approved"
    return {
        "allowed": reason == "approved", "reason": reason, "kind": kind, "id": id, "digest": digest,
        "capabilities": capabilities, "addedCapabilities": added, "deniedCapabilities": denied,
    }
