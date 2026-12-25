"""Offline read-only stdio MCP server (JSON-RPC 2.0) for remmap-triage-pack."""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional, TextIO

from . import __version__
from .checklists import CHECKLISTS, SAFETY_STATEMENT, format_checklist
from .engine import analyze_snapshot
from .report import count_severities
from .rules import RULES_LIST

PROTOCOL_VERSION = "2025-03-26"
SUPPORTED_PROTOCOLS = {"2025-03-26", "2024-11-05"}

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "analyze_snapshot",
        "description": "Analyze an exported incident snapshot directory or JSON/text bundle offline (read-only) with optional STIX/CSV/newline IOC feeds.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to exported incident snapshot directory or file."},
                "ioc_paths": {"type": "array", "items": {"type": "string"}, "description": "Optional list of STIX 2.1, CSV, or newline IOC file paths.", "default": []},
            },
            "required": ["path"],
        },
    },
    {
        "name": "get_checklist",
        "description": "Return a strictly read-only first-responder evidence preservation, snapshot verification, and handoff checklist.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "platform": {"type": "string", "enum": ["linux", "macos", "windows", "cloud-container", "all"], "default": "all"},
                "format": {"type": "string", "enum": ["markdown", "json", "text"], "default": "markdown"},
            },
        },
    },
    {
        "name": "list_rules",
        "description": "List all remmap-triage-pack offline triage rules.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _handle_tool_call(name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    if name == "list_rules":
        payload = [
            {
                "id": r.id,
                "title": r.title,
                "severity": r.severity,
                "platform": r.platform,
                "category": r.category,
                "handoff_note": r.handoff_note,
            }
            for r in RULES_LIST
        ]
        return {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}]}

    if name == "get_checklist":
        plat = str(args.get("platform", "all"))
        fmt = str(args.get("format", "markdown"))
        if plat != "all" and plat not in CHECKLISTS:
            return {"isError": True, "content": [{"type": "text", "text": f"Unknown platform: {plat}"}]}
        return {"content": [{"type": "text", "text": format_checklist(plat, fmt)}]}

    if name == "analyze_snapshot":
        path = str(args.get("path", ""))
        ioc_paths = [str(p) for p in (args.get("ioc_paths") or [])]
        try:
            res = analyze_snapshot(path, ioc_paths=ioc_paths)
        except FileNotFoundError as exc:
            return {"isError": True, "content": [{"type": "text", "text": str(exc)}]}
        payload = {
            "safety_scope": SAFETY_STATEMENT,
            "snapshot": res["snapshot"],
            "artifacts_scanned": res["artifacts_scanned"],
            "iocs_loaded": res["iocs_loaded"],
            "summary": count_severities(res["findings"]),
            "findings": [f.to_dict() for f in res["findings"]],
        }
        return {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}]}

    return {"isError": True, "content": [{"type": "text", "text": f"Unknown tool: {name}"}]}


def handle_message(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        req_proto = params.get("protocolVersion", PROTOCOL_VERSION)
        proto = req_proto if req_proto in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "remmap-triage-pack", "version": __version__},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        res = _handle_tool_call(str(params.get("name", "")), params.get("arguments") or {})
        return {"jsonrpc": "2.0", "id": req_id, "result": res}
    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> int:
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
            continue
        resp = handle_message(msg)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
    return 0


def main() -> int:
    return serve_stdio()
