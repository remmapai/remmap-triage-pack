"""Command-line interface for remmap-triage-pack."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence

from . import __version__
from .checklists import format_checklist
from .engine import analyze_snapshot
from .mcp_server import serve_stdio
from .report import compute_exit_code, render_report
from .rules import RULES_LIST


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remmap-triage-pack",
        description="Safe, read-only first-responder cyber triage checklists and offline incident snapshot & IOC verifier.",
    )
    parser.add_argument("--version", action="version", version=f"remmap-triage-pack {__version__}")
    parser.add_argument("--mcp", action="store_true", help="Start offline read-only stdio MCP server.")

    sub = parser.add_subparsers(dest="command")

    p_analyze = sub.add_parser("analyze", help="Analyze an exported incident snapshot offline (read-only).")
    p_analyze.add_argument("snapshot", help="Path to exported snapshot directory or JSON/text file.")
    p_analyze.add_argument(
        "--ioc",
        action="append",
        default=[],
        help="Path to STIX 2.1 JSON, CSV, or newline IOC feed (repeatable).",
    )
    p_analyze.add_argument(
        "--format",
        choices=["text", "json", "markdown", "sarif"],
        default="text",
        help="Output format (default: text).",
    )
    p_analyze.add_argument("--output", "-o", default="", help="Write report to file instead of stdout.")
    p_analyze.add_argument(
        "--fail-on",
        choices=["error", "warning", "info", "none", "never"],
        default="error",
        help="Minimum severity that causes a non-zero exit code (default: error).",
    )
    p_analyze.add_argument("--ignore-rule", action="append", default=[], help="Rule ID to ignore (repeatable).")

    p_cl = sub.add_parser("checklist", help="Print read-only evidence preservation and handoff checklist.")
    p_cl.add_argument(
        "platform",
        choices=["linux", "macos", "windows", "cloud-container", "all"],
        default="all",
        nargs="?",
        help="Target platform checklist (default: all).",
    )
    p_cl.add_argument(
        "--format",
        choices=["markdown", "text", "json"],
        default="markdown",
        help="Output format (default: markdown).",
    )

    sub.add_parser("list-rules", help="List all 18 offline triage rules.")
    sub.add_parser("mcp-server", help="Start offline read-only stdio MCP server (JSON-RPC 2.0).")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.mcp or args.command == "mcp-server":
        return serve_stdio()

    if args.command == "list-rules":
        for r in RULES_LIST:
            print(f"{r.id} [{r.severity.upper():7s}] ({r.platform:7s}) {r.title}")
        return 0

    if args.command == "checklist":
        sys.stdout.write(format_checklist(args.platform, args.format))
        return 0

    if args.command == "analyze":
        try:
            res = analyze_snapshot(
                args.snapshot,
                ioc_paths=args.ioc or (),
                ignore_rules=set(args.ignore_rule or []),
            )
        except FileNotFoundError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        rendered = render_report(res, args.format)
        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)

        return compute_exit_code(res["findings"], args.fail_on)

    parser.print_help()
    return 0
