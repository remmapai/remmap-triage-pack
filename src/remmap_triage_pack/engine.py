"""Deterministic, 100% read-only offline incident snapshot analyzer (Python 3.9+ stdlib)."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .ioc import IOCSet, load_iocs
from .rules import Finding, RULES, sort_findings

SUSPICIOUS_TMP_PATH_RE = re.compile(
    r"(?:^|[\s'\"=>])(?:/tmp/|/dev/shm/|/var/tmp/|/private/tmp/|/Users/Shared/|C:\\Users\\Public\\|%TEMP%\\|AppData\\Local\\Temp\\)",
    re.IGNORECASE,
)
PIPE_EXEC_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh|python3?|perl|ruby|node)\b",
    re.IGNORECASE,
)
ENCODED_CMD_RE = re.compile(
    r"(?:base64\s+(?:-d|--decode)\b[^\n]*\|\s*(?:sh|bash|zsh|python3?|perl)"
    r"|powershell(?:\.exe)?\b[^\n]*-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}"
    r"|python3?\s+-c\s+['\"][^'\"]*base64\.b64decode"
    r"|eval\s+\$\([^\n]*base64\s+-d)",
    re.IGNORECASE,
)
REV_SHELL_RE = re.compile(
    r"(?:/dev/tcp/\d|bash\s+-i\s+>&|\bnc(?:at)?\b[^\n]*\s-e\s|\bmkfifo\s+/tmp/|\bsocat\b[^\n]*exec:)",
    re.IGNORECASE,
)
LOG_TAMPER_RE = re.compile(
    r"(?:\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bexport\s+HISTSIZE=0\b|\bwevtutil\s+cl\b|\bClear-EventLog\b"
    r"|\b(?:rm|shred|truncate)\b[^\n]*/var/log/)",
    re.IGNORECASE,
)
WIN_PERSIST_RE = re.compile(
    r"(?:powershell(?:\.exe)?\b[^\n]*(?:-(?:e|en|enc|encodedcommand)\b|-nop\b|-w\s+hidden)"
    r"|\b(?:mshta|rundll32|regsvr32|wscript|cscript)\b(?:\.exe)?"
    r"|\bcertutil(?:\.exe)?\b[^\n]*-urlcache\b)",
    re.IGNORECASE,
)
HIGH_RISK_PORTS = {1337, 4444, 4445, 5555, 6666, 6667, 9001, 12345, 31337}
SUSPICIOUS_LISTENER_PROCS = {"sh", "bash", "dash", "zsh", "nc", "ncat", "netcat", "socat", "python", "python3", "perl", "ruby"}
GTFOBINS_SUID = {
    "bash", "sh", "dash", "zsh", "python", "python3", "perl", "ruby", "php", "node",
    "find", "vim", "vi", "nano", "awk", "gawk", "nmap", "nc", "ncat", "socat", "tar", "env", "cp", "chmod", "chown",
}
SENSITIVE_WRITABLE_PREFIXES = (
    "/etc/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/Library/LaunchDaemons/", "/Library/LaunchAgents/", "/var/spool/cron/",
)


def _add(
    findings: List[Finding],
    rule_id: str,
    artifact: str,
    line: int,
    message: str,
    evidence: str,
    platform_override: Optional[str] = None,
) -> None:
    r = RULES[rule_id]
    findings.append(
        Finding(
            rule_id=r.id,
            severity=r.severity,
            platform=platform_override or r.platform,
            artifact=artifact,
            line=line,
            message=message,
            evidence=evidence.strip()[:200],
            handoff_note=r.handoff_note,
        )
    )


def _check_cron_lines(artifact: str, lines: Sequence[str], findings: List[Finding]) -> None:
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if (
            SUSPICIOUS_TMP_PATH_RE.search(s)
            or PIPE_EXEC_RE.search(s)
            or ENCODED_CMD_RE.search(s)
            or REV_SHELL_RE.search(s)
        ):
            _add(findings, "TRI001", artifact, idx, "Suspicious cron job persistence entry detected.", s)


def _check_systemd_lines(artifact: str, lines: Sequence[str], findings: List[Finding]) -> None:
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if re.match(r"^ExecStart(?:Pre|Post)?\s*=", s, re.IGNORECASE):
            if (
                SUSPICIOUS_TMP_PATH_RE.search(s)
                or PIPE_EXEC_RE.search(s)
                or ENCODED_CMD_RE.search(s)
                or REV_SHELL_RE.search(s)
            ):
                _add(findings, "TRI002", artifact, idx, "Suspicious systemd ExecStart persistence directive.", s)


def _check_shell_startup_lines(artifact: str, lines: Sequence[str], findings: List[Finding]) -> None:
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if (
            PIPE_EXEC_RE.search(s)
            or ENCODED_CMD_RE.search(s)
            or REV_SHELL_RE.search(s)
            or re.search(r"\bLD_PRELOAD\s*=", s)
            or (SUSPICIOUS_TMP_PATH_RE.search(s) and not s.startswith(("export TMP", "TMPDIR=")))
        ):
            _add(findings, "TRI003", artifact, idx, "Suspicious command in shell startup or rc.local script.", s)


def _check_authorized_keys(artifact: str, lines: Sequence[str], findings: List[Finding]) -> None:
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = re.search(r'command="([^"]+)"', s)
        if m:
            cmd = m.group(1)
            if (
                PIPE_EXEC_RE.search(cmd)
                or ENCODED_CMD_RE.search(cmd)
                or REV_SHELL_RE.search(cmd)
                or SUSPICIOUS_TMP_PATH_RE.search(cmd)
                or re.search(r"\b(?:sh|bash|python3?|nc)\b", cmd)
            ):
                _add(findings, "TRI004", artifact, idx, "SSH authorized_keys entry contains suspicious forced command.", s)


def _check_macos_plist(artifact: str, lines: Sequence[str], findings: List[Finding]) -> None:
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s:
            continue
        if (
            SUSPICIOUS_TMP_PATH_RE.search(s)
            or PIPE_EXEC_RE.search(s)
            or ENCODED_CMD_RE.search(s)
            or REV_SHELL_RE.search(s)
            or re.search(r"\bosascript\b[^\n]*-e\b", s, re.IGNORECASE)
        ):
            _add(findings, "TRI005", artifact, idx, "Suspicious macOS LaunchAgent/LaunchDaemon execution target.", s)


def _check_windows_persistence(artifact: str, lines: Sequence[str], findings: List[Finding]) -> None:
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if WIN_PERSIST_RE.search(s) or SUSPICIOUS_TMP_PATH_RE.search(s):
            _add(findings, "TRI006", artifact, idx, "Suspicious Windows Run key or Scheduled Task command.", s)


def _check_listeners(artifact: str, lines: Sequence[str], findings: List[Finding]) -> None:
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if not re.search(r"\bLISTEN\b", s, re.IGNORECASE):
            continue
        ports = [int(p) for p in re.findall(r"(?:0\.0\.0\.0|\*|\[::\]|::):(\d{1,5})\b", s)]
        bad_port = next((p for p in ports if p in HIGH_RISK_PORTS), None)
        proc_match = re.search(r'users:\(\("([^"]+)"', s) or re.match(r"^([A-Za-z0-9_.-]+)\s+\d+", s)
        proc_name = proc_match.group(1).lower() if proc_match else ""
        if bad_port is not None:
            _add(findings, "TRI007", artifact, idx, f"Wildcard listener on high-risk port {bad_port}.", s)
        elif proc_name in SUSPICIOUS_LISTENER_PROCS or SUSPICIOUS_TMP_PATH_RE.search(s):
            _add(findings, "TRI007", artifact, idx, f"Unexpected listener owned by '{proc_name or 'temp binary'}'.", s)


def _check_suid(artifact: str, lines: Sequence[str], findings: List[Finding]) -> None:
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        path_tok = s.split()[-1]
        base = os.path.basename(path_tok)
        if path_tok.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/Users/")):
            _add(findings, "TRI008", artifact, idx, f"SUID/SGID binary in non-standard path: {path_tok}.", s)
        elif base in GTFOBINS_SUID:
            _add(findings, "TRI008", artifact, idx, f"High-risk SUID/SGID binary '{base}' ({path_tok}).", s)


def _check_world_writable(artifact: str, lines: Sequence[str], findings: List[Finding]) -> None:
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        is_ww = bool(re.match(r"^[-dl][rwxstST-]{7}w", s)) or "0777" in s or "777" in s or "666" in s or "world-writable" in s.lower()
        path_tok = s.split()[-1]
        if is_ww and path_tok.startswith(SENSITIVE_WRITABLE_PREFIXES):
            _add(findings, "TRI009", artifact, idx, f"World-writable sensitive path: {path_tok}.", s)


def _check_history(artifact: str, lines: Sequence[str], findings: List[Finding]) -> None:
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s:
            continue
        if ENCODED_CMD_RE.search(s):
            _add(findings, "TRI010", artifact, idx, "Encoded or obfuscated execution command in shell history.", s)
        if REV_SHELL_RE.search(s) or PIPE_EXEC_RE.search(s):
            _add(findings, "TRI011", artifact, idx, "Reverse-shell or remote-download execution indicator in shell history.", s)
        if LOG_TAMPER_RE.search(s):
            _add(findings, "TRI012", artifact, idx, "Potential log-tampering or history-clearing command in shell history.", s)


def _check_processes(artifact: str, lines: Sequence[str], findings: List[Finding]) -> None:
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if REV_SHELL_RE.search(s) or PIPE_EXEC_RE.search(s):
            _add(findings, "TRI011", artifact, idx, "Reverse-shell or remote-download execution in running process.", s)
        if SUSPICIOUS_TMP_PATH_RE.search(s) or "(deleted)" in s:
            _add(findings, "TRI013", artifact, idx, "Process executing from temporary or deleted binary path.", s)


def _match_iocs_in_text(artifact: str, lines: Sequence[str], iocs: IOCSet, findings: List[Finding]) -> None:
    if iocs.total() == 0:
        return
    seen_hits: Set[Tuple[str, int, str]] = set()
    for idx, raw in enumerate(lines, start=1):
        if not raw.strip():
            continue
        low = raw.lower()
        for ip in iocs.ips:
            if ip in low and re.search(rf"(?<![0-9a-fA-F:.]){re.escape(ip)}(?![0-9a-fA-F:.])", low):
                key = ("TRI014", idx, ip)
                if key not in seen_hits:
                    seen_hits.add(key)
                    _add(findings, "TRI014", artifact, idx, f"Matched IP IOC: {ip}", raw)
        for dom in iocs.domains:
            if dom in low and re.search(rf"(?<![a-z0-9-]){re.escape(dom)}(?![a-z0-9-])", low):
                key = ("TRI015", idx, dom)
                if key not in seen_hits:
                    seen_hits.add(key)
                    _add(findings, "TRI015", artifact, idx, f"Matched domain IOC: {dom}", raw)
        for h in iocs.hashes:
            if h in low and re.search(rf"(?<![0-9a-f]){re.escape(h)}(?![0-9a-f])", low):
                key = ("TRI016", idx, h)
                if key not in seen_hits:
                    seen_hits.add(key)
                    _add(findings, "TRI016", artifact, idx, f"Matched hash IOC: {h}", raw)
        for url in iocs.urls:
            if url in raw:
                key = ("TRI017", idx, url)
                if key not in seen_hits:
                    seen_hits.add(key)
                    _add(findings, "TRI017", artifact, idx, f"Matched URL IOC: {url}", raw)


def _analyze_json_bundle(artifact: str, data: Dict[str, Any], iocs: IOCSet, findings: List[Finding]) -> None:
    def _as_lines(val: Any) -> List[str]:
        if isinstance(val, list):
            return [json.dumps(x) if isinstance(x, (dict, list)) else str(x) for x in val]
        if isinstance(val, str):
            return val.splitlines()
        return []

    if "cron" in data:
        _check_cron_lines(f"{artifact}#cron", _as_lines(data["cron"]), findings)
    if "systemd" in data:
        _check_systemd_lines(f"{artifact}#systemd", _as_lines(data["systemd"]), findings)
    if "startup_scripts" in data:
        _check_shell_startup_lines(f"{artifact}#startup_scripts", _as_lines(data["startup_scripts"]), findings)
    if "authorized_keys" in data:
        _check_authorized_keys(f"{artifact}#authorized_keys", _as_lines(data["authorized_keys"]), findings)
    if "launch_agents" in data:
        _check_macos_plist(f"{artifact}#launch_agents", _as_lines(data["launch_agents"]), findings)
    if "windows_persistence" in data or "scheduled_tasks" in data or "run_keys" in data:
        combined = _as_lines(data.get("windows_persistence")) + _as_lines(data.get("scheduled_tasks")) + _as_lines(data.get("run_keys"))
        _check_windows_persistence(f"{artifact}#windows_persistence", combined, findings)
    if "listeners" in data:
        _check_listeners(f"{artifact}#listeners", _as_lines(data["listeners"]), findings)
    if "suid_files" in data:
        _check_suid(f"{artifact}#suid_files", _as_lines(data["suid_files"]), findings)
    if "world_writable" in data:
        _check_world_writable(f"{artifact}#world_writable", _as_lines(data["world_writable"]), findings)
    if "shell_history" in data:
        _check_history(f"{artifact}#shell_history", _as_lines(data["shell_history"]), findings)
    if "processes" in data:
        _check_processes(f"{artifact}#processes", _as_lines(data["processes"]), findings)

    if iocs.total() > 0:
        _match_iocs_in_text(artifact, json.dumps(data, indent=2).splitlines(), iocs, findings)


def _analyze_file(fp: Path, rel: str, iocs: IOCSet, findings: List[Finding]) -> None:
    low = rel.replace("\\", "/").lower()
    base = os.path.basename(low)

    if iocs.hashes:
        try:
            digest = hashlib.sha256(fp.read_bytes()).hexdigest().lower()
            if digest in iocs.hashes:
                _add(findings, "TRI016", rel, 1, f"File SHA-256 matched hash IOC: {digest}", rel)
        except OSError:
            pass

    try:
        text = fp.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return

    if base.endswith(".json") and base != "metadata.json":
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                _analyze_json_bundle(rel, parsed, iocs, findings)
                return
        except json.JSONDecodeError:
            pass

    lines = text.splitlines()
    if "cron" in low:
        _check_cron_lines(rel, lines, findings)
    elif base.endswith((".service", ".timer")) or "systemd" in low:
        _check_systemd_lines(rel, lines, findings)
    elif base in ("rc.local", ".bashrc", ".zshrc", ".profile") or "profile.d" in low or "startup" in base:
        _check_shell_startup_lines(rel, lines, findings)
    elif "authorized_keys" in base:
        _check_authorized_keys(rel, lines, findings)
    elif base.endswith(".plist") or "launchagent" in low or "launchdaemon" in low:
        _check_macos_plist(rel, lines, findings)
    elif "schtasks" in low or "run_keys" in low or "runkeys" in low or "windows_persist" in low or base.endswith(".reg"):
        _check_windows_persistence(rel, lines, findings)
    elif "listener" in low or "netstat" in low or "ss." in base or "lsof" in low:
        _check_listeners(rel, lines, findings)
    elif "suid" in low:
        _check_suid(rel, lines, findings)
    elif "writable" in low or "permissions" in low:
        _check_world_writable(rel, lines, findings)
    elif "history" in low:
        _check_history(rel, lines, findings)
    elif base.startswith("ps") or "process" in low:
        _check_processes(rel, lines, findings)

    _match_iocs_in_text(rel, lines, iocs, findings)


def analyze_snapshot(
    snapshot_path: str,
    ioc_paths: Sequence[str] = (),
    ignore_rules: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    root = Path(snapshot_path)
    if not root.exists():
        raise FileNotFoundError(f"Snapshot path not found: {snapshot_path}")

    iocs = load_iocs(ioc_paths)
    findings: List[Finding] = []
    artifacts_scanned = 0

    if root.is_file():
        _analyze_file(root, root.name, iocs, findings)
        artifacts_scanned = 1
    else:
        has_metadata = False
        has_manifest = False
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in (".git", "__pycache__"))
            for fname in sorted(filenames):
                fp = Path(dirpath) / fname
                rel = str(fp.relative_to(root)).replace("\\", "/")
                if fname.lower() == "metadata.json":
                    has_metadata = True
                if fname.lower() in ("manifest.sha256", "checksums.sha256", "sha256sums"):
                    has_manifest = True
                _analyze_file(fp, rel, iocs, findings)
                artifacts_scanned += 1
        if not has_metadata or not has_manifest:
            missing = []
            if not has_metadata:
                missing.append("metadata.json")
            if not has_manifest:
                missing.append("manifest.sha256")
            _add(
                findings,
                "TRI018",
                str(root.name),
                1,
                f"Snapshot bundle is missing provenance file(s): {', '.join(missing)}.",
                f"missing: {', '.join(missing)}",
            )

    if ignore_rules:
        upper = {r.upper() for r in ignore_rules}
        findings = [f for f in findings if f.rule_id.upper() not in upper]

    return {
        "snapshot": str(root),
        "artifacts_scanned": artifacts_scanned,
        "iocs_loaded": iocs.total(),
        "findings": sort_findings(findings),
    }
