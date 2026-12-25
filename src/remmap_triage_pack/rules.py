"""Rule definitions and finding model for remmap-triage-pack."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict, List

SEVERITY_ORDER = {"error": 3, "warning": 2, "info": 1}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    platform: str
    category: str
    description: str
    handoff_note: str


@dataclass
class Finding:
    rule_id: str
    severity: str
    platform: str
    artifact: str
    line: int
    message: str
    evidence: str = ""
    handoff_note: str = ""

    def fingerprint(self) -> str:
        norm = " ".join(self.evidence.split())[:120]
        return f"{self.rule_id}|{self.artifact}|{norm}"

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint()
        return d


RULES_LIST: List[Rule] = [
    Rule(
        id="TRI001",
        title="Suspicious cron persistence indicator",
        severity="error",
        platform="linux",
        category="persistence",
        description="Cron entry references temporary/hidden execution paths, remote download pipes, or encoded/reverse-shell commands.",
        handoff_note="Record the full crontab file path, mtime, SHA-256 hash, and owning user in the incident handoff log.",
    ),
    Rule(
        id="TRI002",
        title="Suspicious systemd unit or timer persistence",
        severity="error",
        platform="linux",
        category="persistence",
        description="Systemd service or timer ExecStart/ExecStartPre launches binaries from temporary directories or executes obfuscated shell one-liners.",
        handoff_note="Preserve the full unit file, symlink targets, and journald entries for this unit before escalating.",
    ),
    Rule(
        id="TRI003",
        title="Suspicious shell startup or rc.local persistence",
        severity="warning",
        platform="linux",
        category="persistence",
        description="Shell initialization script (/etc/rc.local, /etc/profile.d, .bashrc, .zshrc) contains remote execution, LD_PRELOAD hijacking, or encoded payloads.",
        handoff_note="Capture the unmodified startup script and its file metadata (stat output and SHA-256) for forensic review.",
    ),
    Rule(
        id="TRI004",
        title="Suspicious SSH authorized_keys entry",
        severity="warning",
        platform="linux",
        category="persistence",
        description="SSH authorized_keys file includes a forced command= executing downloads/shells/encoded payloads or unusual tunneling options.",
        handoff_note="Document the key fingerprint, comment, file owner, and mtime in the handoff notes without modifying the file.",
    ),
    Rule(
        id="TRI005",
        title="Suspicious macOS LaunchAgent or LaunchDaemon persistence",
        severity="error",
        platform="macos",
        category="persistence",
        description="LaunchAgent/LaunchDaemon plist invokes executables from /tmp, /private/tmp, /Users/Shared, or runs curl/osascript/base64 one-liners.",
        handoff_note="Preserve the plist file and referenced binary's SHA-256 and code-signing status (codesign -dv) for escalation.",
    ),
    Rule(
        id="TRI006",
        title="Suspicious Windows Run key or Scheduled Task persistence",
        severity="error",
        platform="windows",
        category="persistence",
        description="Exported Windows Run/RunOnce registry value or Scheduled Task invokes encoded PowerShell, LOLBins (mshta/rundll32/regsvr32/certutil), or Temp/Public binaries.",
        handoff_note="Record the exact registry path or task XML, creation timestamp, and target executable hash in the handoff bundle.",
    ),
    Rule(
        id="TRI007",
        title="Unexpected or high-risk listening network socket",
        severity="warning",
        platform="all",
        category="network",
        description="Exported socket table shows a wildcard listener on a high-risk port or owned by a shell, netcat, or temporary-path binary.",
        handoff_note="Correlate the listening PID with the process snapshot, command line, and open file descriptors.",
    ),
    Rule(
        id="TRI008",
        title="Unexpected SUID/SGID binary",
        severity="warning",
        platform="linux",
        category="privilege",
        description="SUID/SGID inventory lists a binary in a non-standard path (/tmp, /home, /var/tmp) or a high-risk interpreter/editor with SUID set.",
        handoff_note="Record the binary path, permissions, owner, package provenance (dpkg -S / rpm -qf), and SHA-256 hash.",
    ),
    Rule(
        id="TRI009",
        title="World-writable sensitive path or executable",
        severity="warning",
        platform="linux",
        category="permissions",
        description="Exported permissions snapshot contains world-writable entries in sensitive system directories (/etc, /usr/bin, /usr/local/bin, cron, LaunchDaemons).",
        handoff_note="Document affected paths and file timestamps for post-triage configuration review.",
    ),
    Rule(
        id="TRI010",
        title="Encoded or obfuscated command in shell history",
        severity="error",
        platform="all",
        category="execution",
        description="Shell history snapshot contains base64-decoded execution, PowerShell -EncodedCommand, or obfuscated eval chains.",
        handoff_note="Preserve the full raw history file and correlate line timestamps with authentication and process logs.",
    ),
    Rule(
        id="TRI011",
        title="Reverse-shell or remote-download execution indicator",
        severity="error",
        platform="all",
        category="execution",
        description="Shell history or process list contains /dev/tcp reverse shell, nc -e, mkfifo pipe shell, socat exec, or curl/wget piped to shell.",
        handoff_note="Capture the full command line, parent PID, user context, and network flow timestamps for incident response escalation.",
    ),
    Rule(
        id="TRI012",
        title="Log-tampering or history-clearing indicator",
        severity="warning",
        platform="all",
        category="anti-forensics",
        description="Shell history contains commands consistent with clearing audit logs or shell history (history -c, unset HISTFILE, wevtutil cl, truncating /var/log).",
        handoff_note="Flag potential evidence-integrity gap prominently in handoff notes and check centralized/remote log copies.",
    ),
    Rule(
        id="TRI013",
        title="Process executing from temporary or deleted binary path",
        severity="warning",
        platform="all",
        category="execution",
        description="Process snapshot shows a running process whose binary resides in /tmp, /dev/shm, /var/tmp, Users\\Public, %TEMP%, or is marked (deleted).",
        handoff_note="Note PID, PPID, user, start time, and executable path for forensic memory/artifact preservation.",
    ),
    Rule(
        id="TRI014",
        title="IOC match: IP address",
        severity="error",
        platform="all",
        category="ioc-match",
        description="Snapshot artifact matched an IP address indicator from the supplied STIX 2.1, CSV, or newline IOC feed.",
        handoff_note="Record the matching artifact, line context, and IOC source feed in the structured handoff report.",
    ),
    Rule(
        id="TRI015",
        title="IOC match: Domain name",
        severity="error",
        platform="all",
        category="ioc-match",
        description="Snapshot artifact matched a domain indicator from the supplied STIX 2.1, CSV, or newline IOC feed.",
        handoff_note="Record the matching artifact, line context, and IOC source feed in the structured handoff report.",
    ),
    Rule(
        id="TRI016",
        title="IOC match: File hash",
        severity="error",
        platform="all",
        category="ioc-match",
        description="Snapshot artifact or file SHA-256 matched a hash indicator (SHA-256/SHA-1/MD5) from the supplied IOC feed.",
        handoff_note="Preserve the matching artifact with its full hash chain and escalate to the incident response lead.",
    ),
    Rule(
        id="TRI017",
        title="IOC match: URL",
        severity="error",
        platform="all",
        category="ioc-match",
        description="Snapshot artifact matched a URL indicator from the supplied STIX 2.1, CSV, or newline IOC feed.",
        handoff_note="Record the matching artifact, surrounding log lines, and IOC source feed in the handoff notes.",
    ),
    Rule(
        id="TRI018",
        title="Snapshot evidence provenance metadata missing",
        severity="info",
        platform="all",
        category="provenance",
        description="Snapshot directory is missing collection metadata (metadata.json) or SHA-256 integrity manifest (manifest.sha256).",
        handoff_note="Generate a read-only SHA-256 manifest and record UTC collection timestamp, collector version, and host OS before transferring the snapshot.",
    ),
]

RULES: Dict[str, Rule] = {r.id: r for r in RULES_LIST}


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.artifact, f.line, f.rule_id),
    )
