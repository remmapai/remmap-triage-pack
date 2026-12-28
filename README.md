> **Archived — Consolidated into Flagship [`remmapai/remmap`](https://github.com/remmapai/remmap) (`v0.14.0+`)**
>
> All rules, detection logic, and capabilities from `remmap-triage-pack` are now built directly into the unified modular [`remmap`](https://github.com/remmapai/remmap) CLI and MCP server via `remmap triage (runtime module)`.
> Install once: `pip install remmap` or `brew install remmapai/tap/remmap`.

# remmap-triage-pack

Safe, **100% read-only** first-responder cyber triage checklists and offline incident snapshot & IOC verifier for Linux, macOS, Windows, and cloud/container environments.

> **Safety Scope:** All checklists and guidance in `remmap-triage-pack` are strictly limited to read-only evidence preservation, offline snapshot verification, and structured incident handoff notes. It intentionally excludes live containment, remediation, or host state changes.

## Features

- **Pure Python 3.9+ stdlib** (zero runtime dependencies, 100% offline)
- **18 deterministic triage rules (`TRI001`–`TRI018`)** analyzing exported snapshots for persistence (cron, systemd, rc.local/profile.d, SSH `authorized_keys`, macOS LaunchAgents/LaunchDaemons, Windows Run keys/Scheduled Tasks), suspicious listeners, unexpected SUID/world-writable paths, encoded/reverse-shell history, log-tampering indicators, temp/deleted binaries, and evidence provenance
- **Deterministic IOC matching** against **STIX 2.1 JSON**, **CSV**, and **newline-delimited** feeds (IPs, domains, SHA-256/SHA-1/MD5 hashes, URLs)
- **Structured read-only first-responder checklists** for Linux, macOS, Windows, and cloud/containers (Markdown, JSON, text) plus an agent-ready `SKILL.md` pack
- **Multiple output formats:** text, JSON, Markdown, and **SARIF 2.1.0**
- **Offline read-only stdio MCP server** (`remmap-triage-pack --mcp` / `remmap-triage-pack-mcp`)

## Quick start

```bash
# PyPI
pip install remmap-triage-pack

# Homebrew (macOS / Linux)
brew install remmapai/tap/remmap-triage-pack

# Scoop (Windows)
scoop bucket add remmap https://github.com/remmapai/scoop-bucket
scoop install remmap/remmap-triage-pack

# Analyze an exported incident snapshot directory with a STIX 2.1 IOC bundle
remmap-triage-pack analyze ./examples/suspicious-snapshot --ioc ./examples/sample-iocs.stix.json

# Export SARIF 2.1.0 report
remmap-triage-pack analyze ./examples/suspicious-snapshot --format sarif --output triage.sarif

# Print a strictly read-only first-responder checklist
remmap-triage-pack checklist linux --format markdown

# List all 18 rules
remmap-triage-pack list-rules

# Start offline stdio MCP server
remmap-triage-pack --mcp
```

## License

MIT — see [LICENSE](LICENSE). Built by [RemMap](https://remmap.com/tools).

- Maintainer: RemMap (`contact@remmap.com`)
- Tools: https://remmap.com/tools
