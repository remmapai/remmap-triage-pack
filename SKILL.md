---
name: remmap-triage-pack
description: Strictly read-only first-responder cyber triage checklists (evidence preservation, offline snapshot verification, structured handoff) and offline incident snapshot & STIX/CSV IOC verifier.
---

# remmap-triage-pack

Strictly read-only first-responder triage checklists and offline incident snapshot analyzer for Linux, macOS, Windows, and cloud/container exports.

## Safety boundary

- Strictly limited to **read-only evidence preservation**, **offline snapshot verification**, and **structured handoff notes**.
- Never issue live containment, remediation, or host state-change commands from this pack; preserve all original artifacts unmodified and escalate verified findings to incident response leads.

## Commands

```bash
# Print read-only triage checklist (linux | macos | windows | cloud-container | all)
remmap-triage-pack checklist linux --format markdown

# Analyze an exported snapshot directory or JSON bundle offline
remmap-triage-pack analyze ./snapshot-dir --ioc ./iocs.stix.json --format markdown

# Start offline read-only stdio MCP server
remmap-triage-pack --mcp
```
