"""Deterministic IOC loader for STIX 2.1 JSON, CSV, and newline-delimited indicator feeds."""

from __future__ import annotations

import csv
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Set

MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")
SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")

STIX_KV_RE = re.compile(
    r"([a-zA-Z0-9_-]+:[a-zA-Z0-9_.'\"-]+)\s*=\s*'([^']+)'"
)


@dataclass
class IOCSet:
    ips: Set[str] = field(default_factory=set)
    domains: Set[str] = field(default_factory=set)
    hashes: Set[str] = field(default_factory=set)
    urls: Set[str] = field(default_factory=set)

    def total(self) -> int:
        return len(self.ips) + len(self.domains) + len(self.hashes) + len(self.urls)

    def add_indicator(self, value: str, kind: str = "") -> None:
        v = value.strip()
        if not v or v.startswith("#"):
            return
        k = kind.strip().lower()
        if k in ("ip", "ipv4", "ipv6", "ipv4-addr", "ipv6-addr"):
            self.ips.add(v.lower())
            return
        if k in ("domain", "domain-name", "hostname", "fqdn"):
            self.domains.add(v.lower().rstrip("."))
            return
        if k in ("hash", "sha256", "sha-256", "sha1", "sha-1", "md5", "file-hash"):
            self.hashes.add(v.lower())
            return
        if k in ("url", "uri"):
            self.urls.add(v)
            return

        if v.startswith(("http://", "https://")):
            self.urls.add(v)
            return
        if SHA256_RE.match(v) or SHA1_RE.match(v) or MD5_RE.match(v):
            self.hashes.add(v.lower())
            return
        try:
            ipaddress.ip_address(v)
            self.ips.add(v.lower())
            return
        except ValueError:
            pass
        if DOMAIN_RE.match(v.rstrip(".")):
            self.domains.add(v.lower().rstrip("."))


def _parse_stix_pattern(pattern: str, iocs: IOCSet) -> None:
    for lhs, val in STIX_KV_RE.findall(pattern):
        lhs_l = lhs.lower()
        if lhs_l.startswith(("ipv4-addr:", "ipv6-addr:")):
            iocs.add_indicator(val, "ip")
        elif lhs_l.startswith("domain-name:"):
            iocs.add_indicator(val, "domain")
        elif lhs_l.startswith("url:"):
            iocs.add_indicator(val, "url")
        elif "hashes." in lhs_l:
            iocs.add_indicator(val, "hash")


def load_ioc_file(path: str, iocs: IOCSet) -> None:
    p = Path(path)
    text = p.read_text(encoding="utf-8", errors="replace").strip()
    if not text:
        return
    if p.suffix.lower() == ".json" or text.startswith("{") or text.startswith("["):
        data = json.loads(text)
        objs = data.get("objects", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
        for obj in objs:
            if not isinstance(obj, dict):
                continue
            otype = str(obj.get("type", "")).lower()
            if otype == "indicator" and isinstance(obj.get("pattern"), str):
                _parse_stix_pattern(obj["pattern"], iocs)
            elif otype in ("ipv4-addr", "ipv6-addr") and isinstance(obj.get("value"), str):
                iocs.add_indicator(obj["value"], "ip")
            elif otype == "domain-name" and isinstance(obj.get("value"), str):
                iocs.add_indicator(obj["value"], "domain")
            elif otype == "url" and isinstance(obj.get("value"), str):
                iocs.add_indicator(obj["value"], "url")
            elif otype == "file" and isinstance(obj.get("hashes"), dict):
                for hv in obj["hashes"].values():
                    if isinstance(hv, str):
                        iocs.add_indicator(hv, "hash")
            elif "value" in obj and isinstance(obj["value"], str):
                iocs.add_indicator(obj["value"], str(obj.get("type", "")))
        return

    if p.suffix.lower() == ".csv":
        reader = csv.DictReader(text.splitlines())
        if reader.fieldnames:
            fields = {f.strip().lower(): f for f in reader.fieldnames if f}
            val_col = fields.get("value") or fields.get("indicator") or fields.get("ioc")
            type_col = fields.get("type") or fields.get("kind") or fields.get("category")
            if val_col:
                for row in reader:
                    iocs.add_indicator(row.get(val_col, ""), row.get(type_col, "") if type_col else "")
                return
        for row_list in csv.reader(text.splitlines()):
            if not row_list or row_list[0].strip().startswith("#"):
                continue
            if len(row_list) >= 2:
                iocs.add_indicator(row_list[1], row_list[0])
            else:
                iocs.add_indicator(row_list[0])
        return

    for line in text.splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            iocs.add_indicator(s)


def load_iocs(paths: Iterable[str]) -> IOCSet:
    iocs = IOCSet()
    for p in paths:
        load_ioc_file(p, iocs)
    return iocs
