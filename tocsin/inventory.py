"""Compare local versions with operator-supplied fixes for each release branch."""

import re
import tomllib
from dataclasses import dataclass, replace
from pathlib import Path

from .cve import CVE_ID
from .model import Item

VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.[0-9]{1,9}\.[0-9]{1,9}")
REFERENCE = re.compile(r"\bCVE-[0-9]{4}-[0-9]{4,}\b", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    cve: str
    target: str
    version: str
    fix: str | None

    @property
    def fixed(self) -> bool:
        if self.fix is None:
            return False
        return tuple(map(int, self.version.split("."))) >= tuple(map(int, self.fix.split(".")))

    def __str__(self) -> str:
        status = "review (no listed fix)"
        if self.fix:
            status = "fixed" if self.fixed else f"below fix {self.fix}"
        return f"{self.cve} {self.target} {self.version} — {status}"


def load(path: Path) -> list[Finding]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    rules = data.get("advisory")
    if set(data) != {"advisory"} or not isinstance(rules, list) or not rules:
        raise ValueError("expected one or more [[advisory]] entries")
    findings = []
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) != {"cve", "versions", "fixes"}:
            raise ValueError("each advisory needs cve, versions and fixes")
        cve, versions, fixes = rule["cve"], rule["versions"], rule["fixes"]
        if not isinstance(cve, str) or not CVE_ID.fullmatch(cve):
            raise ValueError("invalid CVE id")
        if not isinstance(versions, dict) or not versions or not isinstance(fixes, dict):
            raise ValueError(f"{cve} needs a nonempty versions table and a fixes table")
        for branch, fix in fixes.items():
            if not isinstance(fix, str) or not VERSION.fullmatch(fix) or fix.split(".")[0] != branch:
                raise ValueError(f"{cve} needs a numeric x.y.z fix on the stated branch")
        for target, version in versions.items():
            if not target.strip() or not isinstance(version, str) or not VERSION.fullmatch(version):
                raise ValueError(f"{cve} needs a target name and a numeric x.y.z version")
            findings.append(Finding(cve.upper(), target, version, fixes.get(version.split(".")[0])))
    return findings


def annotate(item: Item, findings: list[Finding]) -> Item:
    """Match all explicit CVEs without changing the advisory's identity or rank."""
    ids = {ref.upper() for ref in REFERENCE.findall(f"{item.id} {item.title}")}
    return replace(item, inventory=tuple(str(f) for f in findings if f.cve in ids))
