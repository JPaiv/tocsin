from datetime import datetime, timezone
from pathlib import Path

import pytest

from tocsin import inventory, slack
from tocsin.__main__ import main
from tocsin.model import Item, Section

RULE = """
[[advisory]]
cve = "CVE-2026-1234"
fixes = { 7 = "7.10.02", 8 = "8.0.5" }
versions = { "pool <a>" = "7.9.99", b = "7.10.2", c = "8.0.6", d = "9.0.0" }
"""


def test_offline(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "inventory.toml"
    path.write_text(RULE)
    args = ["--check-inventory", str(path), "--config", str(tmp_path / "missing")]
    assert main(args) == 2
    output = capsys.readouterr().out
    assert "below fix 7.10.02" in output
    assert output.count("— fixed") == 2
    assert "review (no listed fix)" in output
    path.write_text(RULE.replace("7.9.99", "7.11.0").replace("9.0.0", "8.0.5"))
    assert main(args) == 0


@pytest.mark.parametrize("bad", ["", RULE.replace("7.10.02", "8.10.02"), RULE.replace("9.0.0", "9.0.0-rc")])
def test_invalid(tmp_path: Path, bad: str) -> None:
    path = tmp_path / "inventory.toml"
    path.write_text(bad)
    assert main(["--check-inventory", str(path)]) == 1


def test_digest(tmp_path: Path) -> None:
    path = tmp_path / "inventory.toml"
    path.write_text(RULE)
    findings = inventory.load(path)
    item = Item("CVE-2026-12345", "unrelated", "https://example.org", datetime.now(timezone.utc))
    assert inventory.annotate(item, findings) == item
    article = Item(item.id, "Also cve-2026-1234", item.link, item.published)
    annotated = inventory.annotate(article, findings)
    assert annotated.id == item.id
    payload = slack.build_payload("Digest", [Section("News", [annotated])])
    assert "pool &lt;a&gt; 7.9.99" in slack.as_text(payload)
