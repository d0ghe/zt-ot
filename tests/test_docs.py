"""The documents name settings, reasons and places. Those have to exist."""

import re
from pathlib import Path

import pytest

from pdp import policy

ROOT = Path(__file__).parent.parent
DOCS = {path.name: path.read_text(encoding="utf-8") for path in (ROOT / "docs").glob("*.md")}
CODE = "".join(path.read_text(encoding="utf-8") for part in ("pdp", "pep") for path in (ROOT / part).glob("*.py"))


def test_every_setting_is_documented_and_every_documented_setting_exists():
    # Settings are read as env["ZT_X"] or env.get("ZT_X").
    read = set(re.findall(r'env(?:iron)?(?:\.get\(|\[)"(ZT_\w+)"', CODE))
    compose = set(re.findall(r"\$\{(ZT_\w+)", (ROOT / "docker-compose.yml").read_text(encoding="utf-8")))
    tables = DOCS["ARCHITECTURE.md"].partition("\n## Settings\n")[2].partition("\n## ")[0]
    assert len(read) > 20
    assert set(re.findall(r"ZT_\w+", tables)) == read | compose
    for text in DOCS.values():
        assert set(re.findall(r"\bZT_[A-Z_]+\b", text)) <= read | compose


def test_monitored_reasons_are_documented_exactly():
    section = DOCS["FIELD-ACCESS.md"].partition("### What monitor mode lets through\n")[2].partition("\n### ")[0]
    rows = [line.split("|")[1] for line in section.splitlines() if line.startswith("| `")]
    assert set(re.findall(r"`(\w+)`", "".join(rows))) == policy.MONITORED_REASONS


def test_reasons_in_the_decision_table_exist():
    section = DOCS["ARCHITECTURE.md"].partition("## How the PDP decides\n")[2].partition("\n## ")[0]
    reasons = {
        reason
        for line in section.splitlines()
        if line.startswith("| ")
        for reason in re.findall(r"`(\w+)`", line.split("|")[2])
    }
    assert policy.MONITORED_REASONS <= reasons
    # The two families that the code puts together from a state.
    built = {f"session_{state}" for state in ("closed", "killed", "expired")} | {"approval_denied"}
    assert all(f'"{reason}"' in CODE for reason in reasons - built)


def anchor(heading):
    return re.sub(r"[^\w\- ]", "", heading.lower()).strip().replace(" ", "-")


def test_the_readme_leads_somewhere():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    targets = [target for target in re.findall(r"\]\(([^)]+)\)", text) if not target.startswith("https://")]
    for target in targets:
        file, _, place = target.partition("#")
        assert (ROOT / file).is_file(), target
        assert not place or place in map(anchor, re.findall(r"^#+ (.+)$", DOCS[Path(file).name], re.MULTILINE)), target
    assert {f"docs/{name}" for name in DOCS} <= set(targets)  # it names every document


@pytest.mark.parametrize("name", sorted(DOCS))
def test_links_and_paths_lead_somewhere(name):
    text = DOCS[name]
    for target in re.findall(r"\]\(([^)]+)\)", text):
        file, _, place = target.partition("#")
        file = file or name  # a place in the same document
        assert file in DOCS, target
        headings = re.findall(r"^#+ (.+)$", DOCS[file], re.MULTILINE)
        assert not place or place in map(anchor, headings), target
    for path in re.findall(r"`((?:pdp|pep|ui|lab|docs|ids|tls)/[\w./-]*)[` ]", text):
        assert (ROOT / path).exists(), path
