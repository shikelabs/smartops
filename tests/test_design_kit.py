from pathlib import Path
from posixpath import dirname, join, normpath
import re
import shutil
import subprocess
import sys
from zipfile import ZipFile

import pytest

ROOT = Path(__file__).resolve().parents[1]
PAGES = ("design-review", "implementation-plan", "quick-start")


def test_preview_gives_mobile_and_desktop_access_to_all_three_documents():
    source = (ROOT / "docs/wardfinch-preview.html").read_text()
    footer = source.split("<footer>", 1)[1].split("</footer>")[0]
    for name in PAGES:
        assert f'data-guide="{name}"' in footer


@pytest.mark.skipif(not shutil.which("pandoc"), reason="Building the offline documentation requires Pandoc")
def test_offline_kit_contains_only_portable_documents_and_design_assets(tmp_path):
    output = tmp_path / "review.zip"
    subprocess.run(
        [sys.executable, ROOT / "scripts/build_design_kit.py", "--output", output],
        cwd=tmp_path,
        check=True,
    )
    with ZipFile(output) as kit:
        assert kit.testzip() is None
        members = set(kit.namelist())
        assert len(members) == len(kit.namelist())
        assert len([p for p in members if p.startswith("WardFinch/images/")]) == 27
        assert kit.read("WardFinch/brand/wardfinch.svg") == (ROOT / "frontend_shared/wardfinch.svg").read_bytes()
        assert "WardFinch/brand/wardfinch.png" in members
        assert "WardFinch/brand/preview.html" in members
        assert 'data-format="html"' in kit.read("WardFinch/index.html").decode()
        for lang in ("en-US", "zh-CN"):
            for name in PAGES:
                prefix = f"WardFinch/{lang}/{name}"
                assert prefix + ".md" in members
                page = kit.read(prefix + ".html").decode()
                assert f'<html lang="{lang}">' in page
                assert "WardFinch" in page and "<h1" in page and "<h2" in page
                assert "<script" not in page and "flowchart LR" not in page
                if name == "design-review":
                    assert 'class="flow"' in page and "Supervisor" in page
                if name == "quick-start":
                    assert "verify --require-signed" in page and "docs/wardfinch-preview" not in page
        for name in members:
            assert name.startswith("WardFinch/") and normpath(name) == name
            assert Path(name).suffix in {".md", ".html", ".css", ".png", ".svg"}
            if name.endswith((".md", ".html")):
                content = kit.read(name).decode()
                assert not re.search(r'(?:src|srcset)="(?:https?:)?//', content)
                for pair in re.findall(r'(?:href|src)="([^"]+)"|\]\(([^)]+)\)', content):
                    target = "".join(pair).split("#")[0]
                    if target and not target.startswith("https://"):
                        assert normpath(join(dirname(name), target)) in members, (name, target)
