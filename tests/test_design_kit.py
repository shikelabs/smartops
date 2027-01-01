from pathlib import Path
from posixpath import dirname, join, normpath
import re
import shutil
import subprocess
import sys
from zipfile import ZipFile

import pytest

ROOT = Path(__file__).resolve().parents[1]
PAGES = ("design-review", "implementation-plan", "quick-start", "architecture-review", "host-inspections",
         "security-updates", "security-integrations")


def test_preview_gives_mobile_and_desktop_access_to_all_documents():
    source = (ROOT / "docs/wardfinch-preview.html").read_text()
    footer = source.split("<footer>", 1)[1].split("</footer>")[0]
    for name in PAGES:
        assert f'data-guide="{name}"' in footer
    for scene in ("inspections", "inventory", "advisories"):
        assert f"['{scene}'," in source
        for locale in ("en-US", "zh-CN"):
            image = f"wardfinch-{scene}-{locale}.png"
            assert (ROOT / "docs/images" / image).is_file()
            guide = (ROOT / "docs" / locale / "host-inspections.md").read_text()
            assert f"](../images/{image})" in guide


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
        images = {p for p in members if p.startswith("WardFinch/images/")}
        assert images == {f"WardFinch/images/{p.name}" for p in (ROOT / "docs/images").glob("wardfinch-*.png")}
        for lang in ("zh-CN", "en-US"):
            for layout in ("approval", "approval-mobile"):
                assert f"WardFinch/images/wardfinch-{layout}-{lang}.png" in images
        for name in ("wardfinch", "wardfinch-head", "wardfinch-reverse", "wardfinch-icon"):
            svg = (ROOT / "frontend_shared" / f"{name}.svg").read_bytes()
            assert kit.read(f"WardFinch/brand/{name}.svg") == svg
        for name in ("wardfinch", "wardfinch-art", "wardfinch-head", "wardfinch-reverse"):
            png = kit.read(f"WardFinch/brand/{name}.png")
            assert png[:8] == b"\x89PNG\r\n\x1a\n"
            assert int.from_bytes(png[16:20], "big") == int.from_bytes(png[20:24], "big") >= 1024
            assert png[25] == 6  # RGBA
        assert kit.read("WardFinch/brand/wardfinch-art.png") == (ROOT / "frontend_shared/wardfinch-art.png").read_bytes()
        sheet = kit.read("WardFinch/brand/preview.html").decode()
        for ext in ("svg", "png"):
            for name in ("wardfinch", "wardfinch-head", "wardfinch-reverse"):
                assert f'href="{name}.{ext}" download' in sheet
        assert 'href="wardfinch-icon.svg" download' in sheet
        assert "brand/wardfinch-reverse.svg" in kit.read("WardFinch/index.html").decode()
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
