"""Stage offline installer guides or build the full review archive with Pandoc."""

import argparse
from html import escape
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
MANUALS = ("quick-start", "host-inspections", "security-updates", "security-integrations")
PAGES = ("design-review", "architecture-review", "implementation-plan", *MANUALS)

# A readable alternative to a browser-side Mermaid runtime. The source diagram
# remains in the Markdown edition. Only the static HTML edition uses this list.
FLOW = (
    (
        "Observation → Detection",
        "按授权采集，生成本地证据与事件。",
        "Collect authorized evidence and record incidents locally.",
    ),
    (
        "Supervisor ⇄ Diagnosis",
        "只读补采最多两轮，核对证据版本。",
        "Allow up to two read-only follow-ups and check the evidence version.",
    ),
    (
        "Approval → Interaction",
        "在控制台发起审批。群通知只提醒审批人登录。",
        "Request a review in the console. Group alerts prompt reviewers to sign in.",
    ),
    (None, "拒绝或过期只记审计，批准后仍要重验。", "Audit rejections and expiry. Revalidate even after approval."),
    (
        "Execution Verification",
        "受控执行、复核并审计，隔离结果不明的动作。",
        "Run, verify and audit. Isolate uncertain outcomes.",
    ),
)


def portable_source(source: str) -> str:
    # Keep the original reference labels, without packaging the source tree or
    # creating broken links to the historical plan and internal implementation.
    source = source.replace("../../frontend_shared/wardfinch", "../brand/wardfinch")
    source = re.sub(
        r"\[([^\]]+)\]\((?:\.\./\.\./[^)]+|\.\./agent_architecture\.md|agent-architecture\.md|release\.md)\)",
        r"\1", source,
    )
    return (
        source.replace("../wardfinch-preview.html", "../index.html")
        .replace("docs/wardfinch-preview.html", "index.html")
        .replace("在本地仓库中", "在解压后的目录中")
        .replace("from the local checkout", "from the extracted folder")
    )


def render_page(source: str, lang: str, name: str) -> str:
    zh = lang == "zh-CN"
    title = escape(source.splitlines()[0].removeprefix("# "))
    home = "界面预览" if zh else "UI tour"
    source = re.sub(r"\.md\)", ".html)", source)
    source = re.sub(r"```mermaid\n.*?\n```", "WARDFINCHFLOW", source, flags=re.S)
    # Plain command blocks are easy to select and copy, including offline.
    body = subprocess.run(
        ["pandoc", "--sandbox", "--from=gfm-raw_html-autolink_bare_uris", "--to=html5", "--wrap=none"],
        text=True,
        input=source.replace("```sh\n", "```\n"),
        capture_output=True,
        check=True,
    ).stdout
    if name == "design-review":
        decision = "人工批准" if zh else "Human decision"
        steps = "".join(
            f"<li><strong>{role or decision}</strong><span>{cn if zh else en}</span></li>" for role, cn, en in FLOW
        )
        body = body.replace("<p>WARDFINCHFLOW</p>", f'<ol class="flow">{steps}</ol>')
    sections = "".join(
        f'<a href="#{anchor}">{heading}</a>' for anchor, heading in re.findall(r'<h2 id="([^"]+)">(.*?)</h2>', body)
    )
    return f"""<!doctype html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src 'self' file:; style-src 'self' file:; base-uri 'none'; form-action 'none'">
<title>{title}</title>
<link rel="icon" href="../brand/wardfinch-icon.svg">
<link rel="stylesheet" href="../brand/reading.css">
</head>
<body>
<header><nav>
<a href="../index.html#{lang}/brief"><img src="../brand/wardfinch-reverse.svg" alt="" width="32" height="32"> WardFinch · {home}</a>
<a href="{name}.md" download>Markdown ↓</a>
</nav></header>
<main><nav>{sections}</nav><article>{body}</article></main>
</body></html>
"""


def stage_install_guides(output: Path) -> None:
    """Include the tour and its linked examples without internal review documents."""
    tour = (DOCS / "wardfinch-preview.html").read_text()
    tour = tour.replace("../frontend_shared/wardfinch", "brand/wardfinch")
    tour = re.sub(
        r'<a data-guide="([\w-]+)"></a>',
        lambda match: match.group() if match[1] in MANUALS else "",
        tour,
    )
    tour = tour.replace('<a class="mark" href="brand/preview.html"></a>', "")
    (output / "brand").mkdir(parents=True)
    (output / "images").mkdir()
    (output / "wardfinch-preview.html").write_text(tour)
    for filename in ("wardfinch-reverse.svg", "wardfinch-icon.svg"):
        shutil.copyfile(ROOT / "frontend_shared" / filename, output / "brand" / filename)

    scenes = re.findall(r"^  \['([a-z-]+)',", tour, re.M)
    if not {"brief", "setup"} <= set(scenes):
        raise ValueError("Missing guided installation screens")
    images = set()
    for locale in ("zh-CN", "en-US"):
        (output / locale).mkdir()
        for name in MANUALS:
            guide = DOCS / locale / f"{name}.md"
            shutil.copyfile(guide, output / locale / guide.name)
            images.update(re.findall(r"\]\(\.\./images/(wardfinch-[a-zA-Z0-9-]+\.png)\)", guide.read_text()))
        for scene in scenes:
            suffix = "" if scene == "sign-in-report" else f"-{locale}"
            images.add(f"wardfinch-{scene}{suffix}.png")
    for filename in sorted(images):
        shutil.copyfile(DOCS / "images" / filename, output / "images" / filename)


def build(output: Path) -> None:
    def add(filename: str, data: str | bytes) -> None:
        # Fixed timestamps and file modes keep the archive reproducible.
        entry = ZipInfo(f"WardFinch/{filename}")
        entry.external_attr = 0o100644 << 16
        kit.writestr(entry, data, compress_type=ZIP_DEFLATED, compresslevel=7)

    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as directory:
        archive = Path(directory) / "review.zip"
        with ZipFile(archive, "w") as kit:
            home = (DOCS / "wardfinch-preview.html").read_text()
            home = home.replace("../frontend_shared/wardfinch", "brand/wardfinch")
            add("index.html", home.replace('data-format="md"', 'data-format="html"'))
            brand = (DOCS / "brand/preview.html").read_text()
            brand = brand.replace("../../frontend_shared/wardfinch", "wardfinch")
            brand = brand.replace("../wardfinch-preview.html", "../index.html")
            add("brand/preview.html", brand.replace("design-review.md", "design-review.html"))
            for name in ("wardfinch", "wardfinch-head", "wardfinch-reverse", "wardfinch-icon"):
                add(f"brand/{name}.svg", (ROOT / f"frontend_shared/{name}.svg").read_bytes())
            add("brand/wardfinch-art.png", (ROOT / "frontend_shared/wardfinch-art.png").read_bytes())
            for filename in ("wardfinch.png", "wardfinch-head.png", "wardfinch-reverse.png", "reading.css"):
                add(f"brand/{filename}", (DOCS / "brand" / filename).read_bytes())
            for image in sorted((DOCS / "images").glob("wardfinch-*.png")):
                add(f"images/{image.name}", image.read_bytes())
            for lang in ("zh-CN", "en-US"):
                for name in PAGES:
                    source = portable_source((DOCS / lang / f"{name}.md").read_text())
                    add(f"{lang}/{name}.md", source)
                    add(f"{lang}/{name}.html", render_page(source, lang, name))
        archive.replace(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    destination = parser.add_mutually_exclusive_group()
    destination.add_argument("--output", type=Path, default=ROOT / "dist/WardFinch-Design-Kit.zip")
    destination.add_argument("--install-guides", type=Path, help="Stage customer documentation without Pandoc")
    args = parser.parse_args()
    if args.install_guides:
        stage_install_guides(args.install_guides)
        raise SystemExit(0)
    if not shutil.which("pandoc"):
        parser.error("Install Pandoc to build the offline review archive.")
    if args.output.suffix.lower() != ".zip":
        parser.error("--output must end in .zip")
    build(args.output)
    print(args.output)
