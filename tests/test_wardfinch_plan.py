from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]


def test_bilingual_roadmap_is_linked_and_tracks_the_same_work():
    index = (ROOT / "aiops_execution_plan_v1.0.md").read_text()
    versions = []
    for locale in ("zh-CN", "en-US"):
        relative = f"docs/{locale}/implementation-plan.md"
        assert relative in index
        plan = (ROOT / relative).read_text()
        assert "WardFinch" in plan and "wardfinch" in plan and "V2.0" in plan
        tasks = re.findall(r"^\| (WF-\d+) \| (P[01]) \| ([a-z]+) \|", plan, re.M)
        assert [task[0] for task in tasks] == [f"WF-{i:02d}" for i in range(1, 13)]
        versions.append(tasks)
    assert versions[0] == versions[1]


def test_both_plans_record_branch_progress_and_rollback_boundaries():
    for lang in ("zh-CN", "en-US"):
        plan = (ROOT / "docs" / lang / "implementation-plan.md").read_text()
        for n in range(1, 9):
            assert re.search(rf"^\| WF-{n:02d} \| P0 \| (?:partial|verified) \|", plan, re.M)
        assert "c14e5f9a827d" in plan and "d31b60a574ef" in plan
        assert "tests/test_wardfinch_investigation.py" in plan
        assert "SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE" in plan


def test_bilingual_design_and_first_inspection_can_be_followed_from_readmes():
    for locale, readme in (("zh-CN", "README_cn.md"), ("en-US", "README.md")):
        root = ROOT / "docs" / locale
        home = (ROOT / readme).read_text()
        plan = (root / "implementation-plan.md").read_text()
        assert "wardfinch-preview.html" in home and "wardfinch-preview.html" in plan
        assert (ROOT / "docs" / "wardfinch-preview.html").is_file()
        assert "a4c9f71d258b" in plan
        assert "a15d79ef238c" in plan and "SMARTOPS_DIAGNOSIS_LOCALE" in plan
        assert "e3d8c51b9f62" in plan and "tests/test_wardfinch_baselines.py" in plan
        assert "f56a12c4d379" in plan and "tests/test_wardfinch_reviews.py" in plan
        assert "| WF-11 | P0 | partial |" in plan and "tests/test_wardfinch_analysis.py" in plan
        assert "| WF-12 | P0 | partial |" in plan
        assert "| WF-09 | P1 | partial |" in plan
        for page in ("design-review.md", "quick-start.md"):
            assert f"docs/{locale}/{page}" in home
            assert f"]({page})" in plan
            source = (root / page).read_text()
            assert "WardFinch" in source
            for target in re.findall(r"\]\(([^)]+)\)", source):
                if not target.startswith(("https:", "http:", "#")):
                    assert (root / target.split("#")[0]).is_file(), target
        review = (root / "design-review.md").read_text()
        for word in ("ARTEX", "cert.europa.eu", "get_agent_dispatcher", "agent-runtime", "agent-actions",
                     "Observation", "Detection", "Supervisor", "Diagnosis", "Approval", "Execution", "Interaction",
                     "off", "shadow", "diagnosis", "active", "wardfinch.svg"):
            assert word in review
        for section in ("setup", "coverage", "brief", "review", "baseline", "listeners", "install", "rules", "runtime", "login", "mfa", "risk", "analysis"):
            assert f"wardfinch-{section}-{locale}.png" in review
        assert "wardfinch-sign-in-report.png" in review
        assert "tests/verify_postgres_restore.py" in review
        guide = (root / "quick-start.md").read_text()
        assert "SMARTOPS_DIAGNOSIS_LOCALE" in guide
        for item in ("mfa-enable", "mfa-rotate", "mfa-disable", "wardfinch-v1"):
            assert item in guide
        for revision in ("f30ec254d80a", "6cb08a2b417e"):
            assert revision in plan
        for item in ("verify --require-signed", "check", "health", "--cloud-url", "--public-url", "--lang", "linux_basic_collect", "linux_file_integrity", "linux_tcp_listeners", "/etc/hosts",
                     "/etc/ssh/sshd_config", "/etc/smartops/center.env",
                     "SMARTOPS_CENTER_ADMIN_PASSWORD", "SMARTOPS_AGENT_RUNTIME_MODE", "SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE"):
            assert item in guide


def test_console_error_paths_translate_failures_without_displaying_upstream_diagnostics():
    center = (ROOT / "center/frontend/src/main.tsx").read_text()
    cloud = ROOT / "cloud/frontend/src"
    assert "return detail;" not in center
    assert "detail.replace('SSH command failed:'" not in center
    for file in ("main.tsx", "ModelGateway.tsx"):
        source = (cloud / file).read_text()
        assert "from './api'" in source
        assert "String(body.detail" not in source
    shared = (cloud / "api.ts").read_text()
    assert "throw new Error(detail)" not in shared
    assert "smartops-auth-expired" in shared
