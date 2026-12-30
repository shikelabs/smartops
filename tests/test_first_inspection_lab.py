"""Exercise isolation before the opt-in, real Docker rehearsal starts."""

from pathlib import Path
import subprocess

import pytest
import yaml

import verify_first_inspection as lab


ROOT = Path(__file__).resolve().parents[1]
IMAGE_ID = "sha256:" + "a" * 64


def package(tmp_path, role):
    directory = tmp_path / f"package-{role}"
    (directory / "images").mkdir(parents=True)
    compose = yaml.safe_load((ROOT / f"deploy/docker-compose/docker-compose.{role}.yaml").read_text())
    names = set()
    for service in compose["services"].values():
        service["image"] = service["image"].split("@")[0]
        service["pull_policy"] = "never"
        names.add(service["image"].replace("${SMARTOPS_IMAGE_TAG:-latest}", "lab"))
    (directory / "compose.yaml").write_text(yaml.safe_dump(compose))
    (directory / "images/identities").write_text("".join(f"{IMAGE_ID} {ref}\n" for ref in sorted(names)))
    template = (ROOT / f"deploy/release/{role}.env.example").read_text()
    (directory / "bundle.env").write_text(template.replace("VERSION_PLACEHOLDER", "lab"))
    (directory / "manifest.yaml").write_text(yaml.safe_dump({
        "platform": role, "version": "lab", "image_inventory": "verified", "signed": True,
        "images": sorted(names), "architecture": "amd64",
    }))
    return directory


@pytest.mark.parametrize("role", ["center", "cloud"])
def test_uses_only_packaged_local_images_private_networks_and_fresh_credentials(tmp_path, monkeypatch, role):
    monkeypatch.setattr(lab, "image_id", lambda ref: IMAGE_ID)
    monkeypatch.setenv("POSTGRES_PASSWORD", "must-not-inherit")
    monkeypatch.setenv("DOCKER_HOST", "tcp://other.invalid")
    project = lab.Project(package(tmp_path, role), role, tmp_path, "wf-test")
    site = (tmp_path / role / "site.env").read_text()
    assert "must-not-inherit" not in site and "generate-on-install" not in site
    assert "SMARTOPS_AUTH_DISABLED=0" in site and "SMARTOPS_REMOTE_WRITES_ENABLED=0" in site
    assert "SMARTOPS_CLOUD_URL=http://cloud-frontend" in site
    compose = yaml.safe_load((tmp_path / role / "compose.yaml").read_text())
    for name, network in compose["networks"].items():
        if name == "handoff" and role == "center":
            assert network == {"name": "wf-test-handoff", "external": True}
        else:
            assert network["internal"] is True
    for service in compose["services"].values():
        assert "ports" not in service and service["pull_policy"] == "never"
        assert service["image"] == IMAGE_ID
    participants = {name for name, service in compose["services"].items() if "handoff" in service.get("networks", [])}
    assert participants == {"center-backend" if role == "center" else "cloud-frontend"}
    assert ("checkhost" in compose["services"]) == (role == "center")
    assert project.name == f"wf-test-{role}"


@pytest.mark.parametrize("problem", ["compose", "config", "image", "issuer", "missing"])
def test_foreign_release_inputs_fail_before_startup(tmp_path, monkeypatch, problem):
    root = package(tmp_path, "center")
    monkeypatch.setattr(lab, "image_id", lambda ref: IMAGE_ID)
    if problem == "compose":
        with (root / "compose.yaml").open("a") as file:
            file.write("include: [another.yaml]\n")
    elif problem == "config":
        with (root / "bundle.env").open("a") as file:
            file.write("SMARTOPS_AUTH_DISABLED=1\n")
    elif problem == "image":
        monkeypatch.setattr(lab, "image_id", lambda ref: "sha256:" + "b" * 64)
    elif problem == "issuer":
        manifest = root / "manifest.yaml"
        manifest.write_text(manifest.read_text().replace("signed: true", "signed: false"))
    else:
        (root / "images/identities").write_text("")
    with pytest.raises(ValueError):
        lab.Project(root, "center", tmp_path, "wf-test")


def test_cli_discards_process_diagnostics_and_environment(monkeypatch, capsys):
    def rejected(args, **kwargs):
        assert "DOCKER_HOST" not in kwargs["env"] and "SMARTOPS_CENTER_ADMIN_PASSWORD" not in kwargs["env"]
        assert "synthetic-secret" not in " ".join(args)
        return subprocess.CompletedProcess(args, 1, "synthetic-secret", "synthetic-secret")
    monkeypatch.setenv("DOCKER_HOST", "tcp://other.invalid")
    monkeypatch.setenv("SMARTOPS_CENTER_ADMIN_PASSWORD", "synthetic-secret")
    monkeypatch.setattr(subprocess, "run", rejected)
    with pytest.raises(RuntimeError) as error:
        lab.docker("exec", "container", data="synthetic-secret")
    assert "synthetic-secret" not in str(error.value)
    assert not any(capsys.readouterr())
