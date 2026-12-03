from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from ares.storage import Storage
from ares.update import GITHUB_REPOSITORY, UpdateCheck, UpdateError, UpdateManager
from ares.cli import main


def _manager(tmp_path: Path) -> UpdateManager:
    storage = Storage(tmp_path / "ares.db")
    storage.migrate()
    return UpdateManager(storage, tmp_path / "cache", current_version="0.1.0")


def _release(
    wheel_name: str = "ares-0.1.1-py3-none-any.whl",
    digest: str = "sha256:" + "a" * 64,
) -> dict:
    return {
        "tag_name": "v0.1.1",
        "draft": False,
        "prerelease": False,
        "html_url": f"https://github.com/{GITHUB_REPOSITORY}/releases/tag/v0.1.1",
        "body": "Security fixes and improvements.",
        "assets": [
            {
                "name": wheel_name,
                "digest": digest,
                "size": 1,
                "browser_download_url": (
                    f"https://github.com/{GITHUB_REPOSITORY}/releases/download/"
                    f"v0.1.1/{wheel_name}"
                ),
            }
        ],
    }


def _wheel(path: Path, version: str = "0.1.1") -> bytes:
    filename = f"ares-{version}-py3-none-any.whl"
    path.mkdir(parents=True, exist_ok=True)
    target = path / filename
    with zipfile.ZipFile(target, "w") as archive:
        archive.writestr(
            f"ares-{version}.dist-info/METADATA",
            f"Metadata-Version: 2.1\nName: ares\nVersion: {version}\n"
            "Requires-Python: >=3.13\n\n",
        )
        archive.writestr(
            f"ares-{version}.dist-info/WHEEL",
            "Wheel-Version: 1.0\nRoot-Is-Purelib: true\n"
            "Tag: py3-none-any\n",
        )
    return target.read_bytes()


def test_official_check_records_absence_of_releases(tmp_path: Path, monkeypatch):
    manager = _manager(tmp_path)
    monkeypatch.setattr(manager, "_check_component_updates", lambda: {})
    monkeypatch.setattr(manager, "_fetch_json", lambda _url, **_kwargs: None)

    result = manager.check()

    assert result.status == "no_release"
    assert manager.config()["last_checked_at"]
    assert manager.history()[0]["action"] == "check"
    assert manager.history()[0]["status"] == "no_release"


def test_check_displays_release_notes_for_new_version(tmp_path: Path, monkeypatch):
    manager = _manager(tmp_path)
    monkeypatch.setattr(manager, "_check_component_updates", lambda: {})
    monkeypatch.setattr(manager, "_fetch_json", lambda _url, **_kwargs: _release())

    result = manager.check()

    assert result.available
    assert result.latest_version == "0.1.1"
    assert "Security fixes" in result.changelog


def test_unofficial_release_url_is_rejected(tmp_path: Path):
    manager = _manager(tmp_path)
    release = _release()
    release["html_url"] = "https://github.com.attacker.invalid/release"

    with pytest.raises(UpdateError, match="official"):
        manager._parse_release(release)


def test_github_attestation_is_required_and_bound_to_official_tag(
    tmp_path: Path, monkeypatch
):
    manager = _manager(tmp_path)
    artifact = tmp_path / "ares.whl"
    artifact.write_bytes(b"wheel")
    command = []
    monkeypatch.setattr("ares.update.shutil.which", lambda _name: "/usr/bin/gh")

    def run(args, **_kwargs):
        command.extend(args)
        return SimpleNamespace(returncode=0, stdout='[{"verificationResult":{}}]', stderr="")

    monkeypatch.setattr("ares.update.subprocess.run", run)

    manager._verify_attestation(artifact, "v0.1.1")

    assert "--repo" in command
    assert GITHUB_REPOSITORY in command
    assert "--source-ref" in command
    assert "refs/tags/v0.1.1" in command
    assert "--format" in command


def test_github_attestation_fails_closed_without_gh(tmp_path: Path, monkeypatch):
    manager = _manager(tmp_path)
    monkeypatch.setattr("ares.update.shutil.which", lambda _name: None)

    with pytest.raises(UpdateError, match="required"):
        manager._verify_attestation(tmp_path / "artifact.whl", "v0.1.1")


def test_github_attestation_rejects_failed_verification(tmp_path: Path, monkeypatch):
    manager = _manager(tmp_path)
    monkeypatch.setattr("ares.update.shutil.which", lambda _name: "/usr/bin/gh")
    monkeypatch.setattr(
        "ares.update.subprocess.run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=1, stdout="", stderr="no matching attestation"
        ),
    )

    with pytest.raises(UpdateError, match="attestation verification failed"):
        manager._verify_attestation(tmp_path / "artifact.whl", "v0.1.1")


def test_download_requires_digest_and_attestation_before_staging(
    tmp_path: Path, monkeypatch
):
    manager = _manager(tmp_path)
    wheel_bytes = _wheel(tmp_path / "wheel")
    digest = hashlib.sha256(wheel_bytes).hexdigest()
    release = _release(digest=f"sha256:{digest}")
    attested: list[str] = []
    monkeypatch.setattr(manager, "_fetch_json", lambda _url, **_kwargs: release)

    def download(_asset, partial):
        partial.parent.mkdir(parents=True, exist_ok=True)
        partial.write_bytes(wheel_bytes)

    monkeypatch.setattr(manager, "_download_asset", download)
    monkeypatch.setattr(
        manager,
        "_verify_attestation",
        lambda path, tag: attested.append(f"{path.name}:{tag}"),
    )

    staged = manager.download()

    assert staged.is_file()
    assert attested == ["ares-0.1.1-py3-none-any.whl.part:v0.1.1"]
    info = json.loads(manager._load_state("staged_update"))
    assert info["digest"] == digest
    assert manager.history()[0]["status"] == "verified"


def test_download_rejects_digest_mismatch_and_keeps_no_staged_file(
    tmp_path: Path, monkeypatch
):
    manager = _manager(tmp_path)
    wheel_bytes = _wheel(tmp_path / "wheel")
    release = _release(digest="sha256:" + "0" * 64)
    monkeypatch.setattr(manager, "_fetch_json", lambda _url, **_kwargs: release)
    monkeypatch.setattr(
        manager,
        "_download_asset",
        lambda _asset, partial: (
            partial.parent.mkdir(parents=True, exist_ok=True),
            partial.write_bytes(wheel_bytes),
        ),
    )

    with pytest.raises(UpdateError, match="SHA-256"):
        manager.download()

    assert manager._load_state("staged_update") is None
    assert manager.history()[0]["status"] == "failed"


def test_interrupted_download_resumes_from_existing_partial_file(
    tmp_path: Path, monkeypatch
):
    manager = _manager(tmp_path)
    content = b"ares-wheel-data"

    class InterruptedResponse:
        status = 200
        headers = {}

        def __init__(self):
            self.reads = 0

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def geturl(self):
            return "https://release-assets.githubusercontent.com/file"

        def read(self, _size):
            self.reads += 1
            if self.reads == 1:
                return content[:4]
            raise OSError("network interrupted")

    class ResumedResponse(io.BytesIO):
        status = 206
        headers = {"Content-Range": f"bytes 4-{len(content) - 1}/{len(content)}"}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            self.close()

        def geturl(self):
            return "https://release-assets.githubusercontent.com/file"

    responses = [InterruptedResponse(), ResumedResponse(content[4:])]
    requests = []

    def open_request(request, timeout):
        requests.append(request)
        return responses.pop(0)

    monkeypatch.setattr("ares.update.urllib.request.urlopen", open_request)
    partial = tmp_path / "resume.whl.part"
    asset = {
        "url": "https://github.com/lefev-tho-sudo/Ares/releases/download/x/file",
        "size": len(content),
    }

    with pytest.raises(OSError, match="interrupted"):
        manager._download_asset(asset, partial)
    manager._download_asset(asset, partial)

    assert partial.read_bytes() == content
    assert requests[1].get_header("Range") == "bytes=4-"


def test_install_requires_confirmation_and_signed_rollback_source(
    tmp_path: Path, monkeypatch
):
    manager = _manager(tmp_path)
    wheel_path = tmp_path / "ares-0.1.1-py3-none-any.whl"
    wheel_path.write_bytes(_wheel(tmp_path / "wheel"))
    digest = hashlib.sha256(wheel_path.read_bytes()).hexdigest()
    manager._save_state(
        "staged_update",
        json.dumps(
            {
                "version": "0.1.1",
                "tag": "v0.1.1",
                "url": "https://github.com/lefev-tho-sudo/Ares/releases/tag/v0.1.1",
                "changelog": "changes",
                "asset_name": wheel_path.name,
                "asset_path": str(wheel_path),
                "digest": digest,
            }
        ),
    )
    monkeypatch.setattr(manager, "_verify_attestation", lambda *_args: None)
    monkeypatch.setattr(
        "ares.update.importlib.metadata.version", lambda _name: "0.1.1"
    )

    def no_rollback(_version):
        raise UpdateError("No official rollback release exists for installed ARES 0.1.0")

    monkeypatch.setattr(manager, "_download_version_wheel", no_rollback)

    with pytest.raises(UpdateError, match="confirmation"):
        manager.install()
    with pytest.raises(UpdateError, match="rollback release"):
        manager.install(confirmed=True)

    assert manager.history()[-1]["status"] == "failed"


def test_install_backups_database_before_replacing_verified_package(
    tmp_path: Path, monkeypatch
):
    manager = _manager(tmp_path)
    wheel_path = tmp_path / "ares-0.1.1-py3-none-any.whl"
    wheel_path.write_bytes(_wheel(tmp_path / "wheel"))
    old_wheel = tmp_path / "ares-0.1.0-py3-none-any.whl"
    old_wheel.write_bytes(_wheel(tmp_path / "old-wheel", version="0.1.0"))
    digest = hashlib.sha256(wheel_path.read_bytes()).hexdigest()
    manager._save_state(
        "staged_update",
        json.dumps(
            {
                "version": "0.1.1",
                "tag": "v0.1.1",
                "url": "https://github.com/lefev-tho-sudo/Ares/releases/tag/v0.1.1",
                "changelog": "changes",
                "asset_name": wheel_path.name,
                "asset_path": str(wheel_path),
                "digest": digest,
            }
        ),
    )
    monkeypatch.setattr(manager, "_verify_attestation", lambda *_args: None)
    monkeypatch.setattr(
        "ares.update.importlib.metadata.version", lambda _name: "0.1.1"
    )
    monkeypatch.setattr(
        manager,
        "_download_version_wheel",
        lambda _version: (old_wheel, "v0.1.0"),
    )
    monkeypatch.setattr(
        "ares.update.subprocess.run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0, stdout="installed", stderr=""
        ),
    )

    version = manager.install(confirmed=True)

    assert version == "0.1.1"
    record = manager.history()[0]
    assert record["status"] == "installed"
    assert Path(record["backup_path"]).is_file()
    assert manager._load_state("rollback_tag") == "v0.1.0"


def test_rollback_restores_previous_attested_wheel_and_keeps_database_backup(
    tmp_path: Path, monkeypatch
):
    manager = _manager(tmp_path)
    old_wheel = tmp_path / "ares-0.1.0-py3-none-any.whl"
    old_wheel.write_bytes(_wheel(tmp_path / "old-wheel", version="0.1.0"))
    manager._save_state("rollback_wheel", str(old_wheel))
    manager._save_state("rollback_version", "0.1.0")
    manager._save_state("rollback_tag", "v0.1.0")
    attested = []
    monkeypatch.setattr(
        manager,
        "_verify_attestation",
        lambda _path, tag: attested.append(tag),
    )
    monkeypatch.setattr(
        "ares.update.subprocess.run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0, stdout="rolled back", stderr=""
        ),
    )
    monkeypatch.setattr(
        "ares.update.importlib.metadata.version", lambda _name: "0.1.0"
    )

    assert manager.rollback(confirmed=True) == "0.1.0"

    assert attested == ["v0.1.0"]
    record = manager.history()[0]
    assert record["status"] == "rolled_back"
    assert Path(record["backup_path"]).is_file()


def test_update_config_and_automatic_check_schedule(tmp_path: Path, monkeypatch):
    manager = _manager(tmp_path)
    manager.set_config(interval_hours=24, auto_check=False, auto_install=True)
    assert manager.run_on_startup() is None
    assert manager.run_if_due() is None

    with pytest.raises(ValueError, match="between 1 and 720"):
        manager.set_config(interval_hours=0)

    manager.set_config(auto_check=True, auto_install=False)
    monkeypatch.setattr(manager, "_check_component_updates", lambda: {})
    monkeypatch.setattr(manager, "_fetch_json", lambda _url, **_kwargs: None)
    result = manager.run_on_startup()
    assert result is not None
    assert result.status == "no_release"
    assert manager.run_if_due() is None


def test_update_download_lock_prevents_concurrent_operations(tmp_path: Path):
    manager = _manager(tmp_path)
    owner = manager._acquire_operation()

    with pytest.raises(UpdateError, match="already in progress"):
        manager._acquire_operation()

    manager._release_operation(owner)
    owner = manager._acquire_operation()
    manager._release_operation(owner)


def test_startup_auto_install_requires_explicit_config_and_verification(
    tmp_path: Path, monkeypatch
):
    manager = _manager(tmp_path)
    manager.set_config(auto_install=False)
    available = UpdateCheck(
        "available",
        "0.1.0",
        "0.1.1",
        "https://github.com/lefev-tho-sudo/Ares/releases/tag/v0.1.1",
        "Release notes",
    )
    monkeypatch.setattr(manager, "check", lambda: available)
    actions = []
    monkeypatch.setattr(manager, "download", lambda: actions.append("download"))
    monkeypatch.setattr(
        manager, "install", lambda *, confirmed: actions.append(("install", confirmed))
    )

    manager.run_on_startup()
    assert actions == []

    manager.set_config(auto_install=True)
    result = manager.run_on_startup()
    assert actions == ["download", ("install", True)]
    assert result is not None and result.status == "installed"


def test_update_cli_config_and_check_commands(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("ARES_HOME", str(tmp_path / "ares-home"))

    assert main(["update", "config", "--interval-hours", "48", "--auto-check", "disable"]) == 0
    config_output = capsys.readouterr().out
    assert "'interval_hours': '48'" in config_output
    assert "'auto_check': 'false'" in config_output

    class FakeManager:
        def __init__(self, *_args, **_kwargs):
            pass

        def check(self):
            return UpdateCheck(
                "available",
                "0.1.0",
                "0.1.1",
                "https://github.com/lefev-tho-sudo/Ares/releases/tag/v0.1.1",
                "Fixes",
                "A newer release is available.",
            )

    monkeypatch.setattr("ares.cli.UpdateManager", FakeManager)

    assert main(["update", "check"]) == 0
    check_output = capsys.readouterr().out
    assert "Update check: available" in check_output
    assert "Fixes" in check_output


def test_update_install_cli_requires_confirmation_in_noninteractive_mode(
    tmp_path: Path, monkeypatch, capsys
):
    monkeypatch.setenv("ARES_HOME", str(tmp_path / "ares-home"))

    assert main(["update", "install"]) == 1
    assert "Confirmation required" in capsys.readouterr().err
