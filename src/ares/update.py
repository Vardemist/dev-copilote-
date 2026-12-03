from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from packaging.tags import sys_tags
from packaging.utils import (
    InvalidWheelFilename,
    canonicalize_name,
    parse_wheel_filename,
)
from packaging.version import InvalidVersion, Version

from . import __version__
from .config import load_settings
from .storage import Storage


GITHUB_REPOSITORY = "lefev-tho-sudo/Ares"
GITHUB_API = f"https://api.github.com/repos/{GITHUB_REPOSITORY}"
DEFAULT_CHECK_INTERVAL_HOURS = 24
MAX_CHECK_INTERVAL_HOURS = 720
MAX_ASSET_BYTES = 256 * 1024 * 1024
MAX_WHEEL_UNPACKED_BYTES = 512 * 1024 * 1024
REQUEST_TIMEOUT = 30
STALE_UPDATE_LOCK = timedelta(hours=1)
_UPDATE_LOCK = threading.Lock()
_ALLOWED_DOWNLOAD_HOSTS = frozenset(
    {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}
)


class UpdateError(RuntimeError):
    """Raised when an update cannot be safely checked, staged, or installed."""


@dataclass(frozen=True)
class UpdateCheck:
    status: str
    current_version: str
    latest_version: str | None = None
    release_url: str | None = None
    changelog: str | None = None
    message: str | None = None
    component_updates: dict[str, str] | None = None

    @property
    def available(self) -> bool:
        return self.status == "available"


class UpdateManager:
    def __init__(
        self,
        storage: Storage,
        cache_dir: Path,
        *,
        current_version: str = __version__,
        timeout: int = REQUEST_TIMEOUT,
    ) -> None:
        self.storage = storage
        self.cache_dir = cache_dir / "updates"
        self.current_version = str(Version(current_version))
        self.timeout = timeout

    def check(self) -> UpdateCheck:
        checked_at = _now()
        try:
            component_updates = self._check_component_updates()
            self._save_state("component_updates", json.dumps(component_updates))
            release = self._fetch_json(f"{GITHUB_API}/releases/latest", allow_404=True)
            if release is None:
                result = UpdateCheck(
                    "no_release",
                    self.current_version,
                    message="No published stable GitHub Release is available.",
                    component_updates=component_updates,
                )
                self._save_state("latest_release", "")
            else:
                parsed = self._parse_release(release)
                self._save_state("latest_release", json.dumps(parsed))
                is_newer = Version(parsed["version"]) > Version(self.current_version)
                result = UpdateCheck(
                    "available" if is_newer else "up_to_date",
                    self.current_version,
                    parsed["version"],
                    parsed["url"],
                    parsed["changelog"],
                    (
                        "A newer release is available."
                        if is_newer
                        else "ARES is up to date with the latest stable release."
                    ),
                    component_updates,
                )
        except (
            OSError,
            ValueError,
            UpdateError,
            urllib.error.URLError,
            subprocess.SubprocessError,
        ) as exc:
            result = UpdateCheck(
                "failed",
                self.current_version,
                message=str(exc)[:2_000],
            )
        self._save_state("last_checked_at", checked_at)
        self._save_state("last_check_status", result.status)
        self._record(
            "check",
            result.status,
            target_version=result.latest_version,
            release_url=result.release_url,
            changelog=result.changelog,
            error=result.message if result.status == "failed" else None,
        )
        return result

    def run_on_startup(self) -> UpdateCheck | None:
        if self.config()["auto_check"] != "true":
            return None
        result = self.check()
        if result.available and self.config()["auto_install"] == "true":
            try:
                self.download()
                self.install(confirmed=True)
                return UpdateCheck(
                    "installed",
                    result.current_version,
                    result.latest_version,
                    result.release_url,
                    result.changelog,
                    "Verified update installed; restart ARES to load the new version.",
                    result.component_updates,
                )
            except (OSError, UpdateError, subprocess.SubprocessError) as exc:
                self._record(
                    "auto_install",
                    "failed",
                    target_version=result.latest_version,
                    release_url=result.release_url,
                    error=str(exc)[:2_000],
                )
                return UpdateCheck(
                    result.status,
                    result.current_version,
                    result.latest_version,
                    result.release_url,
                    result.changelog,
                    f"Update found, but automatic installation failed: {exc}",
                    result.component_updates,
                )
        return result

    def run_if_due(self) -> UpdateCheck | None:
        config = self.config()
        if config["auto_check"] != "true":
            return None
        last_checked = config.get("last_checked_at")
        if last_checked:
            try:
                last = datetime.fromisoformat(last_checked)
            except ValueError:
                last = datetime.min.replace(tzinfo=timezone.utc)
            if last.tzinfo is None:
                last = last.replace(tzinfo=timezone.utc)
            interval = int(config["interval_hours"])
            if datetime.now(timezone.utc) - last < timedelta(hours=interval):
                return None
        result = self.check()
        if result.available and config["auto_install"] == "true":
            try:
                self.download()
                self.install(confirmed=True)
                return UpdateCheck(
                    "installed",
                    result.current_version,
                    result.latest_version,
                    result.release_url,
                    result.changelog,
                    "Verified update installed; restart ARES to load the new version.",
                    result.component_updates,
                )
            except (OSError, UpdateError, subprocess.SubprocessError) as exc:
                self._record(
                    "auto_install",
                    "failed",
                    target_version=result.latest_version,
                    release_url=result.release_url,
                    error=str(exc)[:2_000],
                )
                return UpdateCheck(
                    result.status,
                    result.current_version,
                    result.latest_version,
                    result.release_url,
                    result.changelog,
                    f"Update found, but automatic installation failed: {exc}",
                    result.component_updates,
                )
        return result

    def download(self) -> Path:
        owner = self._acquire_operation()
        try:
            release = self._latest_release()
            if Version(release["version"]) <= Version(self.current_version):
                raise UpdateError("No newer ARES release is available")
            asset = self._select_wheel(release)
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            destination = self.cache_dir / asset["name"]
            partial = destination.with_suffix(destination.suffix + ".part")
            self._download_asset(asset, partial)
            self._validate_wheel(partial, release["version"])
            actual_digest = _sha256_file(partial)
            if actual_digest != asset["digest"]:
                partial.unlink(missing_ok=True)
                raise UpdateError("Downloaded asset SHA-256 does not match GitHub metadata")
            self._verify_attestation(partial, release["tag"])
            os.replace(partial, destination)
            self._save_state(
                "staged_update",
                json.dumps(
                    {
                        "version": release["version"],
                        "tag": release["tag"],
                        "url": release["url"],
                        "changelog": release["changelog"],
                        "asset_name": asset["name"],
                        "asset_path": str(destination.resolve()),
                        "digest": asset["digest"],
                    }
                ),
            )
            self._record(
                "download",
                "verified",
                target_version=release["version"],
                release_url=release["url"],
                changelog=release["changelog"],
                asset_name=asset["name"],
                asset_path=str(destination.resolve()),
                digest=asset["digest"],
            )
            return destination
        except (
            OSError,
            ValueError,
            UpdateError,
            urllib.error.URLError,
            subprocess.SubprocessError,
        ) as exc:
            self._record("download", "failed", error=str(exc)[:2_000])
            raise UpdateError(str(exc)) from exc
        finally:
            self._release_operation(owner)

    def install(self, *, confirmed: bool = False) -> str:
        if not confirmed:
            raise UpdateError("Installation requires explicit user confirmation")
        staged = self._load_state("staged_update")
        if not staged:
            raise UpdateError("No verified staged update is available; run 'ares update download'")
        info: dict[str, Any] = {}
        owner = self._acquire_operation()
        try:
            info = json.loads(staged)
            if Version(info["version"]) <= Version(self.current_version):
                raise UpdateError("Staged release is not newer than the installed version")
            asset_path = Path(info["asset_path"]).resolve(strict=True)
            if not asset_path.is_file() or asset_path.stat().st_size > MAX_ASSET_BYTES:
                raise UpdateError("Staged update is missing or exceeds the size limit")
            digest = _sha256_file(asset_path)
            if digest != info["digest"]:
                raise UpdateError("Staged update changed after verification")
            self._validate_wheel(asset_path, info["version"])
            self._verify_attestation(asset_path, info["tag"])
            previous_wheel, previous_tag = self._download_version_wheel(
                self.current_version
            )
            backup = self.storage.backup(
                self.cache_dir / "backups" / uuid.uuid4().hex
            )
            self._save_state("rollback_wheel", str(previous_wheel.resolve()))
            self._save_state("rollback_version", self.current_version)
            self._save_state("rollback_tag", previous_tag)
            self._save_state("rollback_backup", str(backup.resolve()))
            command = [
                sys.executable,
                "-m",
                "pip",
                "install",
                "--no-deps",
                "--disable-pip-version-check",
                "--upgrade",
                str(asset_path),
            ]
            completed = subprocess.run(
                command,
                check=False,
                capture_output=True,
                text=True,
                timeout=300,
            )
            if completed.returncode != 0:
                raise UpdateError(
                    "pip installation failed: "
                    + (completed.stderr or completed.stdout)[-2_000:]
                )
            installed_version = Version(importlib.metadata.version("ares"))
            if installed_version != Version(info["version"]):
                raise UpdateError(
                    f"Installation reported success but ARES {installed_version} "
                    f"is installed instead of {info['version']}"
                )
            self._record(
                "install",
                "installed",
                target_version=info["version"],
                release_url=info["url"],
                changelog=info["changelog"],
                asset_name=info["asset_name"],
                asset_path=str(asset_path),
                digest=digest,
                backup_path=str(backup),
            )
            self._save_state("staged_update", "")
            return info["version"]
        except (OSError, ValueError, KeyError, json.JSONDecodeError, UpdateError,
                subprocess.SubprocessError) as exc:
            self._record(
                "install",
                "failed",
                target_version=(
                    info.get("version") if "info" in locals() else None
                ),
                release_url=info.get("url"),
                asset_name=info.get("asset_name"),
                asset_path=info.get("asset_path"),
                backup_path=(
                    str(backup) if "backup" in locals() else None
                ),
                error=str(exc)[:2_000],
            )
            raise UpdateError(str(exc)) from exc
        finally:
            self._release_operation(owner)

    def rollback(self, *, confirmed: bool = False) -> str:
        if not confirmed:
            raise UpdateError("Rollback requires explicit user confirmation")
        wheel = self._load_state("rollback_wheel")
        version = self._load_state("rollback_version")
        tag = self._load_state("rollback_tag")
        if not wheel or not version or not tag:
            raise UpdateError("No verified rollback package is available")
        owner = self._acquire_operation()
        try:
            path = Path(wheel).resolve(strict=True)
            if not path.is_file():
                raise UpdateError("The previous verified package is missing")
            self._validate_wheel(path, version)
            self._verify_attestation(path, tag)
            backup = self.storage.backup(
                self.cache_dir / "backups" / uuid.uuid4().hex
            )
            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pip",
                    "install",
                    "--no-deps",
                    "--disable-pip-version-check",
                    "--force-reinstall",
                    str(path),
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=300,
            )
            if completed.returncode != 0:
                raise UpdateError(
                    "Rollback installation failed: "
                    + (completed.stderr or completed.stdout)[-2_000:]
                )
            installed_version = Version(importlib.metadata.version("ares"))
            if installed_version != Version(version):
                raise UpdateError(
                    f"Rollback reported success but ARES {installed_version} "
                    f"is installed instead of {version}"
                )
            self._record(
                "rollback",
                "rolled_back",
                target_version=version,
                asset_name=path.name,
                asset_path=str(path),
                digest=_sha256_file(path),
                backup_path=str(backup),
            )
            return version
        except (OSError, ValueError, UpdateError, subprocess.SubprocessError) as exc:
            self._record("rollback", "failed", target_version=version, error=str(exc)[:2_000])
            raise UpdateError(str(exc)) from exc
        finally:
            self._release_operation(owner)

    def status(self) -> dict[str, Any]:
        state = self._load_state("latest_release")
        latest = json.loads(state) if state else None
        staged = self._load_state("staged_update")
        return {
            "current_version": self.current_version,
            "latest_version": latest.get("version") if latest else None,
            "update_available": bool(
                latest and Version(latest["version"]) > Version(self.current_version)
            ),
            "staged_version": json.loads(staged)["version"] if staged else None,
            "last_checked_at": self.config().get("last_checked_at"),
            "last_check_status": self.config().get("last_check_status", "never"),
            "config": self.config(),
            "components": self.component_status(),
        }

    def config(self) -> dict[str, str]:
        return {
            "auto_check": self._load_state("auto_check") or "true",
            "auto_install": self._load_state("auto_install") or "false",
            "interval_hours": self._load_state("interval_hours") or str(
                DEFAULT_CHECK_INTERVAL_HOURS
            ),
            **(
                {"last_checked_at": value}
                if (value := self._load_state("last_checked_at"))
                else {}
            ),
            "last_check_status": self._load_state("last_check_status") or "never",
        }

    def set_config(
        self,
        *,
        auto_check: bool | None = None,
        auto_install: bool | None = None,
        interval_hours: int | None = None,
    ) -> None:
        if interval_hours is not None:
            if not 1 <= interval_hours <= MAX_CHECK_INTERVAL_HOURS:
                raise ValueError("Update check interval must be between 1 and 720 hours")
            self._save_state("interval_hours", str(interval_hours))
        if auto_check is not None:
            self._save_state("auto_check", str(auto_check).lower())
        if auto_install is not None:
            self._save_state("auto_install", str(auto_install).lower())

    def history(self, limit: int = 50) -> list[sqlite3.Row]:
        with self.storage.connect() as connection:
            return list(
                connection.execute(
                    "SELECT * FROM update_history ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            )

    def component_status(self) -> dict[str, str]:
        try:
            gh_version = subprocess.run(
                ["gh", "--version"],
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
            gh_status = (
                gh_version.stdout.splitlines()[0]
                if gh_version.returncode == 0 and gh_version.stdout
                else "unavailable"
            )
        except (OSError, subprocess.SubprocessError):
            gh_status = "unavailable"
        try:
            dist = importlib.metadata.distribution("ares")
            requirements = dist.requires or []
            installed = []
            from packaging.requirements import Requirement

            for requirement_text in requirements:
                requirement = Requirement(requirement_text)
                if requirement.marker and not requirement.marker.evaluate():
                    continue
                try:
                    installed.append(
                        f"{requirement.name} {importlib.metadata.version(requirement.name)}"
                    )
                except importlib.metadata.PackageNotFoundError:
                    installed.append(f"{requirement.name} missing")
            dependency_status = ", ".join(installed) or "none declared"
        except importlib.metadata.PackageNotFoundError:
            dependency_status = "distribution metadata unavailable"
        component_updates = self._load_state("component_updates")
        try:
            update_summary = json.loads(component_updates) if component_updates else {}
        except json.JSONDecodeError:
            update_summary = {}
        qwen_model = load_settings().ollama_model
        return {
            "ares": self.current_version,
            "internal_modules_and_connectors": f"bundled with ARES {self.current_version}",
            "python": sys.version.split()[0],
            "gh": gh_status,
            "python_dependencies": dependency_status,
            "detected_component_updates": json.dumps(
                update_summary, ensure_ascii=False, sort_keys=True
            ),
            "database_schema": str(_schema_version(self.storage)),
            "qwen_model": (
                f"{qwen_model}; local model is not automatically changed or "
                "checked against remote tags"
            ),
        }

    def _check_component_updates(self) -> dict[str, str]:
        from packaging.requirements import Requirement

        updates: dict[str, str] = {}
        try:
            dist = importlib.metadata.distribution("ares")
            for requirement_text in dist.requires or []:
                requirement = Requirement(requirement_text)
                if requirement.marker and not requirement.marker.evaluate():
                    continue
                try:
                    installed = Version(importlib.metadata.version(requirement.name))
                except importlib.metadata.PackageNotFoundError:
                    updates[requirement.name] = "not installed"
                    continue
                package = urllib.parse.quote(canonicalize_name(requirement.name), safe="")
                try:
                    metadata = self._fetch_pypi_json(
                        f"https://pypi.org/pypi/{package}/json"
                    )
                    latest = Version(metadata["info"]["version"])
                    if latest > installed:
                        updates[requirement.name] = (
                            f"{installed} -> {latest} available on official PyPI; "
                            "not installed automatically"
                        )
                except (KeyError, TypeError, ValueError, UpdateError, OSError):
                    updates[requirement.name] = (
                        f"could not check official PyPI; installed {installed}"
                    )
        except (importlib.metadata.PackageNotFoundError, ValueError):
            updates["python_dependencies"] = "installed distribution metadata unavailable"

        try:
            gh = shutil.which("gh")
            if gh:
                version_result = subprocess.run(
                    [gh, "--version"],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                match = re.search(r"\bgh version v?([0-9][A-Za-z0-9.+!-]*)", version_result.stdout)
                if version_result.returncode == 0 and match:
                    current = Version(match.group(1))
                    latest_release = self._fetch_json(
                        "https://api.github.com/repos/cli/cli/releases/latest",
                        allow_404=True,
                    )
                    if isinstance(latest_release, dict):
                        tag = latest_release.get("tag_name", "")
                        latest = Version(tag.removeprefix("v"))
                        if latest > current:
                            updates["gh"] = (
                                f"{current} -> {latest} available; use the official "
                                "GitHub CLI installer"
                            )
        except (OSError, ValueError, UpdateError, subprocess.SubprocessError):
            updates["gh"] = "could not check official GitHub CLI releases"
        updates["qwen_model"] = (
            "local model version is not queried remotely or replaced automatically"
        )
        updates["database_migrations"] = (
            f"current schema { _schema_version(self.storage) }; applied by ARES at startup"
        )
        return updates

    def _latest_release(self) -> dict[str, Any]:
        payload = self._fetch_json(f"{GITHUB_API}/releases/latest")
        if payload is None:
            raise UpdateError("No stable ARES release is published")
        return self._parse_release(payload)

    def _parse_release(self, payload: object) -> dict[str, Any]:
        if not isinstance(payload, dict) or payload.get("draft") or payload.get("prerelease"):
            raise UpdateError("Release metadata is invalid or not a stable published release")
        tag = payload.get("tag_name")
        url = payload.get("html_url")
        if not isinstance(tag, str) or not re.fullmatch(r"v?[0-9][A-Za-z0-9.+!-]*", tag):
            raise UpdateError("Release has an unsupported version tag")
        parsed_release_url = urllib.parse.urlsplit(url) if isinstance(url, str) else None
        if (
            parsed_release_url is None
            or parsed_release_url.scheme != "https"
            or parsed_release_url.hostname != "github.com"
            or parsed_release_url.username is not None
            or parsed_release_url.password is not None
            or parsed_release_url.port not in (None, 443)
            or parsed_release_url.path
            != f"/{GITHUB_REPOSITORY}/releases/tag/{tag}"
        ):
            raise UpdateError("Release URL is not the official ARES GitHub release")
        try:
            version = str(Version(tag.removeprefix("v")))
        except InvalidVersion as exc:
            raise UpdateError(f"Unsupported release version: {tag}") from exc
        changelog = payload.get("body")
        if not isinstance(changelog, str):
            changelog = ""
        changelog = "".join(
            character
            for character in changelog
            if character in "\n\t" or ord(character) >= 32
        )
        assets = payload.get("assets", [])
        if not isinstance(assets, list):
            raise UpdateError("Release assets metadata is invalid")
        clean_assets: list[dict[str, Any]] = []
        for item in assets:
            if not isinstance(item, dict):
                continue
            name, digest, download_url = (
                item.get("name"),
                item.get("digest"),
                item.get("browser_download_url"),
            )
            if not all(isinstance(value, str) for value in (name, digest, download_url)):
                continue
            parsed_url = urllib.parse.urlsplit(download_url)
            if (
                parsed_url.scheme != "https"
                or parsed_url.hostname != "github.com"
                or parsed_url.username is not None
                or parsed_url.password is not None
                or parsed_url.port not in (None, 443)
                or not parsed_url.path.startswith(
                    f"/{GITHUB_REPOSITORY}/releases/download/"
                )
                or PurePosixPath(name).name != name
                or PureWindowsPath(name).name != name
                or ".." in PurePosixPath(name).parts
                or ".." in PureWindowsPath(name).parts
                or len(name) > 200
            ):
                continue
            clean_assets.append(
                {
                    "name": name,
                    "digest": digest,
                    "url": download_url,
                    "size": item.get("size"),
                }
            )
        return {
            "version": version,
            "tag": tag,
            "url": url,
            "changelog": changelog[:50_000],
            "assets": clean_assets,
        }

    def _select_wheel(self, release: dict[str, Any]) -> dict[str, Any]:
        supported = set(sys_tags())
        candidates: list[dict[str, Any]] = []
        for asset in release["assets"]:
            if not asset["name"].endswith(".whl"):
                continue
            try:
                name, version, _, tags = parse_wheel_filename(asset["name"])
            except (ValueError, InvalidWheelFilename):
                continue
            if (
                canonicalize_name(name) != "ares"
                or version != Version(release["version"])
                or not supported.intersection(tags)
            ):
                continue
            digest_match = re.fullmatch(r"sha256:([a-fA-F0-9]{64})", asset["digest"])
            if digest_match is None:
                raise UpdateError(
                    f"GitHub did not publish a SHA-256 digest for {asset['name']}"
                )
            asset["digest"] = digest_match.group(1).lower()
            if (
                not isinstance(asset["size"], int)
                or not 1 <= asset["size"] <= MAX_ASSET_BYTES
            ):
                raise UpdateError("Release asset size is missing or exceeds the limit")
            candidates.append(asset)
        if len(candidates) != 1:
            raise UpdateError(
                "Expected exactly one compatible, SHA-256-indexed ARES wheel asset"
            )
        return candidates[0]

    def _download_version_wheel(self, version: str) -> tuple[Path, str]:
        release_payload = self._fetch_json(
            f"{GITHUB_API}/releases/tags/v{version}", allow_404=True
        )
        if release_payload is None:
            release_payload = self._fetch_json(
                f"{GITHUB_API}/releases/tags/{version}", allow_404=True
            )
        if release_payload is None:
            raise UpdateError(
                f"No official rollback release exists for installed ARES {version}"
            )
        release = self._parse_release(release_payload)
        asset = self._select_wheel(release)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        destination = self.cache_dir / asset["name"]
        partial = destination.with_suffix(destination.suffix + ".part")
        self._download_asset(asset, partial)
        self._validate_wheel(partial, version)
        if _sha256_file(partial) != asset["digest"]:
            partial.unlink(missing_ok=True)
            raise UpdateError("Rollback asset SHA-256 does not match GitHub metadata")
        self._verify_attestation(partial, release["tag"])
        os.replace(partial, destination)
        return destination, release["tag"]

    def _download_asset(self, asset: dict[str, Any], partial: Path) -> None:
        offset = partial.stat().st_size if partial.exists() else 0
        headers = {"User-Agent": "ARES-update-manager", "Accept": "application/octet-stream"}
        if offset:
            headers["Range"] = f"bytes={offset}-"
        request = urllib.request.Request(asset["url"], headers=headers)
        try:
            response = urllib.request.urlopen(request, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            if exc.code == 416 and offset:
                partial.unlink(missing_ok=True)
                return self._download_asset(asset, partial)
            raise
        with response:
            final_url = urllib.parse.urlsplit(response.geturl())
            if (
                final_url.hostname not in _ALLOWED_DOWNLOAD_HOSTS
                or final_url.username is not None
                or final_url.password is not None
                or final_url.port not in (None, 443)
            ):
                raise UpdateError("Download redirected outside GitHub's release hosts")
            status = getattr(response, "status", 200)
            append = bool(offset and status == 206)
            if append:
                content_range = response.headers.get("Content-Range", "")
                if not content_range.startswith(f"bytes {offset}-"):
                    raise UpdateError("Server returned an invalid resumed-download range")
            total = offset if append else 0
            mode = "ab" if append else "wb"
            with partial.open(mode) as output:
                while True:
                    chunk = response.read(64 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_ASSET_BYTES or total > asset["size"]:
                        raise UpdateError("Download exceeded the declared asset size")
                    output.write(chunk)
            if total != asset["size"]:
                raise UpdateError("Download is incomplete; retry to resume it")

    def _validate_wheel(self, path: Path, expected_version: str) -> None:
        try:
            name, version, _, tags = parse_wheel_filename(path.name.removesuffix(".part"))
        except (ValueError, InvalidWheelFilename) as exc:
            raise UpdateError("Downloaded asset is not a valid Python wheel") from exc
        if (
            canonicalize_name(name) != "ares"
            or version != Version(expected_version)
            or not set(sys_tags()).intersection(tags)
        ):
            raise UpdateError("Wheel name, version, or Python/platform compatibility mismatch")
        try:
            with zipfile.ZipFile(path) as archive:
                members = archive.infolist()
                if not members or len(members) > 10_000:
                    raise UpdateError("Wheel contains an invalid number of archive entries")
                unpacked_size = 0
                for member in members:
                    posix_path = PurePosixPath(member.filename)
                    windows_path = PureWindowsPath(member.filename)
                    if (
                        posix_path.is_absolute()
                        or windows_path.is_absolute()
                        or ".." in posix_path.parts
                        or ".." in windows_path.parts
                    ):
                        raise UpdateError("Wheel contains an unsafe archive path")
                    unpacked_size += member.file_size
                    if unpacked_size > MAX_WHEEL_UNPACKED_BYTES:
                        raise UpdateError("Wheel expands beyond the supported size limit")
                if archive.testzip() is not None:
                    raise UpdateError("Wheel archive CRC validation failed")
                metadata_names = [
                    member.filename
                    for member in members
                    if member.filename.endswith(".dist-info/METADATA")
                ]
                if len(metadata_names) != 1:
                    raise UpdateError("Wheel has ambiguous package metadata")
                metadata = archive.read(metadata_names[0]).decode("utf-8")
        except (OSError, UnicodeDecodeError, zipfile.BadZipFile) as exc:
            raise UpdateError(f"Wheel archive is invalid: {exc}") from exc
        fields: dict[str, list[str]] = {}
        for line in metadata.splitlines():
            if not line:
                break
            if ": " in line:
                key, value = line.split(": ", 1)
                fields.setdefault(key.lower(), []).append(value)
        try:
            if canonicalize_name(fields["name"][0]) != "ares":
                raise UpdateError("Wheel metadata identifies a different project")
            if Version(fields["version"][0]) != Version(expected_version):
                raise UpdateError("Wheel metadata version does not match the release")
            requires_python = fields.get("requires-python", [""])[0]
            if requires_python:
                from packaging.specifiers import SpecifierSet

                if Version(platform_python_version()) not in SpecifierSet(requires_python):
                    raise UpdateError(
                        f"Release requires Python {requires_python}; "
                        f"current interpreter is {platform_python_version()}"
                    )
            from packaging.requirements import Requirement

            for requirement_text in fields.get("requires-dist", []):
                requirement = Requirement(requirement_text)
                if requirement.marker and not requirement.marker.evaluate():
                    continue
                try:
                    installed = Version(
                        importlib.metadata.version(requirement.name)
                    )
                except importlib.metadata.PackageNotFoundError as exc:
                    raise UpdateError(
                        f"Required dependency {requirement} is not installed; "
                        "update dependencies separately before installing ARES"
                    ) from exc
                if requirement.specifier and installed not in requirement.specifier:
                    raise UpdateError(
                        f"Installed dependency {requirement.name} {installed} "
                        f"does not satisfy {requirement.specifier}; update it "
                        "separately before installing ARES"
                    )
        except (KeyError, ValueError) as exc:
            raise UpdateError("Wheel package metadata is invalid") from exc

    def _verify_attestation(self, path: Path, tag: str) -> None:
        gh = shutil.which("gh")
        if gh is None:
            raise UpdateError(
                "GitHub CLI (gh) is required to verify release attestations; "
                "no unverified update will be installed"
            )
        command = [
            gh,
            "attestation",
            "verify",
            str(path),
            "--repo",
            GITHUB_REPOSITORY,
            "--source-ref",
            f"refs/tags/{tag}",
            "--format",
            "json",
        ]
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=120,
        )
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout)[-2_000:]
            raise UpdateError(f"GitHub attestation verification failed: {detail}")
        try:
            attestations = json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            raise UpdateError("gh returned no parseable attestation verification result") from exc
        if not isinstance(attestations, list) or not attestations:
            raise UpdateError("No verified GitHub provenance attestation was returned")

    def _fetch_json(self, url: str, *, allow_404: bool = False) -> object | None:
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "ARES-update-manager",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                api_url = urllib.parse.urlsplit(response.geturl())
                if (
                    api_url.hostname != "api.github.com"
                    or api_url.username is not None
                    or api_url.password is not None
                    or api_url.port not in (None, 443)
                ):
                    raise UpdateError("GitHub API redirected outside api.github.com")
                raw = response.read(2 * 1024 * 1024 + 1)
        except urllib.error.HTTPError as exc:
            if allow_404 and exc.code == 404:
                return None
            if exc.code == 403 or exc.code == 429:
                retry_after = exc.headers.get("Retry-After")
                suffix = f"; retry after {retry_after}s" if retry_after else ""
                raise UpdateError(f"GitHub API rate limit or access denied{suffix}") from exc
            raise UpdateError(f"GitHub API returned HTTP {exc.code}") from exc
        if len(raw) > 2 * 1024 * 1024:
            raise UpdateError("GitHub release metadata exceeds the size limit")
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise UpdateError(f"GitHub returned invalid release JSON: {exc}") from exc

    def _fetch_pypi_json(self, url: str) -> dict[str, Any]:
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "User-Agent": "ARES-update-manager",
            },
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            pypi_url = urllib.parse.urlsplit(response.geturl())
            if (
                pypi_url.hostname != "pypi.org"
                or pypi_url.username is not None
                or pypi_url.password is not None
                or pypi_url.port not in (None, 443)
            ):
                raise UpdateError("PyPI metadata redirected outside pypi.org")
            raw = response.read(2 * 1024 * 1024 + 1)
        if len(raw) > 2 * 1024 * 1024:
            raise UpdateError("PyPI package metadata exceeds the size limit")
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict) or not isinstance(payload.get("info"), dict):
            raise UpdateError("PyPI package metadata is invalid")
        return payload

    def _save_state(self, key: str, value: str) -> None:
        self.storage.set_setting(f"update.{key}", value)

    def _load_state(self, key: str) -> str | None:
        return self.storage.get_setting(f"update.{key}")

    def _record(
        self,
        action: str,
        status: str,
        *,
        target_version: str | None = None,
        release_url: str | None = None,
        changelog: str | None = None,
        asset_name: str | None = None,
        asset_path: str | None = None,
        digest: str | None = None,
        backup_path: str | None = None,
        error: str | None = None,
    ) -> None:
        with self.storage.connect() as connection:
            connection.execute(
                "INSERT INTO update_history("
                "timestamp, action, current_version, target_version, status, release_url, "
                "changelog, asset_name, asset_path, digest, backup_path, error"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    _now(),
                    action,
                    self.current_version,
                    target_version,
                    status,
                    release_url,
                    changelog,
                    asset_name,
                    asset_path,
                    digest,
                    backup_path,
                    error,
                ),
            )

    def _acquire_operation(self) -> str:
        if not _UPDATE_LOCK.acquire(blocking=False):
            raise UpdateError("An update operation is already in progress")
        owner = f"{os.getpid()}:{uuid.uuid4()}"
        try:
            with self.storage.connect() as connection:
                row = connection.execute(
                    "SELECT owner, acquired_at FROM sync_locks WHERE name='update'"
                ).fetchone()
                if row is not None:
                    try:
                        acquired = datetime.fromisoformat(row["acquired_at"])
                    except ValueError:
                        acquired = datetime.min.replace(tzinfo=timezone.utc)
                    if acquired.tzinfo is None:
                        acquired = acquired.replace(tzinfo=timezone.utc)
                    if datetime.now(timezone.utc) - acquired > STALE_UPDATE_LOCK:
                        connection.execute(
                            "DELETE FROM sync_locks WHERE name='update'"
                        )
                connection.execute(
                    "INSERT INTO sync_locks(name, owner, acquired_at) "
                    "VALUES ('update', ?, ?)",
                    (owner, _now()),
                )
        except sqlite3.IntegrityError as exc:
            _UPDATE_LOCK.release()
            raise UpdateError("An update operation is active in another process") from exc
        except sqlite3.Error:
            _UPDATE_LOCK.release()
            raise
        return owner

    def _release_operation(self, owner: str) -> None:
        try:
            with self.storage.connect() as connection:
                connection.execute(
                    "DELETE FROM sync_locks WHERE name='update' AND owner=?",
                    (owner,),
                )
        finally:
            _UPDATE_LOCK.release()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(64 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def platform_python_version() -> str:
    return ".".join(map(str, sys.version_info[:3]))


def _schema_version(storage: Storage) -> int:
    with storage.connect() as connection:
        return int(connection.execute("PRAGMA user_version").fetchone()[0])
