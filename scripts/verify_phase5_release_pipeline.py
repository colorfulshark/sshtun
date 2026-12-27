#!/usr/bin/env python3
"""
Phase 5 Release Pipeline & Packaging Static/Functional Validator.
Checks:
  1. GitHub Actions workflow YAML validity and 4-target x 2-arch matrix completeness
  2. Signing, notarization, SHA256SUMS, and GitHub Release publishing steps
  3. 3-way IPC JSON Schema byte-for-byte parity (Rust / Windows / macOS)
  4. All packaging manifests (nFPM, Flatpak, WiX XML, MSIX XML, macOS plist/entitlements, systemd units)
  5. End-to-end simulation of generate_release_notes.py & SHA-256 verification across all 4x2 artifacts
"""
import configparser
import hashlib
import pathlib
import plistlib
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import yaml

REPO = pathlib.Path(__file__).resolve().parent.parent


def check_workflows() -> None:
    ci_path = REPO / ".github/workflows/ci.yml"
    rel_path = REPO / ".github/workflows/release.yml"
    assert ci_path.is_file(), "missing .github/workflows/ci.yml"
    assert rel_path.is_file(), "missing .github/workflows/release.yml"

    ci = yaml.safe_load(ci_path.read_text(encoding="utf-8"))
    rel = yaml.safe_load(rel_path.read_text(encoding="utf-8"))

    # Note: PyYAML parses bare `on:` as boolean True
    rel_on = rel.get(True) or rel.get("on")
    assert "push" in rel_on and "v*.*.*" in rel_on["push"]["tags"], "release.yml must trigger on v*.*.* tags"
    assert "workflow_dispatch" in rel_on, "release.yml must support workflow_dispatch"

    jobs = rel["jobs"]
    for required_job in ("preflight", "linux-server", "linux-desktop", "macos-universal2", "windows", "publish-release"):
        assert required_job in jobs, f"release.yml missing job '{required_job}'"

    # Verify 2 architectures per target
    ld_runners = {item["runner"] for item in jobs["linux-desktop"]["strategy"]["matrix"]["include"]}
    assert {"ubuntu-24.04", "ubuntu-24.04-arm"} <= ld_runners, f"linux-desktop missing dual-arch runners: {ld_runners}"

    win_runners = {item["runner"] for item in jobs["windows"]["strategy"]["matrix"]["include"]}
    assert {"windows-latest", "windows-11-arm"} <= win_runners, f"windows missing dual-arch runners: {win_runners}"

    rel_raw = rel_path.read_text(encoding="utf-8")
    for token in (
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-musl",
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "x86_64-pc-windows-msvc",
        "aarch64-pc-windows-msvc",
        "MACOS_APP_CERT_P12_BASE64",
        "APPLE_API_KEY_P8_BASE64",
        "WINDOWS_SIGN_PFX_BASE64",
        "SHA256SUMS.txt",
        "softprops/action-gh-release@v2",
        "verify_phase5_lifecycle_linux.sh",
        "verify_phase5_lifecycle_macos.sh",
        "verify_phase5_lifecycle_windows.ps1",
    ):
        assert token in rel_raw, f"release.yml missing expected token: {token}"

    # Ensure CI workflow also covers all 4 platforms
    ci_jobs = ci["jobs"]
    for required_ci in ("schema-and-packaging-lint", "rust-core-and-server", "linux-desktop", "macos-universal2", "windows-native"):
        assert required_ci in ci_jobs, f"ci.yml missing job '{required_ci}'"

    print("[OK] GitHub Actions workflows (ci.yml + release.yml) validated across 4 targets x 2 architectures")


def check_schema_parity() -> None:
    paths = [
        REPO / "crates/sshtun-ipc/schema/ipc-schema.json",
        REPO / "apps/windows/Schema/ipc-schema.json",
        REPO / "apps/macos/Schema/ipc-schema.json",
    ]
    hashes = {str(p.relative_to(REPO)): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    unique = set(hashes.values())
    assert len(unique) == 1, f"IPC JSON Schema mismatch across clients: {hashes}"
    print(f"[OK] 3-way IPC JSON Schema parity verified (sha256={next(iter(unique))[:16]}...)")


def check_packaging_manifests() -> None:
    # nFPM configs
    for nfpm_file in (REPO / "packaging/nfpm/sshtun.yaml", REPO / "packaging/nfpm/sshtun-desktop.yaml"):
        doc = yaml.safe_load(nfpm_file.read_text(encoding="utf-8"))
        assert doc["name"] in ("sshtun", "sshtun-desktop")
        assert "scripts" in doc and "postinstall" in doc["scripts"]
        for script_rel in doc["scripts"].values():
            sp = REPO / script_rel
            assert sp.is_file(), f"missing script {script_rel}"

    # Flatpak manifest
    fp = yaml.safe_load((REPO / "packaging/flatpak/io.github.sshtun.SSHTun.yml").read_text(encoding="utf-8"))
    assert fp["id"] == "io.github.sshtun.SSHTun"
    assert fp["command"] == "sshtun-desktop"

    # Windows WiX v4 & MSIX XML
    ET.parse(REPO / "packaging/windows/SSHTun.wxs")
    ET.parse(REPO / "packaging/windows/Package.appxmanifest")

    # macOS plist & entitlements
    with (REPO / "packaging/macos/Info.plist").open("rb") as f:
        info = plistlib.load(f)
    assert info["CFBundleIdentifier"] == "io.github.sshtun.SSHTun"
    with (REPO / "packaging/macos/SSHTun.entitlements").open("rb") as f:
        ent = plistlib.load(f)
    assert ent.get("com.apple.security.app-sandbox") is False

    # systemd units
    for unit in (
        REPO / "packaging/systemd/sshtun.service",
        REPO / "packaging/systemd/sshtun@.service",
        REPO / "packaging/systemd/sshtun-user.service",
    ):
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        cp.read(unit, encoding="utf-8")
        assert "Unit" in cp and "Service" in cp and "Install" in cp, f"malformed systemd unit: {unit}"

    # Verify signing/notarization hooks exist in macOS & Windows build scripts
    mac_build = (REPO / "scripts/build_phase4_macos.sh").read_text(encoding="utf-8")
    for token in ("notarytool submit", "stapler staple", "stapler validate", "codesign --verify --deep --strict"):
        assert token in mac_build, f"build_phase4_macos.sh missing '{token}'"

    win_build = (REPO / "scripts/build_phase4_windows.ps1").read_text(encoding="utf-8")
    for token in ("signtool.exe", "Get-AuthenticodeSignature", "WINDOWS_SIGN_PFX_BASE64", "makeappx.exe"):
        assert token in win_build, f"build_phase4_windows.ps1 missing '{token}'"

    # Guard against PowerShell "$var:" parse errors in double-quoted strings (only valid scopes allowed)
    import re
    valid_ps_scopes = {"env", "script", "global", "local", "private", "using"}
    for ps_file in sorted((REPO / "scripts").glob("*.ps1")):
        for lineno, line in enumerate(ps_file.read_text(encoding="utf-8").splitlines(), 1):
            for m in re.finditer(r"\$([A-Za-z_][A-Za-z0-9_]*):", line):
                if m.group(1).lower() not in valid_ps_scopes:
                    raise AssertionError(
                        f"Invalid PowerShell variable-colon syntax '${m.group(1)}:' in {ps_file.name}:{lineno} (use '${{{m.group(1)}}}:')"
                    )

    print("[OK] All packaging manifests (nFPM, Flatpak, WiX, MSIX, macOS plist/entitlements, systemd, signing hooks) validated")


def check_release_notes_and_checksums() -> None:
    expected_assets = [
        "sshtun_0.1.0_amd64.deb",
        "sshtun_0.1.0_arm64.deb",
        "sshtun-0.1.0-1.x86_64.rpm",
        "sshtun-0.1.0-1.aarch64.rpm",
        "sshtun-0.1.0-x86_64-unknown-linux-musl.tar.gz",
        "sshtun-0.1.0-aarch64-unknown-linux-musl.tar.gz",
        "sshtun-desktop_0.1.0_amd64.deb",
        "sshtun-desktop_0.1.0_arm64.deb",
        "sshtun-desktop-0.1.0-1.x86_64.rpm",
        "sshtun-desktop-0.1.0-1.aarch64.rpm",
        "sshtun-desktop-0.1.0-x86_64.flatpak",
        "sshtun-desktop-0.1.0-aarch64.flatpak",
        "sshtun-0.1.0-macos-universal2.dmg",
        "sshtun-0.1.0-macos-universal2.pkg",
        "sshtun-0.1.0-universal-apple-darwin.tar.gz",
        "sshtun-0.1.0-windows-x64.msi",
        "sshtun-0.1.0-windows-arm64.msi",
        "sshtun-0.1.0-windows-x64.msix",
        "sshtun-0.1.0-windows-arm64.msix",
        "sshtun-0.1.0-windows-x64.zip",
        "sshtun-0.1.0-windows-arm64.zip",
    ]
    with tempfile.TemporaryDirectory(prefix="sshtun-rel-sim-") as tmp:
        d = pathlib.Path(tmp)
        for name in expected_assets:
            (d / name).write_bytes(f"sshtun-mock-{name}\n".encode("utf-8"))

        subprocess.run(
            [
                sys.executable,
                str(REPO / "scripts/generate_release_notes.py"),
                "--version",
                "0.1.0",
                "--assets-dir",
                str(d),
            ],
            check=True,
            stdout=subprocess.PIPE,
        )
        subprocess.run(["sha256sum", "-c", "SHA256SUMS.txt"], cwd=d, check=True, stdout=subprocess.PIPE)
        notes = (d / "RELEASE_NOTES.md").read_text(encoding="utf-8")
        for needle in ("Linux Server (Static musl)", "Linux Desktop (GTK4)", "macOS", "Windows", "Universal2"):
            assert needle in notes, f"RELEASE_NOTES.md missing section '{needle}'"
        sums_lines = (d / "SHA256SUMS.txt").read_text(encoding="utf-8").strip().splitlines()
        assert len(sums_lines) == len(expected_assets), f"expected {len(expected_assets)} checksums, got {len(sums_lines)}"

    print(f"[OK] Release notes & SHA256SUMS.txt generation verified across all {len(expected_assets)} simulated 4x2 artifacts")


def main() -> int:
    check_workflows()
    check_schema_parity()
    check_packaging_manifests()
    check_release_notes_and_checksums()
    print("\nALL PHASE 5 PIPELINE & PACKAGING VALIDATIONS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
