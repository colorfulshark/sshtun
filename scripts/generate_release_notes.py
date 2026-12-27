#!/usr/bin/env python3
"""
Generate deterministic SHA256SUMS.txt and Markdown Release Notes for SSHTun releases.

Usage:
    python3 scripts/generate_release_notes.py --version 0.1.0 --assets-dir dist --out-notes dist/RELEASE_NOTES.md
"""
import argparse
import hashlib
import pathlib
import sys


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def human_size(num: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if num < 1024 or unit == "GiB":
            return f"{num:.2f} {unit}" if unit != "B" else f"{num} B"
        num /= 1024.0
    return f"{num} B"


def classify_asset(name: str) -> tuple[str, str, str]:
    if "windows" in name:
        arch = "arm64" if "arm64" in name else "x86_64"
        fmt = name.rsplit(".", 1)[-1].upper()
        return ("Windows", arch, f".{fmt.lower()}")
    if "macos" in name or "apple-darwin" in name:
        fmt = "tar.gz" if name.endswith(".tar.gz") else name.rsplit(".", 1)[-1]
        return ("macOS", "Universal2 (`x86_64` + `arm64`)", f".{fmt}")
    if name.startswith("sshtun-desktop"):
        arch = "arm64" if ("arm64" in name or "aarch64" in name) else "x86_64"
        fmt = name.rsplit(".", 1)[-1]
        return ("Linux Desktop (GTK4)", arch, f".{fmt}")
    if name.startswith("sshtun"):
        arch = "arm64" if ("arm64" in name or "aarch64" in name) else "x86_64"
        fmt = "tar.gz" if name.endswith(".tar.gz") else name.rsplit(".", 1)[-1]
        return ("Linux Server (Static musl)", arch, f".{fmt}")
    return ("Other", "-", "-")


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate SSHTun SHA256SUMS and Release Notes")
    parser.add_argument("--version", required=True, help="Release semver (without leading v)")
    parser.add_argument("--assets-dir", required=True, type=pathlib.Path)
    parser.add_argument("--out-sums", type=pathlib.Path, default=None)
    parser.add_argument("--out-notes", type=pathlib.Path, default=None)
    args = parser.parse_args()

    assets_dir: pathlib.Path = args.assets_dir
    if not assets_dir.is_dir():
        print(f"error: assets directory not found: {assets_dir}", file=sys.stderr)
        return 1

    excluded = {"SHA256SUMS", "SHA256SUMS.txt", "SHA256SUMS.txt.asc", "RELEASE_NOTES.md"}
    allowed_exts = (".deb", ".rpm", ".tar.gz", ".flatpak", ".dmg", ".pkg", ".msi", ".msix", ".zip")
    files = sorted(
        p for p in assets_dir.iterdir()
        if p.is_file()
        and p.name not in excluded
        and any(p.name.endswith(ext) for ext in allowed_exts)
    )
    if not files:
        print(f"error: no release artifacts found in {assets_dir}", file=sys.stderr)
        return 1

    sums_lines = []
    rows = []
    for p in files:
        digest = sha256_file(p)
        sums_lines.append(f"{digest}  {p.name}")
        target, arch, fmt = classify_asset(p.name)
        rows.append((target, arch, fmt, p.name, human_size(p.stat().st_size), digest[:16]))

    out_sums = args.out_sums or (assets_dir / "SHA256SUMS.txt")
    out_sums.write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

    notes = [
        f"# SSHTun v{args.version}",
        "",
        "Cross-platform native SSH tunnel manager (`L-R`, `R-L`, `-D`, `-R` reverse SOCKS5 with CIDR ACL) powered by a pure-Rust `russh` daemon, local IPC, pure-text atomic TOML + JSONL storage, and native clients across Linux Server, Linux Desktop (GTK4/libadwaita), macOS (SwiftUI/AppKit Universal2), and Windows (WinUI 3 NativeAOT).",
        "",
        "## Release Artifacts (4 Targets × 2 Architectures)",
        "",
        "| Target | Architecture | Format | Artifact | Size | SHA-256 (prefix) |",
        "| :--- | :--- | :--- | :--- | ---: | :--- |",
    ]
    for target, arch, fmt, name, size, short_hash in rows:
        notes.append(f"| {target} | {arch} | `{fmt}` | `{name}` | {size} | `{short_hash}...` |")

    notes.extend([
        "",
        "## Integrity Verification",
        "",
        "```bash",
        "# Linux / macOS",
        "sha256sum -c --ignore-missing SHA256SUMS.txt",
        "# macOS alternative",
        "shasum -a 256 -c --ignore-missing SHA256SUMS.txt",
        "```",
        "",
        "```powershell",
        "# Windows PowerShell",
        "Get-FileHash .\\sshtun-" + args.version + "-windows-x64.msi -Algorithm SHA256",
        "```",
        "",
    ])

    out_notes = args.out_notes or (assets_dir / "RELEASE_NOTES.md")
    out_notes.write_text("\n".join(notes), encoding="utf-8")
    print(f"Wrote {len(files)} checksums to {out_sums} and release notes to {out_notes}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
