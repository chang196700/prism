"""Inventory the locked workspace and optionally collect distributed licenses."""
import argparse
import collections
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def packages():
    data = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--all-features", "--format-version", "1"], cwd=ROOT
    )
    deps = [p for p in json.loads(data)["packages"] if p["source"] is not None]
    return sorted(deps, key=lambda p: (p["name"], p["version"]))


def inventory(deps):
    keys = ("name", "version", "license", "repository")
    return "\t".join(keys) + "\n" + "".join(
        "\t".join(p[k] or "-" for k in keys) + "\n" for p in deps
    )


def notices(deps):
    sources = collections.defaultdict(list)
    upstream = []
    by_name = {p["name"]: Path(p["manifest_path"]).parent for p in deps}
    for p in deps:
        root = Path(p["manifest_path"]).parent
        if p["name"].startswith("winapi-") and p["name"].endswith("-windows-gnu"):
            root = by_name["winapi"]
        paths = sorted(
            f for f in root.iterdir()
            if f.is_file() and any(word in f.name.lower() for word in
                                   ("license", "licence", "copying", "copyright", "notice"))
        )
        if p["name"] == "r-efi" and not paths:
            paths = [root / "AUTHORS", root / "README.md"]
        if not paths:
            raise SystemExit("Missing license sources for " + p["name"])
        name = f"{p['name']} {p['version']}"
        upstream.append(f"{name}    {p['license']}    {p['repository']}")
        for path in paths:
            sources[path.read_text(encoding="utf-8").strip()].append(f"{name} ({path.name})")
    parts = ["Prism third-party package notices", "\n".join(upstream)]
    for content, origin in sources.items():
        parts.append("\n".join(origin) + "\n\n" + content)
    return "\n\n".join(parts) + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--notices", type=Path)
    args = parser.parse_args()
    packages_list = packages()
    text = inventory(packages_list)
    dest = ROOT / "docs/dependencies.tsv"
    if args.check:
        if dest.read_text(encoding="utf-8") != text:
            raise SystemExit("Stale dependency inventory, run python3 tools/dependencies.py")
    else:
        dest.write_bytes(text.encode("utf-8"))
    if args.notices:
        args.notices.parent.mkdir(parents=True, exist_ok=True)
        args.notices.write_bytes(notices(packages_list).encode("utf-8"))
    print(f"Verified {len(packages_list)} third-party packages")


if __name__ == "__main__":
    main()
