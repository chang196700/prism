"""Verify local archives. Pass --run only for a trusted binary built here."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import zipfile

from package import BINARY_FILES, CATALOG, EXTRA, ROOT, VERSION


def entries(path):
    stem = path.name.removesuffix(".tar.gz").removesuffix(".zip") + "/"
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                assert info.filename.startswith(stem)
                yield info.filename[len(stem):], z.read(info)
    else:
        with tarfile.open(path, "r:gz") as t:
            for info in t:
                assert info.isfile() and info.name.startswith(stem)
                yield info.name[len(stem):], t.extractfile(info).read()


def standalone(exe, files, runner):
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as temp:
        binary = Path(temp) / exe
        binary.write_bytes(files[exe])
        binary.chmod(0o755)

        def invoke(*args, expected=0):
            command = ([runner] if runner else []) + [binary, *args]
            result = subprocess.run(command, cwd=temp, capture_output=True, timeout=45)
            if result.returncode != expected:
                raise RuntimeError((args, result.returncode, result.stderr))
            return result.stdout

        assert invoke("--version").decode().strip() == f"prism {VERSION}"
        unknown = json.loads(invoke("hex", "4d5a90000300000004000000ffff0000b8000000",
                                    "-o", "json", expected=5))
        assert not unknown["fields"] and not unknown["detection"]["candidates"]
        assert unknown["status"] == "needs_selection"
        info = json.loads(invoke("formats", "-o", "json"))["data"]
        catalog = {entry["id"]: entry for entry in info}
        assert len(catalog) == len(info)
        assert catalog.keys() == {row[0] for row in CATALOG}
        for name, file, number, auto, modules in CATALOG + EXTRA:
            entry = catalog[name]
            assert entry["dialect"] == "prism" and entry["storage"] == "embedded"
            assert entry["ksy"] == (f"@ksy/{name}" if modules else None)
            command = ["hex", files[f"samples/{file}"].hex(), "-o", "json"]
            assert entry["auto"] == auto and entry["number"] == number and entry["no_alloc"]
            if not auto:
                unknown = json.loads(invoke(*command, expected=5))
                assert not unknown["detection"]["candidates"] and not unknown["fields"]
            choice = [] if entry["auto"] else ["-f", name]
            report = json.loads(invoke(*command, *choice))
            assert report["format"] == name and report["schema"]["storage"] == "embedded"
            assert report["schema"]["exact"] == entry["exact"]
            assert report["fields"]
            if modules:
                alternate = json.loads(invoke(*command, "--schema", entry["ksy"], "--expand"))
                assert alternate["schema"]["dialect"] == "ksy" and alternate["fields"]
                assert len(alternate["schema"]["modules"]) == modules
        assert list(Path(temp).iterdir()) == [binary]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("directory", type=Path, nargs="?", default=ROOT / "dist")
    p.add_argument("--run", action="append", default=[], metavar="TRUSTED_PLATFORM")
    p.add_argument("--runner", type=Path, help="Optional local executable wrapper")
    args = p.parse_args()
    requested = set(args.run)
    manifest = (args.directory / "SHA256SUMS").read_text(encoding="ascii").splitlines()
    assert manifest
    for line in manifest:
        digest, name = line.split()
        m = re.fullmatch(r"prism-" + re.escape(VERSION) + r"-([a-z0-9_-]+)\.(tar\.gz|zip)", name)
        assert m, name
        archive = args.directory / name
        assert hashlib.sha256(archive.read_bytes()).hexdigest() == digest, name
        contents = list(entries(archive))
        files = dict(contents)
        assert len(files) == len(contents)
        platform = m[1]
        if platform == "src":
            assert {"fixtures/catalog.tsv", "formats/manifest.toml", "crates/prism-layout/src/lib.rs",
                    "formats/modbus-rtu.prism", "formats/mach-o.prism", "formats/ksy/executable/elf.ksy"} <= files.keys()
            assert all("target" not in Path(key).parts for key in files)
            print(f"PASS {name}  source archive")
            continue
        exe = "prism.exe" if m[2] == "zip" else "prism"
        assert files.keys() == {*BINARY_FILES, exe, "THIRD_PARTY.txt", "START.md"}
        assert not any(k.endswith((".prism", ".ksy", ".rules", ".rs", ".toml")) for k in files)
        print(f"PASS {name}  binary archive without description files")
        if platform in requested:
            standalone(exe, files, args.runner.resolve() if args.runner else None)
            requested.remove(platform)
            print(f"PASS {name}  single executable, {len(CATALOG)} layouts and four KSY entries")
    if requested:
        raise SystemExit(f"Unknown platforms {sorted(requested)}")


if __name__ == "__main__":
    main()
