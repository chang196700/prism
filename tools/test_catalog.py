"""Build an alternate catalog without touching any Rust file, then run it alone."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def run():
    target = ROOT / "target/catalog-test"
    target.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target) as temp:
        work = Path(temp)
        checkout = work / "source"
        checkout.mkdir()
        for item in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(ROOT / item, checkout / item)
        for package in ("crates", "formats", "samples"):
            shutil.copytree(ROOT / package, checkout / package)
        formats = checkout / "formats"
        (formats / "manifest.toml").write_text("""version = 1
[[format]]
id = "instrument"
aliases = ["meter"]
version = "1.0"
description = "instrument.prism"
""", encoding="utf-8")
        (formats / "instrument.prism").write_text("""layout instrument {
  import measurement
  probe high "instrument prefix" if available >= 2 && be(0,2) == 'PS'
  field root.marker = bytes(0,2)
  call measure
}
""", encoding="utf-8")
        exe = "prism.exe" if os.name == "nt" else "prism"
        standalone = work / "empty"
        standalone.mkdir()
        env = {**os.environ, "CARGO_TARGET_DIR": str(target / "build")}

        def launch(args, expected=0):
            p = subprocess.run([standalone / exe, *args, "-o", "json"], cwd=standalone,
                               capture_output=True, check=False)
            if p.returncode != expected:
                raise RuntimeError((args, p.returncode, p.stderr))
            return json.loads(p.stdout)

        def build():
            subprocess.run(["cargo", "build", "--locked", "-q", "-p", "prism-cli",
                            "--no-default-features"], env=env, cwd=checkout, check=True)
            shutil.copy2(target / "build/debug" / exe, standalone / exe)

        for endian, expected in [(0, 258), (1, 513)]:
            # Only an imported file changes on the second build.
            (formats / "measurement.prism").write_text(
                "rule measure {\n  field root.value = uint(2,2," + str(endian) + ")\n}\n",
                encoding="utf-8")
            build()
            # Ensure even a baked-in absolute checkout path could not work.
            hidden = work / "hidden"
            checkout.rename(hidden)
            try:
                catalog = launch(["formats"])["data"]
                assert [e["id"] for e in catalog] == ["instrument"]
                auto = launch(["hex", "50 53 01 02"])
                manual = launch(["hex", "50 53 01 02", "--format", "meter"])
                assert auto["fields"] == manual["fields"]
                assert auto["fields"][1]["value"] == expected
                assert auto["schema"]["exact"] == catalog[0]["exact"]
                assert auto["schema"]["storage"] == "embedded"
                assert auto["schema"]["modules"][1]["id"] == "measurement"
                launch(["hex", "7f454c46", "--format", "elf"], 5)
                launch(["hex", "7f454c46"], 5)
                if endian:
                    assert digest != catalog[0]["exact"]
                digest = catalog[0]["exact"]
            finally:
                hidden.rename(checkout)
        # The second layout intentionally overlaps the first. Neither the
        # more confident probe nor manifest order may resolve the ambiguity.
        with (formats / "manifest.toml").open("a", encoding="utf-8") as manifest:
            manifest.write("""
[[format]]
id = "alternate"
version = "1.0"
description = "alternate.prism"
""")
        (formats / "alternate.prism").write_text("""layout alternate {
  probe low "alternate marker" if available >= 2 && oneof(be(0,2),'PS','PX')
  field root.value = uint(2,2,0)
}
""", encoding="utf-8")
        build()
        assert launch(["hex", "50 58 01 02"])["format"] == "alternate"
        assert launch(["hex", "50 53 01 02", "-f", "alternate"])["format"] == "alternate"
        (standalone / "input").write_bytes(b"PS12")
        for cmd in [["inspect", "input"], ["validate", "input"], ["get", "input", "value"],
                    ["detect", "input"], ["hex", "50 53 01 02"]]:
            out = subprocess.run([standalone / exe, *cmd], cwd=standalone, capture_output=True)
            assert out.returncode == 5 and b"format.ambiguous" in out.stderr
            if cmd[0] != "detect":
                assert not out.stdout
            assert b"--format instrument" in out.stderr and b"--format alternate" in out.stderr
            result = launch(cmd, 5)
            candidates = result["data"] if cmd[0] == "detect" else result["detection"]
            assert [c["format"] for c in candidates["candidates"]] == ["instrument", "alternate"]
            assert not result.get("fields") and not result.get("format")
        (standalone / "other").write_bytes(b"PX12")
        diff = launch(["diff", "input", "other", "--structured"], 5)
        assert diff["fields"] == [] and diff["ranges"]
        diff = launch(["diff", "input", "other", "-f", "alternate"], 0)
        assert diff["exit_code"] == 0
    print("Data-only replacement, aliases, standalone launch and unique/ambiguous selection passed")


if __name__ == "__main__":
    run()
