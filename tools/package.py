"""Build offline CLI archives or an independent source archive from a checkout."""
import argparse
import gzip
import hashlib
import io
from pathlib import Path
import re
import tarfile
import zipfile

from dependencies import ROOT, packages, notices

TOP = ["Cargo.toml", "Cargo.lock", "LICENSE", "README.md", "README.zh-CN.md",
       ".gitignore", ".gitattributes", "fuzz/Cargo.toml", "fuzz/Cargo.lock"]
FOLDERS = [".github", "crates", "docs", "examples", "fixtures", "fuzz/fuzz_targets",
           "include", "formats", "samples", "tools"]
# Explicit allowlist. Releasing a new format must never make its source
# description, rule files, or compiler part of the binary distribution.
CATALOG = [(name, file, None if number == "-" else int(number), auto == "1", int(modules))
           for name, file, number, auto, modules in (
               row.split("\t") for row in (ROOT / "fixtures/catalog.tsv").read_text().splitlines()[1:])]
EXTRA = [("mach-o", "universal.macho", 8, True, 0), ("pe", "header64.pe", 9, True, 0)]
BINARY_FILES = ["LICENSE", "docs/cli.md", "docs/mach-o.md", "docs/formats.md",
                "samples/header32le.elf", "samples/response.rtu", "samples/exception.rtu",
                *(f"samples/{file}" for _, file, *_ in CATALOG + EXTRA)]
VERSION = re.search(r'^version = "([^"]+)"', (ROOT / "Cargo.toml").read_text(), re.M)[1]


def source_files():
    names = list(TOP)
    for folder in FOLDERS:
        for f in (ROOT / folder).rglob("*"):
            if any(x in f.relative_to(ROOT).parts for x in ("target", "__pycache__", ".DS_Store", ".git")):
                continue
            if f.is_symlink() or not f.is_file() or f.name.startswith("._"):
                continue
            names.append(f.relative_to(ROOT).as_posix())
    for name in sorted(names):
        yield name, ((ROOT / name).read_bytes(), 0o755 if name.endswith(".sh") else 0o644)


def write_archive(dest, stem, entries, windows):
    out = dest / (stem + (".zip" if windows else ".tar.gz"))
    if windows:
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for key, (data, mode) in sorted(entries.items()):
                info = zipfile.ZipInfo(f"{stem}/{key}")
                info.external_attr = (0o100000 | mode) << 16
                info.create_system = 3
                archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
    else:
        with out.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz:
            with tarfile.open(mode="w|", fileobj=gz) as archive:
                for key, (data, mode) in sorted(entries.items()):
                    info = tarfile.TarInfo(f"{stem}/{key}")
                    info.size = len(data)
                    info.mode = mode
                    archive.addfile(info, io.BytesIO(data))
    print(f"{out.name}  {out.stat().st_size:,} bytes")
    return out


def quickstart(cmd):
    return f"""# Prism {VERSION}

Open a terminal here. The executable contains the CLI, TUI, compiled Prism layouts,
and the four KSY entries with all their imports. You can copy the executable
alone to another directory. The samples below are optional.

在解压目录打开终端即可运行。单独复制可执行文件也能使用 CLI、TUI 和所有内嵌描述。
示例输入可选。分发包中的许可证和第三方声明请随再分发版本保留。

```text
{cmd} formats
{cmd} hex "01 03 00 00 00 0A C5 CD" -f modbus-rtu
{cmd} get samples/header64le.elf header.entry
{cmd} get samples/universal.macho "slices[1].header.architecture"
{cmd} inspect samples/header64.pe
{cmd} get samples/dns.pcapng "blocks[2].dns.answers[0].name"
{cmd} inspect samples/ipv6-udp.bin -f ipv6
{cmd} validate samples/firmware.uimg
{cmd} inspect samples/ipv4-tcp.bin -f ipv4 -o json
{cmd} inspect samples/ipv4-tcp.bin --schema @ksy/ipv4 --expand
{cmd} tui samples/split.png --lang zh-CN
```

Choose a format and press Enter in the TUI. Use `-f` for bare protocol data and JSON.
Press `?` for help, `i` for language, `q` to quit. See [formats](docs/formats.md) and [CLI / TUI](docs/cli.md).
TUI 启动时先选择格式并按回车。裸协议报文和 JSON 请用 `-f` 指定。
按 `?` 查看帮助，`i` 切换语言，`q` 退出。默认使用 Prism 描述。
`--schema @ksy/elf`、`@ksy/png`、`@ksy/ipv4` 和 `@ksy/tcp` 选择官方 KSY 字段路径。

Custom descriptions are optional. The separate source archive `prism-{VERSION}-src.tar.gz`
includes editable layouts, official KSY sources, developer guides, and tests.
可编辑的格式描述、开发文档和测试在单独的源码包内。
""".encode("utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", action="store_true")
    parser.add_argument("--binary", nargs=2, action="append", default=[], metavar=("PLATFORM", "FILE"))
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    if not args.source and not args.binary:
        parser.error("choose --source or --binary")
    args.out.mkdir(parents=True, exist_ok=True)
    results = []
    if args.source:
        results.append(write_archive(args.out, f"prism-{VERSION}-src", dict(source_files()), False))
    if args.binary:
        bundle_info = (ROOT / "formats/ksy/README.md").read_text(encoding="utf-8").split("\n\n")[1]
        licenses = ("Kaitai Struct format library\n\n" + bundle_info + "\n\n"
                    + notices(packages())).encode("utf-8")
    seen = {"src"}
    for label, file in args.binary:
        if not re.fullmatch(r"[a-z0-9_-]+", label) or label in seen:
            parser.error("invalid or duplicate platform")
        seen.add(label)
        binary = Path(file)
        windows = binary.suffix == ".exe"
        entries = {name: ((ROOT / name).read_bytes(), 0o644) for name in BINARY_FILES}
        entries["prism.exe" if windows else "prism"] = (binary.read_bytes(), 0o755)
        entries["THIRD_PARTY.txt"] = (licenses, 0o644)
        entries["START.md"] = (quickstart(".\\prism.exe" if windows else "./prism"), 0o644)
        results.append(write_archive(args.out, f"prism-{VERSION}-{label}", entries, windows))
    sums = "".join(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n" for f in results)
    (args.out / "SHA256SUMS").write_bytes(sums.encode("ascii"))


if __name__ == "__main__":
    main()
