"""Compare Prism with Apple's lipo and otool on macOS, without running input files."""
import argparse
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def output(*args):
    return subprocess.check_output(args, text=True)


def compare(exe, path):
    fields = json.loads(output(exe, "inspect", path, "-o", "json"))["fields"]
    values = {f["path"]: f for f in fields}

    def check(key, expected):
        actual = values[key]["value"]
        if actual != expected:
            raise ValueError(f"{path} {key} expected {expected!r}, got {actual!r}")

    def span(key, start, length):
        spans = values[key]["spans"]
        actual = [(s["offset"], s["len"]) for s in spans]
        if actual != [(start, length)]:
            raise ValueError(f"{path} {key} expected {start}+{length}, got {actual}")

    archs = output("lipo", "-archs", path).split()
    if not archs:
        raise ValueError(f"{path} lipo returned no architecture")
    detail = output("lipo", "-detailed_info", path)
    offsets = [int(n) for n in re.findall(r"^ +offset (\d+)", detail, re.M)]
    sizes = [int(n) for n in re.findall(r"^ +size (\d+)", detail, re.M)]
    if offsets:
        check("fat_header.nfat_arch", len(archs))
    commands = sections = 0
    for i, arch in enumerate(archs):
        owner, base = "", 0
        if offsets:
            owner, base = f"slices[{i}].", offsets[i]
            check(f"architectures[{i}].offset", base)
            check(f"architectures[{i}].size", sizes[i])
            span(f"slices[{i}]", base, sizes[i])
        text = output("otool", "-arch", arch, "-hl", path)
        header, *loads = re.split(r"^Load command \d+\n", text, flags=re.M)
        keys = "magic cputype cpusubtype caps filetype ncmds sizeofcmds flags".split()
        numbers = [int(s, 0) for s in header.splitlines()[-1].split()]
        if len(numbers) != len(keys):
            raise ValueError(f"{path} unexpected otool header: {header}")
        h = dict(zip(keys, numbers))
        h["cpusubtype"] |= h.pop("caps") << 24
        check(owner + "header.architecture", arch)
        for key, value in h.items():
            check(owner + "header." + key, value)
        check(owner + "header.ncmds", len(loads))
        pos = base + (32 if h["magic"] == 0xfeedfacf else 28)
        for j, load in enumerate(loads):
            command, *sects = load.split("\nSection\n")
            key = owner + f"load_commands[{j}]"
            kind = re.search(r"^ +cmd (\S+)", command, re.M)[1]
            size = int(re.search(r"^ +cmdsize (\d+)", command, re.M)[1])
            check(key + ".kind", kind)
            check(key + ".cmdsize", size)
            span(key, pos, size)
            commands += 1
            pos += size
            if kind in ("LC_SEGMENT", "LC_SEGMENT_64"):
                check(key + ".nsects", len(sects))
            for k, section in enumerate(sects):
                prefix = f"{key}.sections[{k}]."
                fields = dict(re.findall(r"^ +(\w+) +(\S+)", section, re.M))
                for name in ("sectname", "segname"):
                    check(prefix + name, fields[name])
                for name in ("addr", "size", "offset", "reloff", "nreloc", "flags"):
                    check(prefix + name, int(fields[name], 0))
                length = int(fields["size"], 0)
                if length and int(fields["flags"], 0) & 255 not in (1, 12, 18):
                    span(prefix + "data", base + int(fields["offset"]), length)
                elif prefix + "data" in values:
                    raise ValueError(f"{path} {prefix}data has no file storage")
                sections += 1
    print(f"PASS {path}  {len(archs)} images, {commands} commands, {sections} sections")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prism", type=Path)
    parser.add_argument("inputs", type=Path, nargs="*")
    args = parser.parse_args()
    for path in args.inputs or [ROOT / "samples/arm64.macho", ROOT / "samples/universal.macho",
                                args.prism]:
        compare(args.prism.resolve(), path.resolve())


if __name__ == "__main__":
    main()
