"""Compare the pinned, trusted test corpus with KSC-generated Python readers."""
from collections import Counter
from enum import Enum
import hashlib
import importlib
import inspect
import json
import math
from pathlib import Path
import re
import subprocess
import sys
import zlib

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "target/reference-tools"
K = ROOT / "formats/ksy"
FIXTURES = ROOT / "fixtures/ksy"
sys.path[:0] = [str(TOOLS / "generated"), str(TOOLS / "python")]


def resolve(obj, path):
    for key in re.findall(r"[A-Za-z0-9_]+", path):
        obj = obj[int(key)] if key.isnumeric() else getattr(obj, key)
    return obj


def children(obj, base):
    if isinstance(obj, list):
        for index, item in enumerate(obj):
            yield f"{base}[{index}]"
    elif hasattr(obj, "__dict__"):
        params = inspect.signature(type(obj).__init__).parameters
        for key, value in vars(obj).items():
            key = key.removeprefix("_m_")
            # Constructor parameters supply context and aren't separate reads.
            if key.startswith("_") or key in params or value is None:
                continue
            yield f"{base}.{key}" if base else key


def check_case(case, binary, counts):
    from kaitaistruct import KaitaiStruct

    name = case["schema"].split("/")[-1].replace("icc-types-test", "icc_primitive_cases")
    mod = importlib.import_module(name)
    reader = getattr(mod, "".join(x.title() for x in name.split("_")))
    src = FIXTURES / case["file"]
    data = src.read_bytes()
    obj = reader.from_bytes(data)
    obj._fetch_instances()
    output = subprocess.check_output([
        binary, "inspect", src, "--schema", K / (case["schema"] + ".ksy"),
        "--expand", "-o", "json",
    ])
    fields = json.loads(output)["fields"]
    names = {f["path"] for f in fields}
    ids = {f["id"]: f["path"] for f in fields}

    def check_children(value, base):
        for k in children(value, base):
            if k not in names:
                raise ValueError(f"{src.name}: missing {k}")

    check_children(obj, "")
    for f in fields:
        path, kind, value = f["path"], f["kind"], f["value"]
        ref = resolve(obj, path)
        if isinstance(ref, Enum):
            ref = ref.value
        if kind == "struct":
            ok = isinstance(ref, KaitaiStruct)
            check_children(ref, path)
        elif kind == "reference":
            ok = ref is (resolve(obj, ids[value]) if value else obj)
        elif kind == "array":
            ok = isinstance(ref, list)
            check_children(ref, path)
        elif kind == "bytes":
            raw = b"".join(data[r["offset"]:r["offset"] + r["len"]] for r in f["spans"])
            if "logical" in f:
                logical = f["logical"]
                if logical["transform"] != "zlib":
                    raise ValueError(f"Unsupported reference transform {logical['transform']}")
                r = logical["span"]
                raw = zlib.decompress(raw)[r["offset"]:r["offset"] + r["len"]]
            ok = isinstance(ref, bytes) and ref == raw[:f.get("content_len")]
        elif kind == "float":
            ok = math.isclose(ref, value)
        else:
            ok = ref == value
        if not ok:
            raise ValueError(f"{src.name}: {path} ({kind}) differs from reference")
        counts[kind] += 1


def main():
    binary = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "target/debug/prism"
    for line in (K / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, name = line.split()
        if hashlib.sha256((K / name).read_bytes()).hexdigest() != digest:
            raise ValueError("Changed pinned input " + name)
    subprocess.run(["node", ROOT / "tools/compile_reference.cjs"], cwd=ROOT, check=True)
    cases = json.loads((FIXTURES / "matrix.json").read_text(encoding="utf-8"))
    counts = Counter()
    for case in cases:
        check_case(case, binary, counts)
    total = sum(counts.values())
    print(f"KSC 0.11.0: {len(cases)} inputs, {total} matching field and container entries")
    print(dict(sorted(counts.items())))
    if len(cases) != 28 or total != 8526:
        raise ValueError("Review the changed reference corpus or field shape")


if __name__ == "__main__":
    main()
