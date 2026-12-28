"""Cross-check generated inputs with independent readers. No input is executed."""
import argparse
import gzip
import io
import json
import re
from pathlib import Path
import subprocess
import tarfile
import tempfile
import wave
import zipfile
import zlib


def check_messages():
    layouts = Path(__file__).resolve().parents[1] / "formats"
    messages = {}
    for line in (layouts / "zh-CN.tsv").read_text(encoding="utf-8").splitlines():
        key, value = line.split("\t", 1)
        assert key not in messages and value.strip(), key
        messages[key] = value
    codes = {code for source in layouts.glob("*.prism")
             for code in re.findall(r"^\s*(?:check|assert|warn|info) ([\w.-]+)\(",
                                    source.read_text(encoding="utf-8"), re.M)}
    assert not codes - messages.keys(), sorted(codes - messages.keys())
    print(f"PASS Chinese messages for {len(codes)} layout diagnostic codes")


def inspect(exe, path, kind):
    p = subprocess.run([exe, "inspect", path, "-o", "json"], capture_output=True, timeout=45)
    assert p.returncode == 0, (path, p.stderr[:500])
    data = json.loads(p.stdout)
    assert data["format"] == kind and data["status"] == "ok", path
    return {field["path"]: field["value"] for field in data["fields"]}


def containers(exe, out):
    class Streaming(io.BytesIO):
        def seek(self, *args):
            raise io.UnsupportedOperation

    for i, stream in enumerate((io.BytesIO(), Streaming())):
        with zipfile.ZipFile(stream, "w") as z:
            z.writestr("raw.txt", b"raw")
            z.writestr("a/b.txt", b"hello" * 200, zipfile.ZIP_DEFLATED)
            with z.open("write64", "w", force_zip64=True) as f:
                f.write(b"small")
            z.comment = b"trailing PK\x05\x06" + bytes(18)
        path = out / f"archive{i}.zip"
        path.write_bytes(stream.getvalue())
        fields = inspect(exe, path, "zip")
        # Python's reader searches for the last EOCD signature, even within
        # an archive comment. Use the independent writer's directory here.
        assert fields["entry_count"] == len(z.filelist)
        for j, item in enumerate(z.filelist):
            for key, value in (("name", item.filename), ("crc32", item.CRC),
                               ("local_offset", item.header_offset),
                               ("uncompressed_size", item.file_size),
                               ("compressed_size", item.compress_size)):
                assert fields[f"entries[{j}].{key}"] == value, (item, key)
    for level in (0, 1, 9):
        path = out / f"member{level}.gz"
        path.write_bytes(gzip.compress(b"Prism" * 40000, compresslevel=level, mtime=0))
        fields = inspect(exe, path, "gzip")
        content = gzip.decompress(path.read_bytes())
        assert fields["trailer.crc32"] == zlib.crc32(content)
        assert fields["trailer.isize"] == len(content)
        assert fields["content_checked"] == (level == 0)
    for fmt in (tarfile.USTAR_FORMAT, tarfile.PAX_FORMAT, tarfile.GNU_FORMAT):
        path = out / f"archive{fmt}.tar"
        with tarfile.open(path, mode="w", format=fmt) as t:
            for name, n in (("hello", 0), ("a/" * 55 + "test", 514)):
                member = tarfile.TarInfo(name)
                member.size = n
                t.addfile(member, io.BytesIO(bytes(n)))
        fields = inspect(exe, path, "tar")
        with tarfile.open(path) as t:
            for j, item in enumerate(t):
                if fmt == tarfile.USTAR_FORMAT or j == 0:
                    assert fields[f"entries[{j}].path"] == item.name
                    assert fields[f"entries[{j}].size"] == item.size
            assert fields["entry_count"] == (2 if fmt == tarfile.USTAR_FORMAT else 3)
    path = out / "tone.wav"
    with wave.open(str(path), "wb") as w:
        w.setparams((2, 3, 44100, 0, "NONE", "not compressed"))
        w.writeframes(bytes(48))
    fields = inspect(exe, path, "wav")
    with wave.open(str(path)) as w:
        assert fields["fmt.channels"] == w.getnchannels()
        assert fields["fmt.sample_rate"] == w.getframerate()
        assert fields["fmt.bits_per_sample"] == w.getsampwidth() * 8
        assert fields["chunks[1].frame_count"] == w.getnframes()
    print("PASS ZIP, gzip, TAR and WAVE against Python standard library")


def images(exe, out):
    from PIL import Image
    width, height = 137, 151
    raw = bytes((n * 73 + n // 37) % 256 for n in range(width * height * 3))
    rgb = Image.frombytes("RGB", (width, height), raw)
    alpha = rgb.convert("RGBA")
    alpha.putalpha(128)
    second = rgb.transpose(Image.Transpose.FLIP_LEFT_RIGHT)
    animated = dict(save_all=True, append_images=[second], duration=100, loop=0)
    for kind, key, variants in (
        ("jpeg", "frame", [(rgb, {}), (rgb, {"progressive": True}),
                           (rgb, {"restart_marker_blocks": 2}), (rgb.convert("CMYK"), {})]),
        ("gif", "header", [(rgb, {}), (rgb, animated)]),
        ("bmp", "dib", [(rgb, {}), (alpha, {}), (rgb.convert("L"), {}), (rgb.convert("1"), {})]),
        ("webp", "image", [(rgb, {}), (rgb, {"lossless": True}), (alpha, {}), (rgb, animated)]),
    ):
        for i, (src, options) in enumerate(variants):
            path = out / f"image{i}.{kind}"
            src.save(path, **options)
            fields = inspect(exe, path, kind)
            with Image.open(path) as check:
                check.load()
                assert (fields[f"{key}.width"], fields[f"{key}.height"]) == check.size
                if kind == "gif":
                    assert fields["frame_count"] == check.n_frames
                if options.get("progressive"):
                    assert fields["scan_count"] > 1
                if options.get("restart_marker_blocks"):
                    assert any(v > 0 for k, v in fields.items() if k.endswith(".restart_count"))
        print(f"PASS {kind} vs Pillow, {len(variants)} variants")


def pe(exe, path):
    import pefile
    fields = inspect(exe, path, "pe")
    with pefile.PE(str(path)) as image:
        assert fields["header.machine"] == image.FILE_HEADER.Machine
        assert fields["optional.address_of_entry_point"] == image.OPTIONAL_HEADER.AddressOfEntryPoint
        assert fields["optional.image_base"] == image.OPTIONAL_HEADER.ImageBase
        assert fields["header.number_of_sections"] == len(image.sections)
        for i, section in enumerate(image.sections):
            assert fields[f"sections[{i}].name"] == section.Name.rstrip(b"\0").decode()
        for i, entry in enumerate(getattr(image, "DIRECTORY_ENTRY_IMPORT", [])[:128]):
            assert fields[f"imports[{i}].name"] == entry.dll.decode()
    print(f"PASS {path.name} vs pefile")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("exe", type=Path)
    parser.add_argument("--pillow", action="store_true", help="Also use Pillow to make images")
    parser.add_argument("--pe", type=Path, action="append", help="Also compare PE files via pefile")
    args = parser.parse_args()
    check_messages()
    exe = args.exe.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        containers(exe, Path(tmp))
        if args.pillow:
            images(exe, Path(tmp))
        for path in args.pe or []:
            pe(exe, path)


if __name__ == "__main__":
    main()
