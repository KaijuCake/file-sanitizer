import io
import struct
import zlib

import pytest
from PIL import Image, ImageChops, ImageOps

from filesanitizer.cli import main
from filesanitizer.engine import Options, clean_bytes, scan_bytes

from . import fixtures as fx


def cats(rep):
    return {f.category for f in rep.findings}


@pytest.mark.parametrize("builder,name", [
    (fx.jpeg_tracking, "a.jpg"), (fx.png_tracking, "a.png"), (fx.webp_tracking, "a.webp"),
])
def test_metadata_found_and_removed(builder, name):
    data = builder()
    rep = scan_bytes(data, name)
    assert {"metadata", "gps"} <= cats(rep)
    rep, out, _ = clean_bytes(data, name)
    assert rep.action == "cleaned"
    after = scan_bytes(out, name)
    assert "gps" not in cats(after)
    assert not any(f.category == "metadata" for f in after.findings)
    with Image.open(io.BytesIO(out)) as im:
        assert im.size == (64, 48)
        assert not im.getexif()


def test_jpeg_orientation_applied_before_stripping():
    rep, out, _ = clean_bytes(fx.jpeg_tracking(orientation=6), "rot.jpg")
    with Image.open(io.BytesIO(out)) as im:
        assert im.size == (48, 64)  # rotated, so it still displays the right way up


def test_cli_repairs_image_watermark_in_oriented_pixel_coordinates(tmp_path):
    pytest.importorskip("cv2")
    original = tmp_path / "photo.png"
    base = Image.new("RGBA", (48, 32), (40, 90, 140, 210))
    marked = base.copy()
    marked.paste((230, 220, 210, 255), (8, 13, 14, 22))
    marked.save(original, exif=fx._exif(gps=False, orientation=6))
    original_bytes = original.read_bytes()
    output = tmp_path / "clean"

    assert main(["clean", str(original), "--remove-image-watermark", "10,8,9,6", "-o", str(output)]) == 0

    assert original.read_bytes() == original_bytes
    with Image.open(io.BytesIO(original_bytes)) as source, Image.open(output / "photo.png") as repaired:
        assert repaired.size == (32, 48)
        baseline = ImageOps.exif_transpose(source)
        for changed in ImageChops.difference(repaired, baseline).split():
            assert changed.getbbox() == (10, 8, 19, 14)
        assert all(abs(actual - expected) <= 3
                   for actual, expected in zip(repaired.getpixel((14, 11)), base.getpixel((0, 0))))


@pytest.mark.parametrize("builder,name,region,reason", [
    (fx.png_c2pa, "signed.png", (1, 1, 5, 5), "--strip-provenance"),
    (fx.png_tracking, "photo.png", (60, 40, 14, 14), "outside"),
    (fx.gif_animated, "animated.gif", (1, 1, 5, 5), "single-frame"),
])
def test_watermark_repair_rejects_uneditable_inputs(builder, name, region, reason):
    rep, out, _ = clean_bytes(builder(), name, Options(image_watermark_region=region))
    assert out is None
    assert reason in rep.error


def test_ai_label_kept_by_default_and_removable():
    _, out, _ = clean_bytes(fx.jpeg_tracking(), "ai.jpg")
    assert b"trainedAlgorithmicMedia" in out and b"DocumentID" not in out
    _, out2, _ = clean_bytes(fx.jpeg_tracking(), "ai.jpg", Options(strip_provenance=True))
    assert b"trainedAlgorithmicMedia" not in out2


def test_appended_zip_is_removed():
    data = fx.jpeg_appended_zip()
    rep = scan_bytes(data, "cat.jpg")
    assert {"appended-payload", "polyglot"} <= cats(rep)
    rep, out, _ = clean_bytes(data, "cat.jpg")
    assert b"PK\x03\x04" not in out
    assert all(f.removed for f in rep.findings if f.severity.name == "HIGH")


def test_php_in_comment_detected_and_removed():
    rep, out, _ = clean_bytes(fx.jpeg_php_comment(), "x.jpg")
    assert "embedded-script" in cats(rep)
    assert b"<?php" not in out


def test_png_trailer_and_ai_settings():
    rep = scan_bytes(fx.png_tracking(), "x.png")
    assert {"appended-payload", "ai-metadata"} <= cats(rep)
    _, out, _ = clean_bytes(fx.png_tracking(), "x.png")
    assert b"HIDDEN-DATA" not in out and b"parameters" not in out
    with Image.open(io.BytesIO(out)) as im:
        assert im.mode == "RGBA"


def test_c2pa_kept_unchanged_by_default():
    data = fx.png_c2pa()
    rep, out, _ = clean_bytes(data, "c.png")
    assert "c2pa" in cats(rep) and rep.action == "kept" and out == data


def test_c2pa_with_threat_needs_opt_in():
    data = fx.png_c2pa_with_payload()
    rep, out, _ = clean_bytes(data, "c.png")
    assert out is None and rep.action == "skipped" and "--strip-provenance" in rep.error
    rep, out, _ = clean_bytes(data, "c.png", Options(strip_provenance=True))
    assert rep.action == "cleaned" and b"caBX" not in out and b"PK" not in out


def test_animated_gif_keeps_frames():
    _, out, _ = clean_bytes(fx.gif_animated(), "a.gif")
    assert b"tracking-id" not in out
    with Image.open(io.BytesIO(out)) as im:
        assert im.n_frames == 2


def test_tiff_multipage():
    rep, out, _ = clean_bytes(fx.tiff_multipage(), "s.tiff")
    assert rep.action == "cleaned"
    with Image.open(io.BytesIO(out)) as im:
        assert im.n_frames == 2
        assert b"Spycam" not in out


def test_wrong_extension_fixed_in_output_name():
    rep, out, name = clean_bytes(fx.png_tracking(), "photo.jpg")
    assert "type-mismatch" in cats(rep)
    assert name == "photo.png"


def test_decompression_bomb_flagged():
    def chunk(t, b):
        return struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", 100000, 100000, 8, 2, 0, 0, 0)
    data = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(b"\x00" * 100)) + \
        chunk(b"IEND", b"")
    rep = scan_bytes(data, "bomb.png")
    assert "decompression-bomb" in cats(rep)
    rep, out, _ = clean_bytes(data, "bomb.png")
    assert out is None


def test_sdxl_invisible_watermark_detected_when_library_installed():
    maxdct = __import__("filesanitizer.images", fromlist=["_load_maxdct"])._load_maxdct()
    if maxdct is None:
        pytest.skip("invisible-watermark not installed")
    import numpy as np

    from filesanitizer.images import SDXL_WATERMARK_BITS

    x = np.linspace(60, 200, 512)
    base = np.stack([np.add.outer(x, x) / 2] * 3, axis=-1).astype(np.uint8)
    marked = maxdct(watermarks=SDXL_WATERMARK_BITS, wmLen=48).encode(base[:, :, ::-1].copy())[:, :, ::-1]
    buf = io.BytesIO()
    Image.fromarray(np.ascontiguousarray(marked)).save(buf, "PNG")
    rep = scan_bytes(buf.getvalue(), "sdxl.png")
    assert "invisible-watermark" in cats(rep)
    buf2 = io.BytesIO()
    Image.fromarray(base).save(buf2, "PNG")
    assert "invisible-watermark" not in cats(scan_bytes(buf2.getvalue(), "plain.png"))


def test_heic_round_trip_when_supported():
    from filesanitizer import images
    if not images.HEIF_AVAILABLE:
        pytest.skip("pillow-heif not installed")
    buf = io.BytesIO()
    fx._gradient((64, 48)).save(buf, "HEIF", exif=fx._exif(), quality=90)
    data = buf.getvalue()
    rep = scan_bytes(data, "p.heic")
    assert rep.detected_type == "heif" and "gps" in cats(rep)
    rep, out, name = clean_bytes(data, "p.heic")
    assert rep.action == "cleaned" and name == "p.heic"
    assert "gps" not in cats(scan_bytes(out, "p.heic"))
