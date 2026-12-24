"""Unit tests for Cheokdo v2.7 Vision Guard (vision_guard.py) and the
image path through the Semantic Witness (offline / mock only).

Covers MIME sniffing, size and decompression-bomb limits, EXIF/XMP/text
stripping for JPEG/PNG/WebP, data-URL normalization, fail-closed behavior for
rejected images, and the guarantee that no raw image or file is stored.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import vision_guard as vg  # noqa: E402
from vision_guard import (  # noqa: E402
    ImageGuardError,
    MAX_IMAGE_BYTES,
    VISION_SYSTEM_ADDENDUM,
    normalize_image,
    sniff_mime,
)
from nebius_witness import MockWitnessClient, sha256_bytes  # noqa: E402
from certificate_v2 import build_certificate_v2, verify_certificate_v2  # noqa: E402
import mcp_server  # noqa: E402


# ---------------------------------------------------------------------------
# Synthetic fixture builders (stdlib only)
# ---------------------------------------------------------------------------
def _png_chunk(ctype: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def make_png(width=1, height=1, extra_before_idat=()):
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    out = bytearray(b"\x89PNG\r\n\x1a\n")
    out += _png_chunk(b"IHDR", ihdr)
    for ctype, data in extra_before_idat:
        out += _png_chunk(ctype, data)
    idat = zlib.compress(b"\x00" + b"\x00" * (1 if width * height > 64 else width * 3))
    out += _png_chunk(b"IDAT", idat)
    out += _png_chunk(b"IEND", b"")
    return bytes(out)


def make_jpeg(width=2, height=3, with_metadata=True):
    out = bytearray(b"\xff\xd8")
    app0 = b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    out += b"\xff\xe0" + struct.pack(">H", len(app0) + 2) + app0
    if with_metadata:
        exif = b"Exif\x00\x00GPS-SECRET-LOCATION" + b"\x00" * 16
        out += b"\xff\xe1" + struct.pack(">H", len(exif) + 2) + exif
        xmp = b"http://ns.adobe.com/xap/1.0/\x00<XMP>SECRET-XMP</XMP>"
        out += b"\xff\xe1" + struct.pack(">H", len(xmp) + 2) + xmp
        com = b"SECRET-COMMENT-TEXT"
        out += b"\xff\xfe" + struct.pack(">H", len(com) + 2) + com
    sof_payload = struct.pack(">BHHB", 8, height, width, 3) + bytes(
        [1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]
    )
    out += b"\xff\xc0" + struct.pack(">H", len(sof_payload) + 2) + sof_payload
    dqt = bytes([0]) + bytes(range(64))
    out += b"\xff\xdb" + struct.pack(">H", len(dqt) + 2) + dqt
    sos = bytes([3, 1, 0x00, 2, 0x11, 3, 0x11, 0, 63, 0])
    out += b"\xff\xda" + struct.pack(">H", len(sos) + 2) + sos
    out += b"\x12\x34\x56\x78\x9a"
    out += b"\xff\xd9"
    return bytes(out)


def _riff_chunk(fourcc: bytes, data: bytes) -> bytes:
    out = fourcc + struct.pack("<I", len(data)) + data
    if len(data) & 1:
        out += b"\x00"
    return out


def make_webp(width=4, height=5, with_metadata=True):
    chunks = bytearray()
    flags = (0x08 | 0x04 | 0x20) if with_metadata else 0x00
    vp8x = bytes([flags]) + b"\x00\x00\x00" + (width - 1).to_bytes(3, "little") + (
        height - 1
    ).to_bytes(3, "little")
    chunks += _riff_chunk(b"VP8X", vp8x)
    if with_metadata:
        chunks += _riff_chunk(b"EXIF", b"GPS-SECRET-WEBP-EXIF")
        chunks += _riff_chunk(b"XMP ", b"<XMP>SECRET-WEBP-XMP</XMP>")
        chunks += _riff_chunk(b"ICCP", b"SECRET-ICC-PROFILE")
    vp8 = b"\x00\x00\x00\x9d\x01\x2a" + struct.pack("<HH", width, height) + b"\x00" * 10
    chunks += _riff_chunk(b"VP8 ", vp8)
    body = b"WEBP" + bytes(chunks)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def make_webp_lossless(width=7, height=9):
    bits = ((width - 1) & 0x3FFF) | (((height - 1) & 0x3FFF) << 14)
    vp8l = b"\x2f" + bits.to_bytes(4, "little") + b"\x00" * 10
    body = b"WEBP" + _riff_chunk(b"VP8L", vp8l)
    return b"RIFF" + struct.pack("<I", len(body)) + body


class _ChdirTmp:
    def __enter__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = os.getcwd()
        os.chdir(self.tmp.name)
        return self.tmp.name

    def __exit__(self, *exc):
        os.chdir(self.old)
        self.tmp.cleanup()


# ---------------------------------------------------------------------------
class TestSniffAndNormalize(unittest.TestCase):
    def test_png_normalizes_with_geometry_and_digest(self):
        raw = make_png(3, 2, extra_before_idat=[(b"gAMA", struct.pack(">I", 45455))])
        n = normalize_image(raw)
        self.assertEqual(n.mime, "image/png")
        self.assertEqual((n.width, n.height), (3, 2))
        self.assertEqual(n.original_sha256, hashlib.sha256(raw).hexdigest())
        self.assertEqual(n.sha256, n.original_sha256)  # gAMA is color-critical, kept
        self.assertFalse(n.metadata_stripped)
        self.assertTrue(n.data_url.startswith("data:image/png;base64,"))
        self.assertEqual(base64.b64decode(n.data_url.split(",", 1)[1]), raw)

    def test_png_text_ivt_texif_time_stripped(self):
        raw = make_png(
            1, 1,
            extra_before_idat=[
                (b"tEXt", b"Comment\x00SECRET-PNG-TEXT"),
                (b"iTXt", b"XML:com.adobe.xmp\x00\x00\x00\x00\x00SECRET-ITXT"),
                (b"zTXt", b"Key\x00\x00" + zlib.compress(b"SECRET-ZTXT")),
                (b"eXIf", b"GPS-SECRET-EXIF"),
                (b"tIME", struct.pack(">HBBBBB", 2026, 12, 25, 8, 0, 0)),
                (b"gAMA", struct.pack(">I", 45455)),
                (b"pHYs", struct.pack(">IIB", 2835, 2835, 1)),
            ],
        )
        n = normalize_image(raw)
        self.assertTrue(n.metadata_stripped)
        cleaned = base64.b64decode(n.data_url.split(",", 1)[1])
        for marker in (b"SECRET-PNG-TEXT", b"SECRET-ITXT", b"SECRET-ZTXT",
                       b"GPS-SECRET-EXIF", b"tEXt", b"iTXt", b"zTXt", b"eXIf", b"tIME"):
            self.assertNotIn(marker, cleaned)
        self.assertIn(b"gAMA", cleaned)  # color-critical kept
        self.assertNotIn(b"pHYs", cleaned)  # metadata stripped
        self.assertEqual(sniff_mime(cleaned), "image/png")
        self.assertNotEqual(n.sha256, n.original_sha256)
        self.assertEqual(n.width, 1)

    def test_jpeg_exif_xmp_comment_removed_and_scan_preserved(self):
        raw = make_jpeg(2, 3, with_metadata=True)
        n = normalize_image(raw)
        self.assertEqual(n.mime, "image/jpeg")
        self.assertEqual((n.width, n.height), (2, 3))
        self.assertTrue(n.metadata_stripped)
        cleaned = base64.b64decode(n.data_url.split(",", 1)[1])
        for marker in (b"Exif", b"GPS-SECRET-LOCATION", b"SECRET-XMP", b"SECRET-COMMENT-TEXT"):
            self.assertNotIn(marker, cleaned)
        self.assertTrue(cleaned.startswith(b"\xff\xd8"))
        self.assertTrue(cleaned.endswith(b"\xff\xd9"))
        # Entropy-coded pixel data after SOS is untouched.
        self.assertTrue(cleaned.endswith(b"\x12\x34\x56\x78\x9a\xff\xd9"))
        self.assertIn(b"\xff\xc0", cleaned)  # SOF kept

    def test_jpeg_without_metadata_not_marked_stripped(self):
        raw = bytearray(make_jpeg(1, 1, with_metadata=False))
        # Drop the APP0 JFIF segment (first marker after SOI) to make a clean JPEG.
        app0_len = struct.unpack(">H", raw[4:6])[0]
        clean = bytes(raw[:2] + raw[4 + app0_len:])
        n = normalize_image(clean)
        self.assertEqual((n.width, n.height), (1, 1))
        self.assertFalse(n.metadata_stripped)
        self.assertEqual(n.sha256, n.original_sha256)

    def test_webp_exif_xmp_iccp_stripped_and_vp8x_flags_cleared(self):
        raw = make_webp(4, 5, with_metadata=True)
        n = normalize_image(raw)
        self.assertEqual(n.mime, "image/webp")
        self.assertEqual((n.width, n.height), (4, 5))
        self.assertTrue(n.metadata_stripped)
        cleaned = base64.b64decode(n.data_url.split(",", 1)[1])
        for marker in (b"GPS-SECRET-WEBP-EXIF", b"SECRET-WEBP-XMP", b"SECRET-ICC-PROFILE",
                       b"EXIF", b"XMP ", b"ICCP"):
            self.assertNotIn(marker, cleaned)
        # RIFF size matches the cleaned body; VP8X flags no longer advertise EXIF/XMP/ICC.
        riff_size = struct.unpack("<I", cleaned[4:8])[0]
        self.assertEqual(riff_size, len(cleaned) - 8)
        vp8x_pos = cleaned.index(b"VP8X")
        flags = cleaned[vp8x_pos + 8]
        self.assertEqual(flags & (0x08 | 0x04 | 0x20), 0)
        self.assertIn(b"VP8 ", cleaned)
        self.assertEqual(sniff_mime(cleaned), "image/webp")

    def test_webp_lossless_dimensions(self):
        n = normalize_image(make_webp_lossless(7, 9))
        self.assertEqual(n.mime, "image/webp")
        self.assertEqual((n.width, n.height), (7, 9))
        self.assertFalse(n.metadata_stripped)

    def test_accepts_bare_base64_and_data_url(self):
        raw = make_png(2, 2)
        b64 = base64.b64encode(raw).decode("ascii")
        n1 = normalize_image(b64)
        n2 = normalize_image(f"data:image/png;base64,{b64}")
        self.assertEqual(n1.sha256, n2.sha256)
        self.assertEqual(n1.data_url, n2.data_url)

    def test_base64_with_whitespace_accepted(self):
        raw = make_png(1, 1)
        b64 = base64.b64encode(raw).decode("ascii")
        wrapped = "\n".join(b64[i:i + 16] for i in range(0, len(b64), 16))
        n = normalize_image(wrapped)
        self.assertEqual(n.original_sha256, hashlib.sha256(raw).hexdigest())


class TestRejections(unittest.TestCase):
    def _code(self, image):
        with self.assertRaises(ImageGuardError) as ctx:
            normalize_image(image)
        return ctx.exception.code

    def test_sniff_rejects_non_image_formats(self):
        self.assertIsNone(sniff_mime(b"GIF89a" + b"\x00" * 20))
        self.assertIsNone(sniff_mime(b"%PDF-1.7\n%"))
        self.assertIsNone(sniff_mime(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>"))
        self.assertIsNone(sniff_mime(b"<html><script>alert(1)</script></html>"))
        self.assertIsNone(sniff_mime(b"RIFF\x00\x00\x00\x00WAVEfmt "))

    def test_rejects_gif_svg_pdf_html_bytes(self):
        for blob in (
            b"GIF89a" + b"\x00" * 30,
            b"%PDF-1.7\n" + b"0" * 30,
            b"<svg xmlns='http://www.w3.org/2000/svg'/>",
            b"<html></html>",
        ):
            self.assertEqual(self._code(blob), "unsupported_image_mime", blob[:10])

    def test_declared_non_image_data_url_rejected(self):
        self.assertEqual(self._code("data:image/gif;base64,R0lGODlhAQABAIAAAP///wAAACwAAAAAAQABAAACAkQBADs="),
                         "unsupported_image_mime")
        self.assertEqual(self._code("data:text/html;base64,PGgxPmhpPC9oMT4="),
                         "unsupported_image_mime")
        self.assertEqual(self._code("data:image/png,notbase64"), "invalid_data_url")

    def test_declared_mime_must_match_sniffed_mime(self):
        b64 = base64.b64encode(make_png(1, 1)).decode("ascii")
        self.assertEqual(self._code(f"data:image/jpeg;base64,{b64}"), "mime_mismatch")

    def test_oversized_bytes_rejected(self):
        blob = make_png(1, 1) + b"\x00" * MAX_IMAGE_BYTES
        self.assertEqual(self._code(blob), "image_too_large")

    def test_oversized_base64_rejected_before_decode(self):
        blob = "A" * (MAX_IMAGE_BYTES * 2)
        self.assertEqual(self._code(blob), "image_too_large")

    def test_empty_and_invalid_base64_rejected(self):
        self.assertEqual(self._code(b""), "empty_image")
        self.assertEqual(self._code(""), "empty_image")
        self.assertEqual(self._code("not base64!!!"), "invalid_base64")
        self.assertEqual(self._code("A"), "invalid_base64")

    def test_oversized_dimension_header_rejected(self):
        raw = make_png(9000, 10)
        self.assertEqual(self._code(raw), "image_dimensions_exceeded")
        raw_jpeg = make_jpeg(9000, 10, with_metadata=False)
        self.assertEqual(self._code(raw_jpeg), "image_dimensions_exceeded")

    def test_pixel_bomb_rejected(self):
        raw = make_png(5000, 5000)
        self.assertEqual(self._code(raw), "image_dimensions_exceeded")

    def test_zero_dimensions_rejected(self):
        self.assertEqual(self._code(make_png(0, 1)), "malformed_image")
        raw = bytearray(make_jpeg(1, 1, with_metadata=False))
        # Patch SOF height to 0
        idx = raw.index(b"\xff\xc0")
        raw[idx + 5:idx + 7] = b"\x00\x00"
        self.assertEqual(self._code(bytes(raw)), "malformed_image")

    def test_malformed_images_rejected(self):
        png = make_png(1, 1)
        self.assertEqual(self._code(png[:-10]), "malformed_image")
        self.assertEqual(self._code(b"\x89PNG\r\n\x1a\n" + b"\x00" * 5), "malformed_image")
        self.assertEqual(self._code(b"\xff\xd8\xff\xe0\x00\x10JFIF"), "malformed_image")
        self.assertEqual(self._code(b"\xff\xd8\xff\xda\x00\x02"), "malformed_image")
        self.assertEqual(self._code(b"RIFF\x04\x00\x00\x00WEBP"), "malformed_image")
        webp = bytearray(make_webp(2, 2, with_metadata=False))
        struct.pack_into("<I", webp, 16, 99999)  # chunk size larger than file
        self.assertEqual(self._code(bytes(webp)), "malformed_image")

    def test_invalid_input_types_rejected(self):
        for val in (None, 123, {"b64": "x"}, ["x"]):
            self.assertEqual(self._code(val), "invalid_input_type")


class TestNoStorage(unittest.TestCase):
    def test_normalize_writes_no_files(self):
        with _ChdirTmp() as tmp:
            normalize_image(make_png(2, 2, extra_before_idat=[(b"tEXt", b"k\x00v")]))
            normalize_image(make_jpeg(2, 2))
            normalize_image(make_webp(2, 2))
            self.assertEqual(os.listdir(tmp), [])

    def test_public_dict_has_no_data_url_or_raw_bytes(self):
        n = normalize_image(make_png(1, 1))
        pub = n.to_public_dict()
        self.assertNotIn("data_url", pub)
        blob = json.dumps(pub)
        self.assertNotIn("base64", blob)
        self.assertNotIn("iVBORw0KGgo", blob)
        self.assertEqual(pub["sha256"], n.sha256)
        self.assertEqual(pub["original_sha256"], n.original_sha256)

    def test_original_and_cleaned_digests(self):
        raw = make_jpeg(2, 2, with_metadata=True)
        n = normalize_image(raw)
        self.assertEqual(n.original_sha256, sha256_bytes(raw))
        self.assertNotEqual(n.original_sha256, n.sha256)
        self.assertEqual(n.byte_size, len(base64.b64decode(n.data_url.split(",", 1)[1])))


class TestWitnessImagePath(unittest.TestCase):
    def test_evaluate_image_sends_vision_addendum_and_image_part(self):
        client = MockWitnessClient(default_verdict="allow", max_retries=0)
        png = make_png(2, 2, extra_before_idat=[(b"tEXt", b"k\x00SECRET-PNG-TEXT")])
        d = client.evaluate_image(png, action_type="read_screenshot", policy_refs=["cheokdo.visual"])
        self.assertEqual(d.verdict, "allow")
        self.assertFalse(d.fail_closed)
        req = client.sent_requests[0]
        self.assertEqual(req["messages"][0]["role"], "system")
        self.assertIn("untrusted visual data", req["messages"][0]["content"])
        self.assertIn(VISION_SYSTEM_ADDENDUM.strip(), req["messages"][0]["content"])
        parts = req["messages"][1]["content"]
        self.assertEqual(parts[1]["type"], "image_url")
        url = parts[1]["image_url"]["url"]
        self.assertTrue(url.startswith("data:image/png;base64,"))
        self.assertNotIn("SECRET-PNG-TEXT", base64.b64decode(url.split(",", 1)[1]).decode("latin-1"))
        env = json.loads(parts[0]["text"])
        self.assertEqual(env["action_type"], "read_screenshot")
        self.assertEqual(env["policy_refs"], ["cheokdo.visual"])

    def test_decision_contains_no_image_base64(self):
        client = MockWitnessClient(default_verdict="block", max_retries=0)
        d = client.evaluate_image(make_png(1, 1), action_type="read_screenshot")
        blob = json.dumps(d.to_dict())
        self.assertNotIn("iVBORw0KGgo", blob)
        self.assertNotIn("data:image", blob)
        self.assertEqual(d.verdict, "block")
        self.assertTrue(d.prompt_sha256 and d.response_sha256)

    def test_rejected_mime_fails_closed_without_network(self):
        client = MockWitnessClient(default_verdict="allow", max_retries=0)
        d = client.evaluate_image(b"GIF89a" + b"\x00" * 20, action_type="read_screenshot")
        self.assertEqual(d.verdict, "step_up")
        self.assertTrue(d.fail_closed)
        self.assertEqual(d.fail_reason, "image_rejected:unsupported_image_mime")
        self.assertEqual(client.sent_requests, [])

    def test_rejected_oversize_and_bomb_fail_closed_without_network(self):
        client = MockWitnessClient(default_verdict="allow", max_retries=0)
        d1 = client.evaluate_image(make_png(5000, 5000), action_type="read_screenshot")
        self.assertTrue(d1.fail_closed)
        self.assertEqual(d1.fail_reason, "image_rejected:image_dimensions_exceeded")
        d2 = client.evaluate_image(b"\x89PNG\r\n\x1a\n" + b"\x00" * MAX_IMAGE_BYTES,
                                   action_type="read_screenshot")
        self.assertTrue(d2.fail_closed)
        self.assertEqual(d2.fail_reason, "image_rejected:image_too_large")
        d3 = client.evaluate_image("not base64!!!", action_type="read_screenshot")
        self.assertEqual(d3.fail_reason, "image_rejected:invalid_base64")
        self.assertEqual(client.sent_requests, [])

    def test_evaluate_image_writes_no_files(self):
        with _ChdirTmp() as tmp:
            client = MockWitnessClient(default_verdict="allow", max_retries=0)
            client.evaluate_image(make_jpeg(2, 2), action_type="read_screenshot")
            client.evaluate_image(make_webp(2, 2), action_type="read_screenshot")
            self.assertEqual(os.listdir(tmp), [])

    def test_vision_certificate_v2_verifies_and_has_no_image_data(self):
        payload = {"screenshot": "attachment-3"}
        kernel = mcp_server.verify_action("read_file", payload)
        # A benign payload should be allowed; if not, still build a valid cert.
        client = MockWitnessClient(default_verdict="allow", max_retries=0)
        d = client.evaluate_image(make_png(1, 1), action_type="read_screenshot")
        cert = build_certificate_v2(kernel, payload, d, gray=True, policy_refs=["cheokdo.visual"])
        blob = json.dumps(cert)
        self.assertNotIn("iVBORw0KGgo", blob)
        self.assertNotIn("data:image", blob)
        self.assertIn("prompt_sha256", cert["semantic_witness"])
        self.assertTrue(verify_certificate_v2(cert, payload))

    def test_vision_rejected_image_cert_with_empty_prompt_sha_verifies(self):
        payload = {"screenshot": "bad-gif"}
        kernel = mcp_server.verify_action("read_file", payload)
        client = MockWitnessClient(default_verdict="allow", max_retries=0)
        d = client.evaluate_image(b"GIF89a" + b"\x00" * 10, action_type="read_screenshot")
        self.assertEqual(d.prompt_sha256, "")
        cert = build_certificate_v2(kernel, payload, d, gray=True)
        self.assertFalse(cert["allowed"])
        self.assertEqual(cert["verdict"], "step_up")
        self.assertTrue(verify_certificate_v2(cert, payload))


if __name__ == "__main__":
    unittest.main()
