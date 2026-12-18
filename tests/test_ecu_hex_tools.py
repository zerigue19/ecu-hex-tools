#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests for ecu-hex-tools. Developer: Zeraig Amine."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import ecu_hex_tools as eht


def sample_data(size=1024):
    return bytes((i * 37 + 11) & 0xFF for i in range(size))


class RoundTripTests(unittest.TestCase):
    def test_bin_hex_bin_round_trip(self):
        data = sample_data(5000)
        image = eht.MemoryImage.from_bin(data, base=0x08000000)
        text = eht.image_to_intel_hex(image, record_size=32)
        parsed = eht.parse_intel_hex(text)
        self.assertEqual(parsed.errors, [])
        self.assertEqual(parsed.to_bin(base=0x08000000), data)

    def test_bin_srec_bin_round_trip(self):
        data = sample_data(5000)
        image = eht.MemoryImage.from_bin(data, base=0x08000000)
        text = eht.image_to_srecord(image, record_size=32)
        parsed = eht.parse_srecord(text)
        self.assertEqual(parsed.errors, [])
        self.assertEqual(parsed.to_bin(base=0x08000000), data)

    def test_hex_crossing_64k_boundary(self):
        data = sample_data(0x200)
        image = eht.MemoryImage.from_bin(data, base=0x0000FF00)
        text = eht.image_to_intel_hex(image, record_size=64)
        self.assertIn(":020000040001", text)  # extended linear address record
        parsed = eht.parse_intel_hex(text)
        self.assertEqual(parsed.errors, [])
        self.assertEqual(parsed.to_bin(base=0x0000FF00), data)

    def test_srec_address_sizes(self):
        for base, prefix in ((0x1000, "S1"), (0x010000, "S2"), (0x08000000, "S3")):
            image = eht.MemoryImage.from_bin(b"\x01\x02\x03\x04", base=base)
            text = eht.image_to_srecord(image)
            self.assertIn("\n" + prefix, "\n" + text)
            parsed = eht.parse_srecord(text)
            self.assertEqual(parsed.errors, [])
            self.assertEqual(parsed.to_bin(base=base), b"\x01\x02\x03\x04")

    def test_empty_bin_round_trip(self):
        image = eht.MemoryImage.from_bin(b"", base=0)
        parsed = eht.parse_intel_hex(eht.image_to_intel_hex(image))
        self.assertEqual(parsed.errors, [])
        self.assertTrue(parsed.is_empty)


class ChecksumTests(unittest.TestCase):
    def test_hex_bad_checksum_detected_with_line_number(self):
        image = eht.MemoryImage.from_bin(sample_data(64), base=0)
        lines = eht.image_to_intel_hex(image).splitlines()
        # Corrupt the checksum of the second line.
        lines[1] = lines[1][:-2] + ("00" if lines[1][-2:] != "00" else "FF")
        parsed = eht.parse_intel_hex("\n".join(lines) + "\n")
        self.assertTrue(any("line 2" in e and "checksum" in e for e in parsed.errors))
        with self.assertRaises(eht.EcuHexError):
            parsed.require_valid()

    def test_srec_bad_checksum_detected_with_line_number(self):
        image = eht.MemoryImage.from_bin(sample_data(64), base=0)
        lines = eht.image_to_srecord(image).splitlines()
        lines[1] = lines[1][:-2] + ("00" if lines[1][-2:] != "00" else "FF")
        parsed = eht.parse_srecord("\n".join(lines) + "\n")
        self.assertTrue(any("line 2" in e and "checksum" in e for e in parsed.errors))

    def test_hex_missing_eof_is_error(self):
        image = eht.MemoryImage.from_bin(b"\xAA\xBB", base=0)
        text = eht.image_to_intel_hex(image)
        without_eof = "\n".join(text.splitlines()[:-1]) + "\n"
        parsed = eht.parse_intel_hex(without_eof)
        self.assertTrue(any("EOF" in e for e in parsed.errors))

    def test_srec_count_mismatch_is_error(self):
        image = eht.MemoryImage.from_bin(sample_data(64), base=0)
        text = eht.image_to_srecord(image)
        # Replace the S5 count record with a wrong (but checksum-valid) count.
        lines = [ln for ln in text.splitlines() if not ln.startswith("S5")]
        lines.insert(-1, eht._srec_record(5, 999, b""))
        parsed = eht.parse_srecord("\n".join(lines) + "\n")
        self.assertTrue(any("record count" in e for e in parsed.errors))


class GapAndBaseTests(unittest.TestCase):
    def test_gaps_filled_with_default_ff(self):
        image = eht.MemoryImage.from_segments(
            [(0x1000, b"\x01\x02"), (0x1005, b"\x03")], source_format="hex"
        )
        self.assertEqual(image.gaps(), [(0x1002, 0x1004)])
        self.assertEqual(
            image.to_bin(),
            b"\x01\x02\xff\xff\xff\x03",
        )

    def test_gaps_filled_with_custom_value_and_base(self):
        image = eht.MemoryImage.from_segments(
            [(0x1002, b"\xAA")], source_format="hex"
        )
        self.assertEqual(image.to_bin(base=0x1000, fill=0x00), b"\x00\x00\xaa")

    def test_base_above_data_is_rejected(self):
        image = eht.MemoryImage.from_segments(
            [(0x1000, b"\xAA")], source_format="hex"
        )
        with self.assertRaises(eht.EcuHexError):
            image.to_bin(base=0x2000)

    def test_overlap_detected(self):
        image = eht.MemoryImage.from_segments(
            [(0x1000, b"\x01\x02\x03\x04"), (0x1002, b"\x05\x06")],
            source_format="hex",
        )
        self.assertTrue(any("overlap" in e for e in image.errors))

    def test_extended_segment_address(self):
        # :020000021000EC -> base 0x1000 << 4 = 0x10000
        # data record at 0x0000: 01 02, EOF.
        text = ":020000021000EC\n:020000000102FB\n:00000001FF\n"
        parsed = eht.parse_intel_hex(text)
        self.assertEqual(parsed.errors, [])
        self.assertEqual(parsed.min_address, 0x10000)
        self.assertEqual(parsed.to_bin(), b"\x01\x02")

    def test_start_linear_address(self):
        image = eht.MemoryImage.from_bin(b"\x01", base=0x08000000)
        image.start_address = 0x08000101
        parsed = eht.parse_intel_hex(eht.image_to_intel_hex(image))
        self.assertEqual(parsed.errors, [])
        self.assertEqual(parsed.start_address, 0x08000101)


class CompareTests(unittest.TestCase):
    def test_compare_identical(self):
        a = eht.MemoryImage.from_bin(sample_data(256), base=0x1000)
        b = eht.MemoryImage.from_bin(sample_data(256), base=0x1000)
        result = eht.compare_images(a, b)
        self.assertTrue(result.identical)
        self.assertEqual(result.match_percent, 100.0)

    def test_compare_differences_and_ranges(self):
        data_a = bytearray(sample_data(256))
        data_b = bytearray(data_a)
        data_b[10] ^= 0xFF
        data_b[11] ^= 0xFF
        data_b[200] ^= 0xFF
        a = eht.MemoryImage.from_bin(bytes(data_a), base=0x1000)
        b = eht.MemoryImage.from_bin(bytes(data_b), base=0x1000)
        result = eht.compare_images(a, b)
        self.assertEqual(result.differing_bytes, 3)
        self.assertEqual(result.ranges, [(0x100A, 0x100B), (0x10C8, 0x10C8)])
        self.assertAlmostEqual(result.match_percent, 100.0 * 253 / 256)

    def test_compare_sparse_only_in_one(self):
        a = eht.MemoryImage.from_segments([(0x1000, b"\x01\x02\x03")], source_format="hex")
        b = eht.MemoryImage.from_segments([(0x1001, b"\x02\x03\x04")], source_format="hex")
        result = eht.compare_images(a, b)
        self.assertEqual(result.compared_bytes, 4)
        self.assertEqual(result.only_in_a, 1)
        self.assertEqual(result.only_in_b, 1)
        self.assertEqual(result.differing_bytes, 2)

    def test_compare_range_display_limit(self):
        data_a = bytes(100)
        data_b = bytes(1 if i % 2 == 0 else 0 for i in range(100))
        a = eht.MemoryImage.from_bin(data_a, base=0)
        b = eht.MemoryImage.from_bin(data_b, base=0)
        result = eht.compare_images(a, b, max_ranges=5)
        self.assertEqual(result.total_ranges, 50)
        self.assertEqual(len(result.ranges), 5)


class SafetyAndCliTests(unittest.TestCase):
    def test_refuse_overwrite_existing_without_force(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.bin"
            out.write_bytes(b"old")
            with self.assertRaises(eht.EcuHexError):
                eht.write_output_file(out, b"new")
            self.assertEqual(out.read_bytes(), b"old")
            eht.write_output_file(out, b"new", force=True)
            self.assertEqual(out.read_bytes(), b"new")

    def test_refuse_overwrite_input_even_with_force(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "fw.bin"
            src.write_bytes(b"\x01\x02")
            with self.assertRaises(eht.EcuHexError):
                eht.write_output_file(src, b"\x03", input_path=src, force=True)
            self.assertEqual(src.read_bytes(), b"\x01\x02")

    def test_cli_round_trip_and_original_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = tmp_path / "fw.bin"
            data = sample_data(2048)
            src.write_bytes(data)
            hex_path = tmp_path / "fw.hex"
            back_path = tmp_path / "fw_back.bin"
            self.assertEqual(
                eht.main(["bin2hex", str(src), str(hex_path),
                          "--base", "0x08000000", "--record-size", "32"]),
                0,
            )
            self.assertEqual(
                eht.main(["hex2bin", str(hex_path), str(back_path),
                          "--base", "0x08000000"]),
                0,
            )
            self.assertEqual(back_path.read_bytes(), data)
            self.assertEqual(src.read_bytes(), data)

    def test_cli_refuses_output_over_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "fw.bin"
            src.write_bytes(sample_data(64))
            rc = eht.main(["bin2hex", str(src), str(src), "--force"])
            self.assertEqual(rc, 1)
            self.assertEqual(src.read_bytes(), sample_data(64))

    def test_cli_verify_and_compare(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = tmp_path / "fw.bin"
            src.write_bytes(sample_data(512))
            hex_path = tmp_path / "fw.hex"
            self.assertEqual(
                eht.main(["bin2hex", str(src), str(hex_path), "--base", "0x1000"]), 0
            )
            self.assertEqual(eht.main(["verify", str(hex_path)]), 0)
            # Mixed-format compare: BIN (with base) vs HEX.
            self.assertEqual(
                eht.main(["compare", str(src), str(hex_path), "--base-a", "0x1000"]), 0
            )
            # Corrupt one hex digit of data (keeping format) -> verify fails.
            lines = hex_path.read_text(encoding="ascii").splitlines()
            lines[0] = lines[0][:-2] + ("00" if lines[0][-2:] != "00" else "FF")
            bad_path = tmp_path / "bad.hex"
            bad_path.write_text("\n".join(lines) + "\n", encoding="ascii")
            self.assertEqual(eht.main(["verify", str(bad_path)]), 1)


if __name__ == "__main__":
    unittest.main()
