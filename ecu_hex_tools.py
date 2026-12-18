#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ecu-hex-tools — BIN / Intel HEX / Motorola S-record conversion and verification
for ECU firmware files.

Developer: Zeraig Amine
License: MIT

Safety rules enforced by this tool:
  * The input (original) file is never modified.
  * Output is written to a new file only; overwriting an existing file is
    refused unless --force is given explicitly.
  * Writing the output over the input file itself is refused even with --force.
  * Input/output sizes are bounded and errors are reported with line numbers
    where applicable.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple

__version__ = "1.0.0"
DEVELOPER = "Zeraig Amine"

# Reasonable safety limits (ECU images are far below these in practice).
MAX_INPUT_SIZE = 128 * 1024 * 1024      # 128 MiB per input file
MAX_OUTPUT_SIZE = 256 * 1024 * 1024     # 256 MiB per output file / address span
MAX_ADDRESS = 0xFFFFFFFF


class EcuHexError(Exception):
    """User-facing error with a clear message."""


# ---------------------------------------------------------------------------
# In-memory image model
# ---------------------------------------------------------------------------

@dataclass
class Segment:
    address: int
    data: bytes

    @property
    def end(self) -> int:
        """Exclusive end address."""
        return self.address + len(self.data)


@dataclass
class MemoryImage:
    """Sparse memory image: sorted, non-overlapping segments."""

    segments: List[Segment] = field(default_factory=list)
    record_count: int = 0
    data_record_count: int = 0
    start_address: Optional[int] = None
    header: Optional[str] = None
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    source_format: str = "bin"

    # -- construction ------------------------------------------------------
    @classmethod
    def from_segments(
        cls,
        raw_segments: Sequence[Tuple[int, bytes]],
        *,
        source_format: str,
        record_count: int = 0,
        data_record_count: int = 0,
        start_address: Optional[int] = None,
        header: Optional[str] = None,
        errors: Optional[List[str]] = None,
        warnings: Optional[List[str]] = None,
    ) -> "MemoryImage":
        """Sort segments, merge contiguous ones, and reject overlaps."""
        errors = list(errors or [])
        ordered = sorted(
            ((addr, bytes(data)) for addr, data in raw_segments if len(data) > 0),
            key=lambda item: item[0],
        )
        merged: List[Segment] = []
        for addr, data in ordered:
            if addr < 0 or addr + len(data) - 1 > MAX_ADDRESS:
                errors.append(
                    f"address range 0x{addr:X}..0x{addr + len(data) - 1:X} "
                    f"exceeds the 32-bit address space"
                )
                continue
            if merged and addr < merged[-1].end:
                errors.append(
                    f"overlap detected at address 0x{addr:X}: segment "
                    f"0x{merged[-1].address:X}..0x{merged[-1].end - 1:X} "
                    f"overlaps segment starting at 0x{addr:X}"
                )
                continue
            if merged and addr == merged[-1].end:
                merged[-1] = Segment(merged[-1].address, merged[-1].data + data)
            else:
                merged.append(Segment(addr, data))
        return cls(
            segments=merged,
            record_count=record_count,
            data_record_count=data_record_count,
            start_address=start_address,
            header=header,
            errors=errors,
            warnings=list(warnings or []),
            source_format=source_format,
        )

    @classmethod
    def from_bin(cls, data: bytes, base: int = 0) -> "MemoryImage":
        _validate_address(base, "base address")
        if data and base + len(data) - 1 > MAX_ADDRESS:
            raise EcuHexError(
                f"BIN data at base 0x{base:X} with size {len(data)} exceeds "
                f"the 32-bit address space"
            )
        segments = [(base, data)] if data else []
        return cls.from_segments(
            segments, source_format="bin", record_count=0, data_record_count=0
        )

    # -- properties --------------------------------------------------------
    @property
    def is_empty(self) -> bool:
        return not self.segments

    @property
    def total_bytes(self) -> int:
        return sum(len(seg.data) for seg in self.segments)

    @property
    def min_address(self) -> Optional[int]:
        return self.segments[0].address if self.segments else None

    @property
    def max_address(self) -> Optional[int]:
        """Inclusive maximum address, or None when empty."""
        return self.segments[-1].end - 1 if self.segments else None

    def gaps(self) -> List[Tuple[int, int]]:
        """Return (start, end_inclusive) address gaps between segments."""
        result: List[Tuple[int, int]] = []
        for prev, nxt in zip(self.segments, self.segments[1:]):
            if nxt.address > prev.end:
                result.append((prev.end, nxt.address - 1))
        return result

    def require_valid(self) -> None:
        if self.errors:
            raise EcuHexError(
                "input contains errors:\n  - " + "\n  - ".join(self.errors)
            )

    def to_bin(self, base: Optional[int] = None, fill: int = 0xFF) -> bytes:
        """
        Flatten to a BIN image starting at *base* (default: lowest address).
        Gaps are filled with *fill*. Data below *base* is an error.
        """
        _validate_fill(fill)
        if self.is_empty:
            raise EcuHexError("no data records found; nothing to convert")
        start = self.min_address if base is None else base
        _validate_address(start, "base address")
        assert start is not None and self.max_address is not None
        if self.min_address is not None and self.min_address < start:
            raise EcuHexError(
                f"data starts at 0x{self.min_address:X}, which is below the "
                f"requested base address 0x{start:X}; choose a lower --base"
            )
        size = self.max_address - start + 1
        if size > MAX_OUTPUT_SIZE:
            raise EcuHexError(
                f"resulting BIN would be {size} bytes, exceeding the "
                f"{MAX_OUTPUT_SIZE}-byte safety limit; check the base address "
                f"and address range"
            )
        out = bytearray(bytes([fill]) * size)
        for seg in self.segments:
            offset = seg.address - start
            out[offset:offset + len(seg.data)] = seg.data
        return bytes(out)


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

def _validate_address(value: int, name: str) -> None:
    if not (0 <= value <= MAX_ADDRESS):
        raise EcuHexError(f"{name} must be between 0 and 0x{MAX_ADDRESS:X}, got {value!r}")


def _validate_fill(fill: int) -> None:
    if not (0 <= fill <= 0xFF):
        raise EcuHexError(f"fill value must be a single byte (0x00-0xFF), got {fill!r}")


def parse_int_auto(text: str) -> int:
    """argparse type: accept decimal, 0x.., 0o.., 0b.. integers."""
    try:
        return int(text, 0)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"invalid integer {text!r} (use decimal or 0x-prefixed hex)"
        )


def parse_fill(text: str) -> int:
    value = parse_int_auto(text)
    if not (0 <= value <= 0xFF):
        raise argparse.ArgumentTypeError(
            f"fill value must be between 0x00 and 0xFF, got {text!r}"
        )
    return value


# ---------------------------------------------------------------------------
# Safe file I/O
# ---------------------------------------------------------------------------

def read_input_file(path: Path) -> bytes:
    if not path.is_file():
        raise EcuHexError(f"input file not found: {path}")
    size = path.stat().st_size
    if size > MAX_INPUT_SIZE:
        raise EcuHexError(
            f"input file is {size} bytes, exceeding the {MAX_INPUT_SIZE}-byte "
            f"safety limit: {path}"
        )
    return path.read_bytes()


def write_output_file(
    output: Path,
    data: bytes,
    *,
    input_path: Optional[Path] = None,
    force: bool = False,
) -> None:
    """
    Write *data* to *output* safely:
      - refuse if output is the input file (never modify the original),
      - refuse to overwrite an existing file unless force=True,
      - write via a temporary file in the same directory, then rename.
    """
    if len(data) > MAX_OUTPUT_SIZE:
        raise EcuHexError(
            f"output would be {len(data)} bytes, exceeding the "
            f"{MAX_OUTPUT_SIZE}-byte safety limit"
        )
    if input_path is not None:
        try:
            same = output.resolve() == input_path.resolve()
        except OSError:
            same = os.path.abspath(output) == os.path.abspath(input_path)
        if same:
            raise EcuHexError(
                "refusing to write output over the input file; "
                "the original file is never modified — choose a different output path"
            )
    if output.exists() and not force:
        raise EcuHexError(
            f"output file already exists: {output} "
            f"(use --force to overwrite it explicitly)"
        )
    parent = output.parent if str(output.parent) else Path(".")
    if not parent.is_dir():
        raise EcuHexError(f"output directory does not exist: {parent}")

    fd, tmp_name = tempfile.mkstemp(prefix=output.name + ".", suffix=".tmp", dir=str(parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp_name, output)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Intel HEX
# ---------------------------------------------------------------------------

def _intel_hex_record(address16: int, record_type: int, data: bytes) -> str:
    body = bytes([len(data), (address16 >> 8) & 0xFF, address16 & 0xFF, record_type]) + data
    checksum = (-sum(body)) & 0xFF
    return ":" + body.hex().upper() + f"{checksum:02X}"


def parse_intel_hex(text: str) -> MemoryImage:
    """
    Parse Intel HEX text. Supported record types:
      00 data, 01 EOF, 02 extended segment address,
      03 start segment address, 04 extended linear address,
      05 start linear address.
    Checksum/format problems are collected in image.errors (with line
    numbers) instead of raising immediately, so `verify` can report them all.
    """
    errors: List[str] = []
    warnings: List[str] = []
    raw_segments: List[Tuple[int, bytes]] = []
    base_offset = 0
    start_address: Optional[int] = None
    record_count = 0
    data_record_count = 0
    seen_eof = False

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        if seen_eof:
            errors.append(f"line {lineno}: record found after EOF record")
            continue
        if not line.startswith(":"):
            errors.append(f"line {lineno}: Intel HEX record must start with ':'")
            continue
        hex_part = line[1:]
        if len(hex_part) % 2 != 0 or len(hex_part) < 10:
            errors.append(f"line {lineno}: record is too short or has an odd number of hex digits")
            continue
        try:
            raw = bytes.fromhex(hex_part)
        except ValueError:
            errors.append(f"line {lineno}: record contains non-hexadecimal characters")
            continue

        byte_count = raw[0]
        address16 = (raw[1] << 8) | raw[2]
        record_type = raw[3]
        if len(raw) != byte_count + 5:
            errors.append(
                f"line {lineno}: byte count {byte_count} does not match "
                f"record length {len(raw) - 5}"
            )
            continue
        if sum(raw) & 0xFF != 0:
            errors.append(f"line {lineno}: checksum error")
            continue

        data = raw[4:4 + byte_count]
        record_count += 1

        if record_type == 0x00:  # data
            data_record_count += 1
            if byte_count == 0:
                warnings.append(f"line {lineno}: empty data record")
            else:
                raw_segments.append((base_offset + address16, data))
        elif record_type == 0x01:  # EOF
            if byte_count != 0:
                errors.append(f"line {lineno}: EOF record must have no data")
            seen_eof = True
        elif record_type == 0x02:  # extended segment address
            if byte_count != 2:
                errors.append(f"line {lineno}: extended segment address record must contain 2 bytes")
            else:
                base_offset = int.from_bytes(data, "big") << 4
        elif record_type == 0x03:  # start segment address
            if byte_count != 4:
                errors.append(f"line {lineno}: start segment address record must contain 4 bytes")
            else:
                cs = int.from_bytes(data[0:2], "big")
                ip = int.from_bytes(data[2:4], "big")
                start_address = (cs << 4) + ip
        elif record_type == 0x04:  # extended linear address
            if byte_count != 2:
                errors.append(f"line {lineno}: extended linear address record must contain 2 bytes")
            else:
                base_offset = int.from_bytes(data, "big") << 16
        elif record_type == 0x05:  # start linear address
            if byte_count != 4:
                errors.append(f"line {lineno}: start linear address record must contain 4 bytes")
            else:
                start_address = int.from_bytes(data, "big")
        else:
            errors.append(f"line {lineno}: unsupported Intel HEX record type 0x{record_type:02X}")

    if record_count == 0 and not errors:
        errors.append("no Intel HEX records found")
    if not seen_eof and record_count > 0:
        errors.append("missing EOF record (type 01)")

    return MemoryImage.from_segments(
        raw_segments,
        source_format="hex",
        record_count=record_count,
        data_record_count=data_record_count,
        start_address=start_address,
        errors=errors,
        warnings=warnings,
    )


def image_to_intel_hex(image: MemoryImage, record_size: int = 16) -> str:
    """Serialize an image as Intel HEX, emitting type-04 records as needed."""
    if not (1 <= record_size <= 255):
        raise EcuHexError(f"record size must be between 1 and 255, got {record_size}")
    lines: List[str] = []
    current_upper: Optional[int] = None
    for seg in image.segments:
        offset = 0
        while offset < len(seg.data):
            address = seg.address + offset
            upper = (address >> 16) & 0xFFFF
            if upper != current_upper:
                if upper != 0 or current_upper is not None:
                    lines.append(
                        _intel_hex_record(0, 0x04, upper.to_bytes(2, "big"))
                    )
                current_upper = upper
            # Do not let a record cross a 64 KiB boundary.
            room_in_block = 0x10000 - (address & 0xFFFF)
            chunk_len = min(record_size, len(seg.data) - offset, room_in_block)
            chunk = seg.data[offset:offset + chunk_len]
            lines.append(_intel_hex_record(address & 0xFFFF, 0x00, chunk))
            offset += chunk_len
    if image.start_address is not None:
        lines.append(
            _intel_hex_record(0, 0x05, image.start_address.to_bytes(4, "big"))
        )
    lines.append(_intel_hex_record(0, 0x01, b""))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Motorola S-record
# ---------------------------------------------------------------------------

_SREC_ADDRESS_BYTES = {0: 2, 1: 2, 2: 3, 3: 4, 5: 2, 6: 3, 7: 4, 8: 3, 9: 2}
_SREC_DATA_TYPES = {1, 2, 3}
_SREC_TERMINATION_TYPES = {7, 8, 9}


def _srec_record(record_type: int, address: int, data: bytes) -> str:
    addr_len = _SREC_ADDRESS_BYTES[record_type]
    address_bytes = address.to_bytes(addr_len, "big")
    count = len(address_bytes) + len(data) + 1  # +1 for checksum byte
    if count > 0xFF:
        raise EcuHexError("S-record is too long; reduce --record-size")
    body = bytes([count]) + address_bytes + data
    checksum = (~sum(body)) & 0xFF
    return f"S{record_type}" + body.hex().upper() + f"{checksum:02X}"


def parse_srecord(text: str) -> MemoryImage:
    """
    Parse Motorola S-record text. Supported types:
      S0 header, S1/S2/S3 data, S5/S6 record count,
      S7/S8/S9 termination (start address).
    Problems are collected in image.errors with line numbers.
    """
    errors: List[str] = []
    warnings: List[str] = []
    raw_segments: List[Tuple[int, bytes]] = []
    header: Optional[str] = None
    start_address: Optional[int] = None
    record_count = 0
    data_record_count = 0
    declared_count: Optional[int] = None
    seen_termination = False

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        if seen_termination:
            errors.append(f"line {lineno}: record found after termination record")
            continue
        if len(line) < 4 or line[0] not in "Ss" or not line[1].isdigit():
            errors.append(f"line {lineno}: S-record must start with 'S' followed by a digit")
            continue
        record_type = int(line[1])
        if record_type not in _SREC_ADDRESS_BYTES:
            errors.append(f"line {lineno}: unsupported S-record type S{record_type}")
            continue
        hex_part = line[2:]
        if len(hex_part) % 2 != 0:
            errors.append(f"line {lineno}: record has an odd number of hex digits")
            continue
        try:
            raw = bytes.fromhex(hex_part)
        except ValueError:
            errors.append(f"line {lineno}: record contains non-hexadecimal characters")
            continue
        if len(raw) < 1:
            errors.append(f"line {lineno}: record is too short")
            continue
        count = raw[0]
        if len(raw) != count + 1:
            errors.append(
                f"line {lineno}: byte count {count} does not match "
                f"record length {len(raw) - 1}"
            )
            continue
        addr_len = _SREC_ADDRESS_BYTES[record_type]
        if count < addr_len + 1:
            errors.append(f"line {lineno}: S{record_type} record is too short for its address field")
            continue
        if (~sum(raw[:-1])) & 0xFF != raw[-1]:
            errors.append(f"line {lineno}: checksum error")
            continue

        address = int.from_bytes(raw[1:1 + addr_len], "big")
        data = raw[1 + addr_len:-1]
        record_count += 1

        if record_type == 0:
            header = data.decode("ascii", errors="replace")
        elif record_type in _SREC_DATA_TYPES:
            data_record_count += 1
            if not data:
                warnings.append(f"line {lineno}: empty data record")
            else:
                raw_segments.append((address, data))
        elif record_type in (5, 6):
            if data:
                errors.append(f"line {lineno}: S{record_type} record must have no data bytes")
            declared_count = address
        elif record_type in _SREC_TERMINATION_TYPES:
            if data:
                errors.append(f"line {lineno}: termination record S{record_type} must have no data bytes")
            start_address = address
            seen_termination = True

    if record_count == 0 and not errors:
        errors.append("no S-records found")
    if not seen_termination and record_count > 0:
        errors.append("missing termination record (S7/S8/S9)")
    if declared_count is not None and declared_count != data_record_count:
        errors.append(
            f"S5/S6 record count declares {declared_count} data records "
            f"but {data_record_count} were found"
        )

    return MemoryImage.from_segments(
        raw_segments,
        source_format="srec",
        record_count=record_count,
        data_record_count=data_record_count,
        start_address=start_address,
        header=header,
        errors=errors,
        warnings=warnings,
    )


def image_to_srecord(
    image: MemoryImage,
    record_size: int = 16,
    address_bytes: Optional[int] = None,
    header: str = "ecu-hex-tools",
) -> str:
    """
    Serialize an image as S-records. address_bytes=None selects S1/S2/S3
    automatically from the highest address.
    """
    if record_size < 1:
        raise EcuHexError(f"record size must be at least 1, got {record_size}")
    max_addr = image.max_address if image.max_address is not None else 0
    if address_bytes is None:
        if max_addr <= 0xFFFF:
            address_bytes = 2
        elif max_addr <= 0xFFFFFF:
            address_bytes = 3
        else:
            address_bytes = 4
    if address_bytes not in (2, 3, 4):
        raise EcuHexError(f"address bytes must be 2, 3 or 4, got {address_bytes}")
    if max_addr >= (1 << (8 * address_bytes)):
        raise EcuHexError(
            f"address 0x{max_addr:X} does not fit in {address_bytes} address "
            f"bytes; use a larger --address-bytes value"
        )
    if record_size + address_bytes + 1 > 0xFF:
        raise EcuHexError(
            f"record size {record_size} is too large for {address_bytes}-byte "
            f"addresses (maximum {0xFF - address_bytes - 1})"
        )

    data_type = {2: 1, 3: 2, 4: 3}[address_bytes]
    termination_type = {2: 9, 3: 8, 4: 7}[address_bytes]

    lines: List[str] = []
    header_bytes = header.encode("ascii", errors="replace")[:32]
    lines.append(_srec_record(0, 0, header_bytes))

    data_records = 0
    for seg in image.segments:
        for offset in range(0, len(seg.data), record_size):
            chunk = seg.data[offset:offset + record_size]
            lines.append(_srec_record(data_type, seg.address + offset, chunk))
            data_records += 1

    if data_records <= 0xFFFF:
        lines.append(_srec_record(5, data_records, b""))
    else:
        lines.append(_srec_record(6, data_records, b""))

    start = image.start_address if image.start_address is not None else 0
    if start >= (1 << (8 * address_bytes)):
        start = 0
    lines.append(_srec_record(termination_type, start, b""))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Loading any format
# ---------------------------------------------------------------------------

_FORMAT_BY_EXTENSION = {
    ".bin": "bin",
    ".hex": "hex",
    ".ihex": "hex",
    ".ihx": "hex",
    ".srec": "srec",
    ".s19": "srec",
    ".s28": "srec",
    ".s37": "srec",
    ".mot": "srec",
}


def detect_format(path: Path, data: bytes) -> str:
    fmt = _FORMAT_BY_EXTENSION.get(path.suffix.lower())
    if fmt:
        return fmt
    # Fall back to content sniffing on the first non-empty line.
    try:
        text = data[:4096].decode("ascii")
    except UnicodeDecodeError:
        return "bin"
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith(":"):
            return "hex"
        if len(stripped) >= 2 and stripped[0] in "Ss" and stripped[1].isdigit():
            return "srec"
        return "bin"
    return "bin"


def load_image(path: Path, fmt: str = "auto", base: int = 0) -> MemoryImage:
    """Load a BIN/HEX/SREC file as a MemoryImage (base applies to BIN)."""
    data = read_input_file(path)
    if fmt == "auto":
        fmt = detect_format(path, data)
    if fmt == "bin":
        return MemoryImage.from_bin(data, base=base)
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise EcuHexError(f"{path} is not valid ASCII text for format '{fmt}'")
    if fmt == "hex":
        return parse_intel_hex(text)
    if fmt == "srec":
        return parse_srecord(text)
    raise EcuHexError(f"unknown format: {fmt!r} (expected auto, bin, hex or srec)")


# ---------------------------------------------------------------------------
# Compare
# ---------------------------------------------------------------------------

@dataclass
class CompareResult:
    compared_bytes: int          # size of the union of present addresses
    differing_bytes: int
    only_in_a: int
    only_in_b: int
    ranges: List[Tuple[int, int]]  # contiguous differing (start, end_inclusive)
    total_ranges: int

    @property
    def matching_bytes(self) -> int:
        return self.compared_bytes - self.differing_bytes

    @property
    def match_percent(self) -> float:
        if self.compared_bytes == 0:
            return 100.0
        return 100.0 * self.matching_bytes / self.compared_bytes

    @property
    def identical(self) -> bool:
        return self.differing_bytes == 0


def _merge_ranges(ranges: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    if not ranges:
        return []
    ordered = sorted(ranges)
    merged = [list(ordered[0])]
    for start, end in ordered[1:]:
        if start <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(s, e) for s, e in merged]


def compare_images(a: MemoryImage, b: MemoryImage, max_ranges: int = 20) -> CompareResult:
    """
    Compare two sparse images address by address over the union of their
    present addresses. A byte present in only one image counts as differing.
    """
    if max_ranges < 0:
        raise EcuHexError(f"max ranges must be >= 0, got {max_ranges}")
    diff_ranges: List[Tuple[int, int]] = []
    differing = 0
    only_a = 0
    only_b = 0

    segs_a = a.segments
    segs_b = b.segments
    i = j = 0
    # Current positions inside segments i and j.
    pos_a = segs_a[0].address if segs_a else None
    pos_b = segs_b[0].address if segs_b else None

    while i < len(segs_a) or j < len(segs_b):
        if j >= len(segs_b) or (i < len(segs_a) and pos_b is not None and segs_a[i].end <= pos_b) or (
            i < len(segs_a) and j >= len(segs_b)
        ):
            # Remainder of segment A has no counterpart in B.
            assert pos_a is not None
            end = segs_a[i].end
            if end > pos_a:
                diff_ranges.append((pos_a, end - 1))
                differing += end - pos_a
                only_a += end - pos_a
            i += 1
            pos_a = segs_a[i].address if i < len(segs_a) else None
            continue
        if i >= len(segs_a) or (j < len(segs_b) and pos_a is not None and segs_b[j].end <= pos_a):
            assert pos_b is not None
            end = segs_b[j].end
            if end > pos_b:
                diff_ranges.append((pos_b, end - 1))
                differing += end - pos_b
                only_b += end - pos_b
            j += 1
            pos_b = segs_b[j].address if j < len(segs_b) else None
            continue

        # Both segments exist and overlap (or one starts before the other).
        assert pos_a is not None and pos_b is not None
        if pos_a < pos_b:
            end = min(segs_a[i].end, pos_b)
            diff_ranges.append((pos_a, end - 1))
            differing += end - pos_a
            only_a += end - pos_a
            pos_a = end
            if pos_a >= segs_a[i].end:
                i += 1
                pos_a = segs_a[i].address if i < len(segs_a) else None
            continue
        if pos_b < pos_a:
            end = min(segs_b[j].end, pos_a)
            diff_ranges.append((pos_b, end - 1))
            differing += end - pos_b
            only_b += end - pos_b
            pos_b = end
            if pos_b >= segs_b[j].end:
                j += 1
                pos_b = segs_b[j].address if j < len(segs_b) else None
            continue

        # Aligned overlap.
        overlap_end = min(segs_a[i].end, segs_b[j].end)
        length = overlap_end - pos_a
        chunk_a = segs_a[i].data[pos_a - segs_a[i].address: pos_a - segs_a[i].address + length]
        chunk_b = segs_b[j].data[pos_b - segs_b[j].address: pos_b - segs_b[j].address + length]
        if chunk_a != chunk_b:
            run_start: Optional[int] = None
            for k in range(length):
                if chunk_a[k] != chunk_b[k]:
                    differing += 1
                    if run_start is None:
                        run_start = pos_a + k
                elif run_start is not None:
                    diff_ranges.append((run_start, pos_a + k - 1))
                    run_start = None
            if run_start is not None:
                diff_ranges.append((run_start, pos_a + length - 1))
        pos_a = overlap_end
        pos_b = overlap_end
        if pos_a >= segs_a[i].end:
            i += 1
            pos_a = segs_a[i].address if i < len(segs_a) else None
        if pos_b >= segs_b[j].end:
            j += 1
            pos_b = segs_b[j].address if j < len(segs_b) else None

    merged = _merge_ranges(diff_ranges)
    compared = a.total_bytes + only_b  # union = A bytes + bytes only in B
    return CompareResult(
        compared_bytes=compared,
        differing_bytes=differing,
        only_in_a=only_a,
        only_in_b=only_b,
        ranges=merged[:max_ranges],
        total_ranges=len(merged),
    )


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def format_verify_report(path: Path, image: MemoryImage) -> str:
    lines = [
        f"File: {path}",
        f"Format: {image.source_format}",
    ]
    if image.header:
        lines.append(f"Header: {image.header}")
    if image.source_format != "bin":
        lines.append(f"Records: {image.record_count} (data records: {image.data_record_count})")
    lines.append(f"Data bytes: {image.total_bytes}")
    lines.append(f"Segments: {len(image.segments)}")
    if image.min_address is not None and image.max_address is not None:
        lines.append(
            f"Address range: 0x{image.min_address:08X} - 0x{image.max_address:08X}"
        )
    else:
        lines.append("Address range: (no data)")
    if image.start_address is not None:
        lines.append(f"Start address: 0x{image.start_address:08X}")
    gaps = image.gaps()
    if gaps:
        shown = gaps[:20]
        lines.append(f"Gaps: {len(gaps)}")
        for start, end in shown:
            lines.append(f"  gap 0x{start:08X} - 0x{end:08X} ({end - start + 1} bytes)")
        if len(gaps) > len(shown):
            lines.append(f"  ... and {len(gaps) - len(shown)} more gap(s)")
    else:
        lines.append("Gaps: 0")
    for warning in image.warnings:
        lines.append(f"Warning: {warning}")
    if image.errors:
        lines.append(f"Errors: {len(image.errors)}")
        for error in image.errors:
            lines.append(f"  {error}")
        lines.append("Result: FAILED")
    else:
        lines.append("Errors: 0")
        lines.append("Result: OK")
    return "\n".join(lines)


def format_compare_report(
    path_a: Path, path_b: Path, result: CompareResult, max_ranges: int
) -> str:
    lines = [
        f"A: {path_a}",
        f"B: {path_b}",
        f"Compared bytes (union of addresses): {result.compared_bytes}",
        f"Matching bytes: {result.matching_bytes}",
        f"Differing bytes: {result.differing_bytes}",
        f"Bytes only in A: {result.only_in_a}",
        f"Bytes only in B: {result.only_in_b}",
        f"Match: {result.match_percent:.2f}%",
    ]
    if result.identical:
        lines.append("Result: IDENTICAL")
    else:
        lines.append(f"Differing ranges: {result.total_ranges}")
        for start, end in result.ranges:
            lines.append(
                f"  0x{start:08X} - 0x{end:08X} ({end - start + 1} bytes)"
            )
        hidden = result.total_ranges - len(result.ranges)
        if hidden > 0:
            lines.append(
                f"  ... and {hidden} more range(s) "
                f"(increase --max-ranges, currently {max_ranges})"
            )
        lines.append("Result: DIFFERENT")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _add_output_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("input", type=Path, help="input file (never modified)")
    parser.add_argument("output", type=Path, help="output file (must be a new file)")
    parser.add_argument(
        "--force",
        action="store_true",
        help="explicitly allow overwriting an existing output file "
             "(never the input file itself)",
    )


def _add_base_fill_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--base",
        type=parse_int_auto,
        default=None,
        help="base address for the BIN output (decimal or 0x..); "
             "default: lowest data address",
    )
    parser.add_argument(
        "--fill",
        type=parse_fill,
        default=0xFF,
        help="byte used to fill address gaps (default: 0xFF)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ecu-hex-tools",
        description=(
            f"ecu-hex-tools {__version__} — convert and verify BIN / Intel HEX / "
            f"S-record files for ECU firmware. Developer: {DEVELOPER}."
        ),
        epilog=(
            "Safety: the input file is never modified; output goes to a new "
            "file and overwriting requires --force. "
            f"Developer: {DEVELOPER}."
        ),
    )
    parser.add_argument("--version", action="version",
                        version=f"ecu-hex-tools {__version__} by {DEVELOPER}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("hex2bin", help="convert Intel HEX to BIN")
    _add_output_args(p)
    _add_base_fill_args(p)

    p = sub.add_parser("srec2bin", help="convert S-record to BIN")
    _add_output_args(p)
    _add_base_fill_args(p)

    p = sub.add_parser("bin2hex", help="convert BIN to Intel HEX")
    _add_output_args(p)
    p.add_argument("--base", type=parse_int_auto, default=0,
                   help="base address of the BIN data (default: 0)")
    p.add_argument("--record-size", type=int, default=16,
                   help="data bytes per record, 1-255 (default: 16)")

    p = sub.add_parser("bin2srec", help="convert BIN to S-record")
    _add_output_args(p)
    p.add_argument("--base", type=parse_int_auto, default=0,
                   help="base address of the BIN data (default: 0)")
    p.add_argument("--record-size", type=int, default=16,
                   help="data bytes per record (default: 16)")
    p.add_argument("--address-bytes", choices=["auto", "2", "3", "4"], default="auto",
                   help="address field size: auto (S1/S2/S3 by address), 2, 3 or 4")

    p = sub.add_parser("verify", help="verify a BIN/HEX/SREC file and print a report")
    p.add_argument("input", type=Path, help="file to verify")
    p.add_argument("--format", choices=["auto", "bin", "hex", "srec"], default="auto",
                   help="input format (default: auto-detect)")
    p.add_argument("--base", type=parse_int_auto, default=0,
                   help="base address, used only for BIN input (default: 0)")

    p = sub.add_parser("compare", help="compare two BIN/HEX/SREC files in any mix")
    p.add_argument("file_a", type=Path, help="first file")
    p.add_argument("file_b", type=Path, help="second file")
    p.add_argument("--format-a", choices=["auto", "bin", "hex", "srec"], default="auto")
    p.add_argument("--format-b", choices=["auto", "bin", "hex", "srec"], default="auto")
    p.add_argument("--base-a", type=parse_int_auto, default=0,
                   help="base address if A is BIN (default: 0)")
    p.add_argument("--base-b", type=parse_int_auto, default=0,
                   help="base address if B is BIN (default: 0)")
    p.add_argument("--max-ranges", type=int, default=20,
                   help="maximum differing ranges to display (default: 20)")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command in ("hex2bin", "srec2bin"):
            fmt = "hex" if args.command == "hex2bin" else "srec"
            image = load_image(args.input, fmt=fmt)
            image.require_valid()
            data = image.to_bin(base=args.base, fill=args.fill)
            write_output_file(args.output, data, input_path=args.input, force=args.force)
            base_used = args.base if args.base is not None else image.min_address
            print(
                f"Wrote {len(data)} bytes to {args.output} "
                f"(base 0x{base_used:08X}, fill 0x{args.fill:02X})"
            )
            return 0

        if args.command in ("bin2hex", "bin2srec"):
            raw = read_input_file(args.input)
            image = MemoryImage.from_bin(raw, base=args.base)
            if args.command == "bin2hex":
                text = image_to_intel_hex(image, record_size=args.record_size)
            else:
                address_bytes = None if args.address_bytes == "auto" else int(args.address_bytes)
                text = image_to_srecord(
                    image, record_size=args.record_size, address_bytes=address_bytes
                )
            write_output_file(
                args.output, text.encode("ascii"),
                input_path=args.input, force=args.force,
            )
            print(f"Wrote {args.output} ({len(raw)} data bytes, base 0x{args.base:08X})")
            return 0

        if args.command == "verify":
            image = load_image(args.input, fmt=args.format, base=args.base)
            print(format_verify_report(args.input, image))
            return 0 if not image.errors else 1

        if args.command == "compare":
            image_a = load_image(args.file_a, fmt=args.format_a, base=args.base_a)
            image_b = load_image(args.file_b, fmt=args.format_b, base=args.base_b)
            image_a.require_valid()
            image_b.require_valid()
            result = compare_images(image_a, image_b, max_ranges=args.max_ranges)
            print(format_compare_report(args.file_a, args.file_b, result, args.max_ranges))
            return 0 if result.identical else 1

        parser.error(f"unknown command: {args.command}")
        return 2
    except EcuHexError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
