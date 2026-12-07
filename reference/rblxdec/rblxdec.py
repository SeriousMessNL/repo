#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
rblxdec - decoder for IDA 9.x .i64 (IDA2) databases.

Extracts the byte image stored inside an IDA database and, when the image is a
PE, writes a runnable PE file.  Designed for the Roblox / Hyperion artifacts:

    Hyperion.pss.bin.i64
    RobloxPlayerBeta_<ver>_decrypted.exe.i64

The IDA2 container is a small header followed by one compressed stream that
holds the sections in this order: id0, id1, nam, id2, til, seg.  id1 is the
"bytes" section; it is a VaX / VaN page store that maps addresses to one u32
per original byte (low byte = value, bit 0x100 = FF_IVL "byte present").

Usage:
    python rblxdec.py <input.i64> [-o OUTDIR] [--list] [--repack]
                      [--no-image] [--sections]

Outputs (unless --list):
    <stem>.image.bin   raw reconstructed address-space image
    <stem>.exe         PE file (only when a PE header is present)
    <stem>.json        metadata: container, segments, sections, entropy
    <stem>.sections/   per-section dumps (only with --sections)
"""

from __future__ import annotations

import argparse
import array
import collections
import io
import json
import lzma
import math
import os
import struct
import sys
import zlib

try:
    import zstandard
except ImportError:  # pragma: no cover
    zstandard = None


# --------------------------------------------------------------------------
# constants
# --------------------------------------------------------------------------

SECTION_NAMES = ("id0", "id1", "nam", "id2", "til", "seg")

COMPRESSION_NAMES = {
    0: "none",
    1: "zlib",
    2: "lzma",
    3: "zstd",
    4: "zstd2",
}

FF_IVL = 0x100  # "byte is present" flag in the ID1 u32 record
MS_VAL = 0xFF   # low byte carries the original byte


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def align(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    return (value + alignment - 1) & ~(alignment - 1)


# --------------------------------------------------------------------------
# IDA2 container
# --------------------------------------------------------------------------

class IDA2Container:
    """Parses the IDA2 (IDA 9.x) database container."""

    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as fh:
            raw = fh.read()
        self.raw_size = len(raw)
        self._parse(raw)

    def _parse(self, raw: bytes):
        if len(raw) < 0x6D:
            raise ValueError("file too small for an IDA2 header")
        self.magic = raw[0:4]
        if self.magic not in (b"IDA0", b"IDA1", b"IDA2"):
            raise ValueError("not an IDA database (magic %r)" % self.magic)

        # The IDA2 inline header is used from IDA 9.1 onwards.
        self.header_size = struct.unpack_from("<Q", raw, 0x06)[0]
        self.data_start = struct.unpack_from("<Q", raw, 0x0E)[0]
        self.signature = struct.unpack_from("<I", raw, 0x1A)[0]
        self.version = struct.unpack_from("<H", raw, 0x1E)[0]
        self.compression = raw[0x20]
        self.sizes = dict(
            zip(SECTION_NAMES, struct.unpack_from("<6Q", raw, 0x21))
        )
        self.md5 = raw[0x5D:0x6D]
        self.unknown1 = struct.unpack_from("<Q", raw, 0x51)[0]
        self.unknown2 = struct.unpack_from("<I", raw, 0x59)[0]

        if self.signature != 0xAABBCCDD:
            raise ValueError("bad IDA2 signature 0x%08X" % self.signature)

        payload = raw[self.data_start:]
        self.compressed_size = len(payload)
        self.payload = self._decompress(payload)

        total = sum(self.sizes.values())
        if len(self.payload) < total:
            raise ValueError(
                "decompressed stream too short: %d < %d"
                % (len(self.payload), total)
            )

        self.sections = {}
        offset = 0
        for name in SECTION_NAMES:
            size = self.sizes[name]
            self.sections[name] = self.payload[offset:offset + size]
            offset += size
        self.extra = self.payload[offset:]

    def _decompress(self, payload: bytes) -> bytes:
        comp = self.compression
        if comp == 0:
            return payload
        if comp in (1,):
            return zlib.decompress(payload)
        if comp in (2,):
            return lzma.decompress(payload)
        if comp in (3, 4):
            if zstandard is None:
                raise RuntimeError(
                    "zstandard is required to decode this database "
                    "(pip install zstandard)"
                )
            reader = zstandard.ZstdDecompressor().stream_reader(
                io.BytesIO(payload)
            )
            return reader.read()
        raise ValueError("unsupported IDA2 compression id %d" % comp)

    def describe(self) -> dict:
        return {
            "path": self.path,
            "file_size": self.raw_size,
            "magic": self.magic.decode("latin1"),
            "ida_version": self.version,
            "header_size": self.header_size,
            "data_start": self.data_start,
            "compression": COMPRESSION_NAMES.get(
                self.compression, str(self.compression)
            ),
            "compressed_size": self.compressed_size,
            "decompressed_size": len(self.payload),
            "md5": self.md5.hex(),
            "sections": {k: v for k, v in self.sizes.items()},
        }


# --------------------------------------------------------------------------
# ID1 byte store
# --------------------------------------------------------------------------

class ID1Segment:
    __slots__ = ("start", "end", "offset")

    def __init__(self, start: int, end: int, offset):
        self.start = start
        self.end = end
        self.offset = offset

    def __repr__(self):
        off = "-" if self.offset is None else "0x%X" % self.offset
        return "ID1Segment(0x%X..0x%X, off=%s)" % (self.start, self.end, off)


class ID1Section:
    """Parses the ID1 (bytes) section of an IDA database."""

    def __init__(self, data: bytes, verbose: bool = False):
        self.data = data
        self.verbose = verbose
        self._parse_header()
        self._reconstruct()

    def _parse_header(self):
        page = self.data[:0x2000]
        if len(page) < 0x14:
            raise ValueError("ID1 section too small")
        self.magic = page[:4]
        if self.magic not in (
            b"VA*\x00", b"Va0\x00", b"Va1\x00",
            b"Va2\x00", b"Va3\x00", b"Va4\x00",
        ):
            raise ValueError("unsupported ID1 magic %r" % self.magic)

        self.version = struct.unpack_from("<I", page, 0x04)[0]
        self.segments: list[ID1Segment] = []

        if self.magic == b"VA*\x00" and self.version == 3:
            # VaX v3: u32 nsegments, u32 page_size, u32 npages,
            #         nsegments * (u64 start, u64 end); data is sequential.
            self.nsegments = struct.unpack_from("<I", page, 0x08)[0]
            self.page_size = struct.unpack_from("<I", page, 0x0C)[0]
            self.npages = struct.unpack_from("<I", page, 0x10)[0]
            pos = 0x14
            for _ in range(self.nsegments):
                start, end = struct.unpack_from("<QQ", page, pos)
                pos += 16
                # VaX stores an exclusive end address with no flag bit
                # (idb-rs reads it verbatim).
                self.segments.append(ID1Segment(start, end, None))
            self.layout = "vax3"

        elif self.magic == b"VA*\x00" and self.version == 4:
            # IDA 9.5 variant: (start, end, offset) triples.
            self.nsegments = struct.unpack_from("<I", page, 0x08)[0]
            self.page_size = struct.unpack_from("<I", page, 0x0C)[0]
            self.npages = struct.unpack_from("<I", page, 0x10)[0]
            pos = 0x14
            for _ in range(self.nsegments):
                start, end, offset = struct.unpack_from("<QQQ", page, pos)
                pos += 24
                self.segments.append(ID1Segment(start, end, offset))
            self.layout = "van4"

        else:
            # VaN: u16 nsegments, u16 npages, (start, end, offset) triples.
            self.nsegments = struct.unpack_from("<H", page, 0x04)[0]
            self.npages = struct.unpack_from("<H", page, 0x06)[0]
            self.page_size = 0x800
            pos = 0x08
            for _ in range(self.nsegments):
                start, end, offset = struct.unpack_from("<QQQ", page, pos)
                pos += 24
                self.segments.append(ID1Segment(start, end, offset))
            self.layout = "van"

        if self.nsegments == 0:
            raise ValueError("ID1 has no segments")

    def _reconstruct(self):
        max_end = max(s.end for s in self.segments)
        self.image = bytearray(max_end)
        self.present = bytearray(max_end)
        data_pos = 0x2000
        avail = len(self.data)

        for seg in self.segments:
            length = seg.end - seg.start
            if length <= 0:
                continue
            if seg.offset is None:
                pos = data_pos
                data_pos += length * 4
            else:
                pos = seg.offset
            chunk = self.data[pos:pos + length * 4]
            if len(chunk) < length * 4:
                chunk += b"\x00" * (length * 4 - len(chunk))
            # One u32 per original byte; low byte is the value, 0x100 marks
            # a present byte.  array('I') avoids materialising a giant tuple.
            words = array.array("I")
            words.frombytes(chunk)
            out = self.image
            pres = self.present
            base = seg.start
            for i, word in enumerate(words):
                if word & FF_IVL:
                    out[base + i] = word & MS_VAL
                    pres[base + i] = 1

    def describe(self) -> dict:
        segs = []
        for s in self.segments:
            segs.append({
                "start": s.start,
                "end": s.end,
                "size": s.end - s.start,
                "offset": s.offset,
                "entropy": round(entropy(self.image[s.start:s.end]), 4),
            })
        return {
            "layout": self.layout,
            "version": self.version,
            "nsegments": self.nsegments,
            "page_size": self.page_size,
            "npages": self.npages,
            "image_size": len(self.image),
            "bytes_present": int(sum(self.present)),
            "segments": segs,
        }


# --------------------------------------------------------------------------
# segment-name recovery (IDA "$ segstrings" netnode)
# --------------------------------------------------------------------------

# IDA stores each segment's class next to its name.  Class strings are the
# all-caps tokens; the segment names are the dotted identifiers.
_SEGMENT_CLASS_WORDS = {
    "CODE", "DATA", "BSS", "CONST", "STACK", "XTRN", "ABS", "UNK",
}


def extract_segment_names(container) -> list[str] | None:
    """Recover the segment name list from the ID0 ``$ segstrings`` netnode.

    The netnode payload ends up as a run of length-prefixed ASCII tokens
    (name, class, name, class, ...).  We locate the distinctive
    ``\\x07.byfron`` token and walk the run.  Returns the segment names in
    address order, or ``None`` when the signature is absent.
    """
    for blob in (container.sections.get("id0", b""), container.payload):
        start = blob.find(b"\x07.byfron")
        if start < 0:
            continue
        names: list[str] = []
        pos = start
        while pos < len(blob) and len(names) < 64:
            length = blob[pos]
            if length == 0 or length > 64:
                break
            token = blob[pos + 1:pos + 1 + length]
            if len(token) != length or not all(0x20 <= c < 0x7F for c in token):
                break
            names.append(token.decode("ascii"))
            pos += 1 + length
        seg_names = [
            n for n in names if n.upper() not in _SEGMENT_CLASS_WORDS
        ]
        if seg_names:
            return seg_names
    return None


def attach_segment_names(id1_desc: dict, names: list[str] | None):
    if not names:
        return
    segs = id1_desc.get("segments", [])
    for seg, name in zip(segs, names):
        seg["name"] = name
    # If there are more segments than names, leave the remainder unnamed.


# --------------------------------------------------------------------------
# PE helpers
# --------------------------------------------------------------------------

class PEInfo:
    def __init__(self, image: bytes):
        self.image = image
        if image[:2] != b"MZ":
            raise ValueError("no MZ header")
        self.e_lfanew = struct.unpack_from("<I", image, 0x3C)[0]
        if image[self.e_lfanew:self.e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError("no PE signature")
        (
            self.machine,
            self.nsections,
            self.timestamp,
            self.pointer_to_symbol_table,
            self.number_of_symbols,
            self.size_of_optional_header,
            self.characteristics,
        ) = struct.unpack_from("<HHIIIHH", image, self.e_lfanew + 4)

        opt = self.e_lfanew + 24
        self.optional_offset = opt
        self.optional_magic = struct.unpack_from("<H", image, opt)[0]
        if self.optional_magic == 0x20B:
            self.image_base = struct.unpack_from("<Q", image, opt + 24)[0]
        elif self.optional_magic == 0x10B:
            self.image_base = struct.unpack_from("<I", image, opt + 28)[0]
        else:
            raise ValueError("bad optional header magic 0x%X" % self.optional_magic)

        self.address_of_entry_point = struct.unpack_from("<I", image, opt + 16)[0]
        self.section_alignment = struct.unpack_from("<I", image, opt + 32)[0]
        self.file_alignment = struct.unpack_from("<I", image, opt + 36)[0]
        self.size_of_image = struct.unpack_from("<I", image, opt + 56)[0]
        self.size_of_headers = struct.unpack_from("<I", image, opt + 60)[0]

        self.section_table_offset = opt + self.size_of_optional_header
        self.sections = []
        for i in range(self.nsections):
            off = self.section_table_offset + i * 40
            name = image[off:off + 8].rstrip(b"\x00").decode("latin1")
            vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", image, off + 8)
            characteristics = struct.unpack_from("<I", image, off + 36)[0]
            self.sections.append({
                "name": name,
                "virtual_address": va,
                "virtual_size": vsize,
                "raw_size": raw_size,
                "raw_pointer": raw_ptr,
                "characteristics": characteristics,
            })

    def describe(self) -> dict:
        secs = []
        for s in self.sections:
            data = self.image[
                s["virtual_address"]:
                s["virtual_address"] + s["virtual_size"]
            ]
            secs.append({
                **s,
                "entropy": round(entropy(data), 4),
            })
        return {
            "machine": "0x%04X" % self.machine,
            "image_base": self.image_base,
            "entry_point": self.address_of_entry_point,
            "size_of_image": self.size_of_image,
            "size_of_headers": self.size_of_headers,
            "section_alignment": self.section_alignment,
            "file_alignment": self.file_alignment,
            "sections": secs,
        }

    def rebuild(self) -> bytes:
        """Repack the image into a conventional PE file layout.

        The source image is laid out by RVA.  Sections are copied to compact
        file offsets (aligned to FileAlignment) and the section table is
        patched accordingly.
        """
        image = self.image
        file_alignment = max(self.file_alignment, 0x200)
        headers = bytearray(image[:self.size_of_headers])
        # Ensure the header copy is large enough for the patched table.
        table_end = self.section_table_offset + self.nsections * 40
        if len(headers) < table_end:
            headers.extend(b"\x00" * (table_end - len(headers)))

        new_raw = align(self.size_of_headers, file_alignment)
        blobs = []
        for i, sec in enumerate(self.sections):
            off = self.section_table_offset + i * 40
            vsize = sec["virtual_size"]
            va = sec["virtual_address"]
            raw_size = align(vsize, file_alignment) if vsize else 0
            if raw_size:
                data = image[va:va + vsize]
                if len(data) < raw_size:
                    data += b"\x00" * (raw_size - len(data))
                struct.pack_into("<II", headers, off + 16, raw_size, new_raw)
                blobs.append((new_raw, data))
                new_raw += raw_size
            else:
                struct.pack_into("<II", headers, off + 16, 0, 0)

        out = bytearray(headers)
        if len(out) < self.size_of_headers:
            out.extend(b"\x00" * (self.size_of_headers - len(out)))
        for offset, data in blobs:
            if len(out) < offset:
                out.extend(b"\x00" * (offset - len(out)))
            out[offset:offset + len(data)] = data
        return bytes(out)


# --------------------------------------------------------------------------
# top-level decode
# --------------------------------------------------------------------------

def decode(path: str, verbose: bool = False) -> dict:
    container = IDA2Container(path)
    id1 = ID1Section(container.sections["id1"], verbose=verbose)
    image = bytes(id1.image)

    id1_desc = id1.describe()
    attach_segment_names(id1_desc, extract_segment_names(container))

    result = {
        "container": container.describe(),
        "id1": id1_desc,
        "image_size": len(image),
        "image_entropy": round(entropy(image), 4),
    }

    pe = None
    if len(image) >= 0x40 and image[:2] == b"MZ":
        try:
            pe = PEInfo(image)
            result["pe"] = pe.describe()
            # Mark sections whose bytes are actually present in ID1.
            ranges = [(s.start, s.end) for s in id1.segments]
            for sec in result["pe"]["sections"]:
                va = sec["virtual_address"]
                vsz = sec["virtual_size"]
                sec["stored"] = any(va < end and va + vsz > start
                                    for start, end in ranges)
        except Exception as exc:  # noqa: BLE001
            result["pe_error"] = str(exc)

    result["_image"] = image
    result["_pe"] = pe
    result["_container"] = container
    result["_id1"] = id1
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Decode IDA 9.x .i64 databases (Roblox/Hyperion artifacts)."
    )
    parser.add_argument("input", help="input .i64 file")
    parser.add_argument("-o", "--output", default=None,
                        help="output directory (default: alongside input)")
    parser.add_argument("--list", action="store_true",
                        help="print metadata only, do not write files")
    parser.add_argument("--no-image", action="store_true",
                        help="do not write the raw image")
    parser.add_argument("--repack", action="store_true",
                        help="write a compacted PE (default: raw=VA image)")
    parser.add_argument("--sections", action="store_true",
                        help="dump each PE section to a file")
    parser.add_argument("-q", "--quiet", action="store_true")
    args = parser.parse_args(argv)

    path = args.input
    if not os.path.isfile(path):
        print("error: no such file: %s" % path, file=sys.stderr)
        return 2

    result = decode(path, verbose=not args.quiet)
    meta = {k: v for k, v in result.items() if not k.startswith("_")}

    if args.list:
        print(json.dumps(meta, indent=2))
        return 0

    outdir = args.output or os.path.dirname(os.path.abspath(path))
    os.makedirs(outdir, exist_ok=True)
    stem = os.path.splitext(os.path.basename(path))[0]
    stem = stem.replace(".exe", "").replace(".bin", "")
    image = result["_image"]
    pe = result["_pe"]

    if not args.no_image:
        image_path = os.path.join(outdir, stem + ".image.bin")
        with open(image_path, "wb") as fh:
            fh.write(image)
        if not args.quiet:
            print("image : %s (%d bytes)" % (image_path, len(image)))

    if pe is not None:
        exe_path = os.path.join(outdir, stem + ".exe")
        data = pe.rebuild() if args.repack else image
        with open(exe_path, "wb") as fh:
            fh.write(data)
        if not args.quiet:
            print("pe    : %s (%d bytes)" % (exe_path, len(data)))

        if args.sections:
            secdir = os.path.join(outdir, stem + ".sections")
            os.makedirs(secdir, exist_ok=True)
            skipped = []
            for sec in result["pe"]["sections"]:
                name = sec["name"] or ("sec_%X" % sec["virtual_address"])
                va = sec["virtual_address"]
                vsize = sec["virtual_size"]
                if sec.get("stored") is False:
                    skipped.append(name)
                    with open(os.path.join(secdir, name + ".absent.txt"),
                              "w", encoding="utf-8") as fh:
                        fh.write(
                            "%s (RVA 0x%X, %d bytes) is not present in the "
                            "ID1 byte store; it is zero-filled in the image.\n"
                            % (name, va, vsize)
                        )
                    continue
                data = image[va:va + vsize]
                with open(os.path.join(secdir, name + ".bin"), "wb") as fh:
                    fh.write(data)
            if not args.quiet:
                print("sects : %s" % secdir)
                if skipped:
                    print("        not stored: %s" % ", ".join(skipped))

    elif args.sections:
        # Non-PE image (e.g. the Hyperion PSS): dump each named segment.
        segs = result["id1"].get("segments", [])
        if any("name" in s for s in segs):
            secdir = os.path.join(outdir, stem + ".sections")
            os.makedirs(secdir, exist_ok=True)
            for idx, seg in enumerate(segs):
                name = seg.get("name") or ("seg%d" % idx)
                data = image[seg["start"]:seg["end"]]
                with open(os.path.join(secdir, name + ".bin"), "wb") as fh:
                    fh.write(data)
            if not args.quiet:
                print("sects : %s" % secdir)

    json_path = os.path.join(outdir, stem + ".json")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2)
    if not args.quiet:
        print("meta  : %s" % json_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
