#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DecryptBlox-style emulation decryptor for a protected Roblox client.

STATUS: version-locked and not self-sufficient.  This is a faithful port of
the public emulation technique, matching the on-disk build
``a6be0dc9d0dd480e``.  It can only decrypt pages when the Hyperion module's
runtime state is available, because the engine reads its function pointer
table and globals from ``.fptable`` / ``.data`` -- both of which are empty
on disk.  With the plain on-disk DLL the handler exits through the
anti-tamper path without touching the page.

For a build whose decrypted image is already in an IDA database, use
``rblxdec.py`` instead; it does not need emulation.

The technique:

  1. Map the Hyperion DLL at 0x180000000 and copy its ``.byfron`` section.
  2. Map the protected client ``.text`` at the client base.
  3. Build a minimal TEB / PEB / LDR and import stubs.
  4. Call the page-decryption handler (``KuedHandler``) with a synthetic
     page-fault record for each page.
  5. Read back the decrypted page.

Requirements:
    pip install unicorn pefile capstone

Usage:
    python emu_decrypt.py --version-dir "<...\\version-a6be0dc9d0dd480e>" \
        --out decrypted_text.bin
    python emu_decrypt.py --clean clean_pss.bin --out decrypted_text.bin

``--clean`` takes a runtime image of the DLL (for example the image
reconstructed from a matching ``Hyperion.pss.bin``).  Without it the
on-disk DLL is used and decryption will not complete.
"""

from __future__ import annotations

import argparse
import collections
import math
import os
import struct
import sys
import time

import pefile
from unicorn import (
    Uc,
    UcError,
    UC_ARCH_X86,
    UC_MODE_64,
    UC_HOOK_CODE,
    UC_HOOK_INSN,
    UC_HOOK_MEM_FETCH_UNMAPPED,
    UC_HOOK_MEM_READ_UNMAPPED,
    UC_HOOK_MEM_WRITE_UNMAPPED,
    UC_MEM_FETCH_UNMAPPED,
)
from unicorn.x86_const import (
    UC_X86_INS_SYSCALL,
    UC_X86_REG_EFLAGS,
    UC_X86_REG_GS_BASE,
    UC_X86_REG_R8,
    UC_X86_REG_RAX,
    UC_X86_REG_RBP,
    UC_X86_REG_RCX,
    UC_X86_REG_RDX,
    UC_X86_REG_RIP,
    UC_X86_REG_RSP,
)

# ---------------------------------------------------------------------------
# Build a6be0dc9d0dd480e layout (see docs/RESEARCH.md section 5.1)
# ---------------------------------------------------------------------------

BYFRON_FILE_OFFSET = 0x22B200
BYFRON_RVA = 0x260000
BYFRON_SIZE = 0xF4AD76
DATA_RVA = 0x210000
DATA_END = 0x260000
TAIL_RVA = 0x11AA000

KUED_HANDLER = 0x5ED0C0
START1 = 0x60A810
END1 = 0x60A8F8
SYSCALL_CHECK = 0x6464FB
RTL_ALLOC = 0xB3845F
RTL_ALLOC2 = 0xB38465
RET1 = 0x1000

CLIENT_SIZE = 0x1000
TEXT_FILE_OFFSET = 0x600
TEXT_RVA = 0x1000
TEXT_SIZE = 0x657BC00
TEXT_END = 0x657C000
PAGE_BATCH = 0x8000

# Emulation address space
DLL = 0x180000000
EXE = 0x7FF6F81D0000
SECRET = 0x2B1C3DF0000
PAGE_TABLE = 0x2B180000000
HEAP = 0x3000000000
STACK = 0x0000001000000000
TEB = 0x0000002000000000
PEB = 0x0000002000010000
LDR = 0x0000002000011000
NTDLL = 0x7FFCED890000
KUSER_SHARED = 0x7FFE0000


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


class Engine:
    """Minimal Unicorn harness around the Hyperion page handler."""

    def __init__(self, dll_image: bytes, client: bytes, verbose: bool = True):
        self.verbose = verbose
        self.client = client
        self.heap_cursor = HEAP
        self.mapped_stubs: set[int] = set()
        self.events: list = []
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        self._map_dll(dll_image)
        self._map_client()
        self._map_system()
        self._install_hooks()

    # -- setup ------------------------------------------------------------

    def _map_dll(self, image: bytes):
        size = (len(image) + 0xFFF) & ~0xFFF
        self.uc.mem_map(DLL, size)
        self.uc.mem_write(DLL, image)
        # Overwrite .byfron with the on-disk section (it is plaintext code).
        self.dll_image = image

    def _map_client(self):
        self.uc.mem_map(EXE, 0x7000000)
        self.uc.mem_write(EXE, self.client[:CLIENT_SIZE])
        self.uc.mem_write(
            EXE + TEXT_RVA,
            self.client[TEXT_FILE_OFFSET:TEXT_FILE_OFFSET + TEXT_SIZE],
        )
        self.uc.mem_map(SECRET, 0x7000000)
        self.uc.mem_write(
            SECRET + TEXT_RVA,
            self.client[TEXT_FILE_OFFSET:TEXT_FILE_OFFSET + TEXT_SIZE],
        )

    def _map_system(self):
        uc = self.uc
        uc.mem_map(STACK, 0x100000)
        uc.mem_map(TEB, 0x20000)
        uc.mem_write(TEB + 0x08, struct.pack("<Q", STACK + 0x100000))
        uc.mem_write(TEB + 0x10, struct.pack("<Q", STACK))
        uc.mem_write(TEB + 0x30, struct.pack("<Q", TEB))
        uc.mem_write(TEB + 0x60, struct.pack("<Q", PEB))
        uc.mem_write(PEB + 0x10, struct.pack("<Q", EXE))
        uc.mem_write(PEB + 0x18, struct.pack("<Q", LDR))

        ntdll = pefile.PE(os.path.join(os.environ["SystemRoot"], "System32", "ntdll.dll"),
                          fast_load=False)
        img = ntdll.get_memory_mapped_image(ImageBase=NTDLL)
        size = (len(img) + 0xFFF) & ~0xFFF
        uc.mem_map(NTDLL, size)
        uc.mem_write(NTDLL, img)

        entry1, entry2, entry3, head = LDR + 0x100, LDR + 0x200, LDR + 0x300, LDR + 0x10
        uc.mem_write(head, struct.pack("<QQ", entry1, entry3))

        def write_entry(addr, flink, blink, base, size, name):
            wide = name.encode("utf-16le")
            str_addr = addr + 0x80
            uc.mem_write(str_addr, wide + b"\x00\x00")
            uc.mem_write(addr, struct.pack("<QQ", flink, blink))
            uc.mem_write(addr + 0x30, struct.pack("<Q", base))
            uc.mem_write(addr + 0x40, struct.pack("<I", size))
            uc.mem_write(addr + 0x58, struct.pack("<HHIQ", len(wide), len(wide) + 2, 0, str_addr))

        write_entry(entry1, entry2, head, EXE, 0x9500000, "RobloxPlayerBeta.exe")
        write_entry(entry2, entry3, entry1, DLL, 0x1200000, "RobloxPlayerBeta.dll")
        write_entry(entry3, head, entry2, NTDLL, 0x220000, "ntdll.dll")

        uc.mem_map(KUSER_SHARED, 0x1000)
        uc.mem_write(KUSER_SHARED + 0x320, struct.pack("<Q", 123456))
        uc.reg_write(UC_X86_REG_GS_BASE, TEB)
        uc.mem_map(PAGE_TABLE, 0x7000000)
        uc.mem_map(HEAP, 0x1000000)

    def _install_hooks(self):
        uc = self.uc

        def hook_unmapped(inst, access, addr, size, value, _):
            page = addr & ~0xFFF
            self.events.append((access, addr))
            if page in self.mapped_stubs:
                return True
            for lo, hi, _perms in inst.mem_regions():
                if lo <= page <= hi:
                    return True
            try:
                inst.mem_map(page, 0x1000)
            except UcError:
                # Already covered by an existing region (partial page).
                return True
            if access == UC_MEM_FETCH_UNMAPPED:
                inst.mem_write(page, b"\xc3" * 0x1000)
            self.mapped_stubs.add(page)
            return True

        def hook_syscall(inst, _):
            if inst.reg_read(UC_X86_REG_RIP) == DLL + SYSCALL_CHECK:
                inst.mem_write(inst.reg_read(UC_X86_REG_R9), b"\x00" * 8)
            inst.reg_write(UC_X86_REG_RAX, 0)

        def hook_alloc(inst, addr, size, _):
            req = inst.reg_read(UC_X86_REG_R8)
            alloc = (req + 0xFFF) & ~0xFFF
            here = self.heap_cursor
            self.heap_cursor += alloc + 0x1000
            inst.mem_write(here, b"\x00" * alloc)
            inst.reg_write(UC_X86_REG_RAX, here)
            inst.reg_write(UC_X86_REG_RIP, DLL + RTL_ALLOC2)

        def hook_ext(inst, addr, size, _):
            rsp = inst.reg_read(UC_X86_REG_RSP)
            ret = struct.unpack("<Q", inst.mem_read(rsp, 8))[0]
            inst.reg_write(UC_X86_REG_RSP, rsp + 8)
            inst.reg_write(UC_X86_REG_RIP, ret)
            inst.reg_write(UC_X86_REG_RAX, 0)

        def hook_start(inst, addr, size, _):
            inst.mem_write(inst.reg_read(UC_X86_REG_RBP) + 0x480,
                           struct.pack("<Q", EXE + TEXT_RVA))

        def hook_end(inst, addr, size, _):
            inst.mem_write(inst.reg_read(UC_X86_REG_RBP) + 0x480,
                           struct.pack("<Q", EXE + TEXT_END))

        uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED
                    | UC_HOOK_MEM_FETCH_UNMAPPED, hook_unmapped)
        uc.hook_add(UC_HOOK_INSN, hook_syscall, None, 1, 0, UC_X86_INS_SYSCALL)
        uc.hook_add(UC_HOOK_CODE, hook_start, None, DLL + START1, DLL + START1)
        uc.hook_add(UC_HOOK_CODE, hook_end, None, DLL + END1, DLL + END1)
        uc.hook_add(UC_HOOK_CODE, hook_alloc, None, DLL + RTL_ALLOC, DLL + RTL_ALLOC)
        uc.hook_add(UC_HOOK_CODE, hook_ext, None, NTDLL, NTDLL + 0x220000)

    # -- per-page decrypt -------------------------------------------------

    def decrypt_page(self, rva: int, retries: int = 6) -> bytes:
        uc = self.uc
        data_snap = self.dll_image[DATA_RVA:DATA_END]
        tail_snap = self.dll_image[TAIL_RVA:]
        ravasp = STACK + 0x80000

        a2 = bytearray(0x4D0)
        struct.pack_into("<I", a2, 0x30, 0x10001F)
        struct.pack_into("<H", a2, 0x38, 0x33)
        struct.pack_into("<H", a2, 0x42, 0x2B)
        struct.pack_into("<I", a2, 0x44, 0x10202)
        struct.pack_into("<Q", a2, 0x98, STACK + 0x90000)

        a1 = bytearray(0x98)
        struct.pack_into("<II", a1, 0x00, 0xC0000005, 0)
        struct.pack_into("<I", a1, 0x18, 2)
        struct.pack_into("<Q", a1, 0x20, 8)

        ret_addr = DLL + RET1
        first16 = self.client[TEXT_FILE_OFFSET + (rva - TEXT_RVA):
                              TEXT_FILE_OFFSET + (rva - TEXT_RVA) + 16]

        result = b""
        for _ in range(retries):
            self.heap_cursor = HEAP
            uc.mem_write(DLL + DATA_RVA, data_snap)
            uc.mem_write(DLL + TAIL_RVA, tail_snap)
            for page in list(self.mapped_stubs):
                uc.mem_write(page, b"\x00" * 0x1000)
            uc.mem_write(STACK, b"\x00" * 0x100000)
            uc.reg_write(UC_X86_REG_EFLAGS, 0x202)

            fault = EXE + rva
            struct.pack_into("<Q", a2, 0xF8, fault)
            uc.mem_write(ravasp, bytes(a2))
            uc.mem_write(ravasp + 0x4D0,
                         struct.pack("<IIII", 0xFFFFFB30, 0x4D0, 0xFFFFFB30, 0x4D0))
            struct.pack_into("<Q", a1, 0x10, fault)
            struct.pack_into("<Q", a1, 0x28, fault)
            uc.mem_write(ravasp + 0x4F0, bytes(a1))
            uc.mem_write(ravasp + 0x4F0 + 0xA0,
                         struct.pack("<QQQQQ", fault, 0x33, 0x10202, STACK + 0x90000, 0x2B))
            uc.mem_write(ravasp - 8, struct.pack("<Q", ret_addr))
            uc.reg_write(UC_X86_REG_RSP, ravasp - 8)
            uc.reg_write(UC_X86_REG_RCX, ravasp + 0x4F0)
            uc.reg_write(UC_X86_REG_RDX, ravasp)
            try:
                uc.emu_start(DLL + KUED_HANDLER, ret_addr, count=1_000_000)
            except UcError as exc:
                if self.verbose:
                    print("  uc error:", exc)
            result = bytes(uc.mem_read(SECRET + rva, 0x1000))
            if result[:16] != first16:
                break
        return result

    def decrypt_range(self, start: int, end: int) -> dict:
        out = {}
        for rva in range(start, end, PAGE_BATCH):
            page = self.decrypt_page(rva)
            out[rva] = page
            if self.verbose:
                before = self.client[TEXT_FILE_OFFSET + (rva - TEXT_RVA):
                                     TEXT_FILE_OFFSET + (rva - TEXT_RVA) + 0x1000]
                print("rva %08x  %.3f -> %.3f  %s"
                      % (rva, entropy(before), entropy(page), page[:16].hex()),
                      flush=True)
        return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version-dir", required=True,
                    help="Roblox version folder containing RobloxPlayerBeta.exe/.dll")
    ap.add_argument("--clean", default=None,
                    help="runtime image of the DLL (populated .fptable/.data)")
    ap.add_argument("--out", default="decrypted_text.bin",
                    help="output file for the decrypted .text")
    ap.add_argument("--start", type=lambda s: int(s, 0), default=TEXT_RVA)
    ap.add_argument("--pages", type=int, default=4,
                    help="number of 0x8000 batches to process")
    args = ap.parse_args(argv)

    dll_path = os.path.join(args.version_dir, "RobloxPlayerBeta.dll")
    exe_path = os.path.join(args.version_dir, "RobloxPlayerBeta.exe")
    client = open(exe_path, "rb").read()

    if args.clean:
        dll_image = open(args.clean, "rb").read()
    else:
        dll_image = pefile.PE(dll_path, fast_load=True).get_memory_mapped_image()
        dll_image = bytearray(dll_image)
        raw = open(dll_path, "rb").read()
        dll_image[BYFRON_RVA:BYFRON_RVA + BYFRON_SIZE] = \
            raw[BYFRON_FILE_OFFSET:BYFRON_FILE_OFFSET + BYFRON_SIZE]
        dll_image = bytes(dll_image)
        print("warning: using on-disk DLL; .fptable/.data are empty and the "
              "handler will not decrypt. Pass --clean with a matching "
              "runtime image.", file=sys.stderr)

    t0 = time.time()
    engine = Engine(dll_image, client)
    pages = engine.decrypt_range(args.start, args.start + args.pages * PAGE_BATCH)
    blob = b"".join(pages[r] for r in sorted(pages))
    with open(args.out, "wb") as fh:
        fh.write(blob)
    print("wrote %s (%d bytes) in %.1fs" % (args.out, len(blob), time.time() - t0))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
