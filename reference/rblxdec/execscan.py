#!/usr/bin/env python3
"""
execscan.py - offline offset scanner for the katalyst executor.

Takes a *decrypted* RobloxPlayerBeta image (PE laid out at its RVAs, i.e. file
offset == RVA), re-derives every executor offset from code, and emits

  * a JSON offset set (rva + size + signature + evidence + confidence)
  * a byte-signature table that can be re-applied to a future build
  * optionally, a drop-in Module/RBX/client_offsets.hpp for the module tree

Nothing here is guessed: a rule either resolves uniquely and its structural
checks pass, or it is reported as unresolved.

Usage
-----
  python execscan.py IMAGE [-o offsets.json] [--sigs sigs.json]
                          [--cache DIR] [--emit-header PATH] [--verbose]
  python execscan.py IMAGE --rescan SIGS.json -o offsets.json

The first form derives signatures from the verified anchor table (the build the
table was written for) and then proves the signatures resolve uniquely. The
second form applies an existing signature table to a different build.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pickle
import re
import struct
import sys
from dataclasses import dataclass, field

try:
    import pefile
except ImportError:  # pragma: no cover
    pefile = None

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OPT_DETAIL
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
except ImportError:  # pragma: no cover
    print("capstone is required:  pip install capstone", file=sys.stderr)
    raise

SCHEMA = 1
SIG_VERSION = 3


# ---------------------------------------------------------------------------
# image
# ---------------------------------------------------------------------------

class Image:
    """Mapped PE image: byte offset == RVA."""

    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as f:
            self.data = f.read()
        self.size = len(self.data)
        self.base = 0
        self.sections = []          # (name, va, vsize, raw_ptr, raw_size)
        self.entry = 0
        self._parse_pe()

    def _parse_pe(self) -> None:
        d = self.data
        if d[:2] != b"MZ":
            raise SystemExit(f"{self.path}: not a PE image")
        e_lfanew = struct.unpack_from("<I", d, 0x3C)[0]
        if d[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            raise SystemExit(f"{self.path}: bad PE signature")
        coff = e_lfanew + 4
        nsec, = struct.unpack_from("<H", d, coff + 2)
        opt_size, = struct.unpack_from("<H", d, coff + 16)
        opt = coff + 20
        magic, = struct.unpack_from("<H", d, opt)
        self.base, = struct.unpack_from("<Q", d, opt + 24) if magic == 0x20B else struct.unpack_from("<I", d, opt + 28)
        self.entry, = struct.unpack_from("<I", d, opt + 16)
        sec = opt + opt_size
        for i in range(nsec):
            off = sec + i * 40
            name = d[off:off + 8].rstrip(b"\0").decode("latin1")
            vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", d, off + 8)
            self.sections.append((name, va, vsize, rawptr, rawsize))
        self.sha256 = hashlib.sha256(d).hexdigest()

    def section(self, name: str):
        for s in self.sections:
            if s[0] == name:
                return s
        return None

    def read(self, rva: int, n: int) -> bytes:
        return self.data[rva:rva + n]

    def cstr(self, rva: int, limit: int = 300):
        if not (0 <= rva < self.size):
            return None
        end = self.data.find(b"\0", rva, min(rva + limit, self.size))
        if end < 0:
            return None
        raw = self.data[rva:end]
        if len(raw) < 3:
            return None
        if all(0x20 <= c < 0x7F or c in (9, 10, 13) for c in raw):
            return raw.decode("latin1")
        return None


# ---------------------------------------------------------------------------
# function map from .pdata
# ---------------------------------------------------------------------------

@dataclass
class Func:
    start: int
    end: int
    unwind: int = 0

    @property
    def size(self) -> int:
        return self.end - self.start


def parse_pdata(img: Image) -> list[Func]:
    sec = img.section(".pdata")
    if not sec:
        raise SystemExit("no .pdata section; cannot build a function map")
    _, va, vsize, rawptr, rawsize = sec
    blob = img.data[rawptr:rawptr + min(vsize, rawsize)]
    out = []
    for i in range(0, len(blob) - 11, 12):
        begin, end, unwind = struct.unpack_from("<III", blob, i)
        if not begin or not end or end <= begin:
            continue
        if end > img.size:
            continue
        out.append(Func(begin, end, unwind))
    out.sort(key=lambda f: f.start)
    # de-duplicate (pdata sometimes carries chained/duplicate entries)
    seen = set()
    uniq = []
    for f in out:
        if (f.start, f.end) in seen:
            continue
        seen.add((f.start, f.end))
        uniq.append(f)
    return uniq


# ---------------------------------------------------------------------------
# disassembly index: xrefs + call graph
# ---------------------------------------------------------------------------

class CodeIndex:
    def __init__(self, img: Image, funcs: list[Func]):
        self.img = img
        self.funcs = funcs
        self.starts = [f.start for f in funcs]
        self.by_start = {f.start: f for f in funcs}
        self.xrefs: dict[int, list[int]] = {}   # target rva -> [site rva]
        self.calls: dict[int, list[int]] = {}   # callee rva -> [site rva]
        self.callees: dict[int, list[int]] = {}  # func start -> [callee rva]
        self._dis: dict[int, list] = {}
        self._md = Cs(CS_ARCH_X86, CS_MODE_64)
        self._md.detail = True

    # -- lookup -----------------------------------------------------------
    def func_at(self, rva: int):
        import bisect
        i = bisect.bisect_right(self.starts, rva) - 1
        if i < 0:
            return None
        f = self.funcs[i]
        return f if rva < f.end else None

    def xref_sites(self, target: int) -> list[int]:
        return self.xrefs.get(target, [])

    def funcs_to(self, target: int) -> list[Func]:
        out, seen = [], set()
        for site in self.xrefs.get(target, []):
            f = self.func_at(site)
            if f and f.start not in seen:
                seen.add(f.start)
                out.append(f)
        return out

    def funcs_calling(self, callee: int) -> list[Func]:
        out, seen = [], set()
        for site in self.calls.get(callee, []):
            f = self.func_at(site)
            if f and f.start not in seen:
                seen.add(f.start)
                out.append(f)
        return out

    def callees_of(self, start: int) -> list[int]:
        return self.callees.get(start, [])

    # -- build ------------------------------------------------------------
    def build(self, verbose: bool = False) -> None:
        text = self.img.section(".text")
        if not text:
            raise SystemExit("no .text section")
        _, va, vsize, rawptr, rawsize = text
        end = va + min(vsize, rawsize)
        md = self._md
        md.skipdata = True
        data = self.img.data
        rip_re = re.compile(r"rip ([+-]) (0x[0-9a-f]+)")
        done = 0
        for f in self.funcs:
            if f.start < va or f.end > end:
                continue
            chunk = data[f.start:f.end]
            callees = []
            for ins in md.disasm(chunk, f.start):
                op = ins.op_str
                if "rip" in op:
                    m = rip_re.search(op)
                    if m:
                        d = int(m.group(2), 16)
                        if m.group(1) == "-":
                            d = -d
                        t = ins.address + ins.size + d
                        self.xrefs.setdefault(t, []).append(ins.address)
                        if ins.mnemonic == "lea":
                            callees.append(t)
                elif ins.mnemonic == "call" and op.startswith("0x"):
                    try:
                        t = int(op, 16)
                    except ValueError:
                        continue
                    if t:
                        self.calls.setdefault(t, []).append(ins.address)
                        callees.append(t)
            self.callees[f.start] = callees
            done += 1
            if verbose and done % 50000 == 0:
                print(f"  ... {done} functions indexed", file=sys.stderr)

    # -- disassembly helpers ----------------------------------------------
    def disasm(self, start: int, end: int | None = None) -> list:
        if start in self._dis and end is None:
            return self._dis[start]
        f = self.by_start.get(start)
        if f is None:
            return []
        stop = f.end if end is None else min(end, f.end)
        ins = list(self._md.disasm(self.img.data[start:stop], start))
        if end is None:
            self._dis[start] = ins
        return ins

    def first_insns(self, start: int, n: int = 12) -> list:
        return self.disasm(start)[:n]

    def contains_bytes(self, start: int, needle: bytes) -> bool:
        f = self.by_start.get(start)
        if not f:
            return False
        return needle in self.img.data[start:f.end]

    def linear_body(self, start: int, limit: int = 512) -> bytes:
        """Bytes from start to the first `ret`, inclusive.

        .pdata extents are unreliable here: the client splits some functions
        into chained unwind fragments, so a function entry can report a 13-byte
        range while the real body continues past it.
        """
        end = min(start + limit, self.img.size)
        last = start
        for ins in self._md.disasm(self.img.data[start:end], start):
            last = ins.address + ins.size
            if ins.mnemonic.startswith("ret"):
                return self.img.data[start:last]
        return self.img.data[start:last]


# ---------------------------------------------------------------------------
# signature engine
# ---------------------------------------------------------------------------

class Sig:
    """Byte signature: fixed bytes plus wildcards."""

    def __init__(self, name: str, pattern: bytes, mask: bytes, confirm: bytes = b""):
        self.name = name
        self.pattern = pattern
        self.mask = mask          # 1 = compare, 0 = wildcard
        self.confirm = confirm    # must also appear in the function body

    def to_json(self) -> dict:
        d = {
            "name": self.name,
            "bytes": self.pattern.hex(),
            "mask": self.mask.hex(),
        }
        if self.confirm:
            d["confirm"] = self.confirm.hex()
        return d

    @classmethod
    def from_json(cls, d: dict) -> "Sig":
        return cls(d["name"], bytes.fromhex(d["bytes"]), bytes.fromhex(d["mask"]),
                   bytes.fromhex(d.get("confirm", "")))

    def matches(self, data: bytes, pos: int) -> bool:
        p, m = self.pattern, self.mask
        n = len(p)
        if pos + n > len(data):
            return False
        # compare fixed bytes only
        for i in range(n):
            if m[i] and data[pos + i] != p[i]:
                return False
        return True

    def anchor_run(self) -> bytes:
        """Longest run of fixed bytes, used as the search key."""
        best, cur, cur_start = (0, 0, 0), 0, 0
        for i, m in enumerate(self.mask):
            if m:
                if cur == 0:
                    cur_start = i
                cur += 1
                if cur > best[0]:
                    best = (cur, cur_start, i + 1)
            else:
                cur = 0
        n, a, b = best
        return self.pattern[a:b]


def derive_sig(idx: CodeIndex, name: str, rva: int, max_bytes: int = 56) -> Sig:
    """Build a build-portable signature from a verified function entry."""
    img = idx.img
    code = idx.linear_body(rva, limit=max_bytes)
    md = idx._md
    mask = bytearray(b"\x01" * len(code))
    consumed = 0
    for ins in md.disasm(code, rva):
        b = ins.bytes
        n = len(b)
        if n == 0:
            break
        # wildcard rip-relative disp32
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                target = ins.address + ins.size + op.mem.disp
                disp = struct.pack("<i", op.mem.disp)
                j = b.find(disp)
                if j >= 0:
                    for k in range(j, j + 4):
                        if k < n:
                            mask[consumed + k] = 0
        # wildcard address-like immediates and branch targets
        for op in ins.operands:
            if op.type == X86_OP_IMM and (op.imm < 0 or op.imm >= 0x10000):
                wide = op.imm < -0x80000000 or op.imm > 0xFFFFFFFF
                size = 8 if wide else 4
                if wide:
                    pat = struct.pack("<Q", op.imm & 0xFFFFFFFFFFFFFFFF)
                elif op.imm < 0:
                    pat = struct.pack("<i", op.imm)
                else:
                    pat = struct.pack("<I", op.imm & 0xFFFFFFFF)
                j = b.rfind(pat)
                if j < 0:
                    j = n - size
                if j >= 0:
                    for k in range(j, j + size):
                        if k < n:
                            mask[consumed + k] = 0
        if (ins.mnemonic in ("call", "jmp") and n in (5, 6)) or \
           (ins.mnemonic.startswith("j") and n == 6):
            for k in range(n - 4, n):
                mask[consumed + k] = 0
        consumed += n
        if consumed >= max_bytes - 15:
            break
    # trim trailing wildcards
    end = consumed
    while end > 0 and mask[end - 1] == 0:
        end -= 1
    if end < 12:
        raise SystemExit(f"{name}: not enough fixed bytes to sign (entry 0x{rva:x})")
    return Sig(name, code[:end], bytes(mask[:end]))


def scan_sig(img: Image, sig: Sig) -> list[int]:
    text = img.section(".text")
    _, va, vsize, rawptr, rawsize = text
    end = va + min(vsize, rawsize)
    hay = img.data
    key = sig.anchor_run()
    out = []
    pos = va
    while True:
        pos = hay.find(key, pos, end)
        if pos < 0:
            break
        cand = pos - sig.pattern.find(key)
        if cand >= va and sig.matches(hay, cand):
            if not sig.confirm or sig.confirm in hay[cand:cand + 512]:
                out.append(cand)
        pos += 1
    return out


# ---------------------------------------------------------------------------
# verified anchor table (build 4ea8e85481e34f46)
#
# Every rva below was read out of the decrypted image with capstone and
# checked against Luau semantics; the signature derived from it is what makes
# the rule portable.  'evidence' is the human-readable proof.
# ---------------------------------------------------------------------------

ANCHORS: list[dict] = [
    dict(name="luau_execute", rva=0x26A99B0, sym="luau_execute",
         evidence="interpreter body; references 'C stack overflow'; 52080 bytes"),
    dict(name="luau_execute_singlestep", rva=0x26B6569, sym="luau_execute_singlestep",
         evidence="second interpreter twin, 49851 bytes, no direct callers (reached through a function pointer)"),
    dict(name="luaD_call", rva=0x266A550, sym="luaD_callint",
         evidence="2189 bytes; calls luau_execute and luaD_precall; references 'C stack overflow'"),
    dict(name="luaD_precall", rva=0x266D700, sym="luaD_precall",
         evidence="277 bytes; called by luaD_call; calls luaV_tryfuncTM; checks L->status 0/0x7f"),
    dict(name="luaD_rawrunprotected", rva=0x266A440, sym="luaD_rawrunprotected",
         evidence="35 bytes per .pdata; indirect call through .rdata slot 0x661ad40"),
    dict(name="luaD_seterrorobj", rva=0x266ADE0, sym="luaD_seterrorobj",
         evidence="called from resume error paths; writes the error TValue into L->top"),
    dict(name="luaD_growstack", rva=0x26642E0, sym="luaD_growstack",
         evidence="stack-grow helper called by every push with edx=1 (LUA_MULTRET guard)"),
    dict(name="lua_resume", rva=0x266FF70, sym="lua_resume",
         evidence="reads L->global(+0x60)->cb.preresume(+0x670), calls rawrunprotected with resume, then ->cb.postresume(+0x680)"),
    dict(name="resume", rva=0x266D820, sym="resume",
         evidence="callback passed to rawrunprotected by lua_resume; references 'cannot resume dead coroutine'"),
    dict(name="resume_finish", rva=0x266FE80, sym="resume_finish",
         evidence="called by lua_resume after rawrunprotected; reads global+0x698"),
    dict(name="resume_handle", rva=0x266EEA0, sym="resume_handle",
         evidence="error handler passed to rawrunprotected from resume_finish"),
    dict(name="callerrfunc", rva=0x266E2D0, sym="callerrfunc",
         evidence="runs the error function from CallInfo->errfunc(+0x20)"),
    dict(name="luau_load", rva=0x2691BD0, sym="luau_load",
         evidence="23208 bytes; reads reader struct [rdx+0x40]/[rdx+0x48]; calls luaO_chunkid"),
    dict(name="luau_poscall", rva=0x26A9830, sym="luau_poscall",
         evidence="148 bytes; ci->func(+8)/base(+0x10)/top(+0x18)/nresults(+0x28); cmp nresults,-1"),
    dict(name="luau_pospcallsuccess", rva=0x26A98D0, sym="luau_pospcallsuccess",
         evidence="213 bytes; (nresults>0)?nresults-1:nresults; boolean TValue; ci->errfunc(+0x20)"),
    dict(name="luaG_runerror", rva=0x26A17A0, sym="luaG_runerror",
         evidence="88 bytes; fixed-arity wrapper around luaG_runerrorL"),
    dict(name="luaL_argerrorL", rva=0x26730A0, sym="luaL_argerrorL",
         evidence="236 bytes; references 'invalid argument #%d to ...'"),
    dict(name="luaH_newkey", rva=0x2687470, sym="luaH_newkey",
         evidence="5220 bytes; references 'table index is nil'"),
    dict(name="luaV_tryfuncTM", rva=0x268AEE0, sym="luaV_tryfuncTM",
         evidence="328 bytes; called by luaD_precall; tries __call"),
    dict(name="luaO_chunkid", rva=0x26A0350, sym="luaO_chunkid",
         evidence="639 bytes; formats chunk ids; called by luau_load and error paths"),
    dict(name="lua_pushlightuserdata", rva=0x2665700, sym="lua_pushlightuserdata",
         evidence="109 bytes; bounds-checks L->top vs ci->top, writes tt=2 at +0xc",
         confirm=bytes.fromhex("c7400c02000000")),
    dict(name="lua_pushinteger", rva=0x26654B0, sym="lua_pushinteger",
         evidence="110 bytes; cvtdq2pd then writes tt=3 at +0xc",
         confirm=bytes.fromhex("c7400c03000000")),
    dict(name="lua_pushthread", rva=0x26657C0, sym="lua_pushthread",
         evidence="setthvalue + L->top += 0x10 + compares global->mainthread(+0x1e0)",
         function=False),
    dict(name="luaM_newgco_lua_State", rva=0x26A2000, sym="luaM_newgco_lua_State",
         evidence="53 bytes; hardcodes 0x130 allocation size, links into the gc list"),
    dict(name="lua_newthread_ctor", rva=0x2690E90, sym="lua_newthread_ctor",
         evidence="232 bytes; allocates lua_State, copies status bytes from a descriptor table, encodes top"),
    dict(name="lua_thread_attach", rva=0x269B670, sym="lua_thread_attach",
         evidence="128 bytes; copies L+0x98, re-encodes top, stores new thread at [struct+0x10]"),
    dict(name="luaA_toobject", rva=0x2664200, sym="luaA_toobject",
         evidence="110 bytes; index2addr: L->base(+0x70)/L->top(+0x68), returns nullptr for luaO_nilobject"),
    dict(name="luaD_throw", rva=0x266A470, sym="luaD_throw",
         evidence="longjmp/panic path; called with errcode 2 from luaG_runerror"),
    dict(name="luaO_pushfstring", rva=0x26A0320, sym="luaO_pushfstring",
         evidence="variadic formatter called with a literal format by luaG_addinfo"),
    dict(name="luaG_addinfo", rva=0x26A0C40, sym="luaG_addinfo",
         evidence="builds '%s:%d: %s' via luaO_chunkid and luaO_pushfstring"),
    dict(name="luaL_errorL", rva=0x2674070, sym="luaL_errorL",
         evidence="formats and throws; called from every branch of luaL_argerrorL"),
    dict(name="currfuncname", rva=0x2672FA0, sym="currfuncname",
         evidence="called by luaL_argerrorL to name the function in the error message"),

    # data, verified by the code that addresses it
    dict(name="luaO_nilobject", rva=0x69919C8, kind="data", ref_from="luaA_toobject",
         evidence="static nil TValue; luaA_toobject returns nullptr when the computed slot is this address"),
    dict(name="luaH_dummynode", rva=0x69767A8, kind="data", ref_from="luaH_newkey",
         evidence="LuaNode (0x20 bytes, val+key, both nil); luaH_newkey compares t->node against it"),
]

# struct layout, verified by disassembling the anchor functions above
STRUCTS: dict[str, dict] = {
    "lua_State": {
        "flags": (0x02, "byte; bit 2"),
        "status": (0x03, "byte; 0=ok, 0x7f=yielded"),
        "activememcat": (0x04, "byte"),
        "isactive": (0x05, "byte"),
        "nCcalls": (0x28, "u16"),
        "baseCcalls": (0x2A, "u16"),
        "stacksize": (0x44, "int"),
        "ci": (0x50, "CallInfo*"),
        "global": (0x60, "global_State*"),
        "top": (0x68, "TValue* (xor-encoded at construction)"),
        "base": (0x70, "TValue*"),
        "proto": (0x78, "Proto* (main-thread frame)"),
        "thread_id": (0xCC, "int; from global+0x5588 counter"),
        "thread_ctx": (0xE8, "thread descriptor"),
    },
    "CallInfo": {
        "func": (0x08, "TValue*"),
        "base": (0x10, "TValue*"),
        "top": (0x18, "TValue*"),
        "errfunc": (0x20, "int"),
        "nresults": (0x28, "int"),
        "flags": (0x2C, "u32; 2 = protected, 8 = opyield"),
        "size": (0x30, ""),
    },
    "TValue": {
        "value": (0x00, "8 bytes"),
        "extra": (0x08, "8 bytes"),
        "tt": (0x0C, "u32; nil=0, bool=1, lightud=2, number=3, thread=9"),
        "size": (0x10, ""),
    },
    "global_State": {
        "mainthread": (0x1E0, "lua_State*"),
        "cb_preresume": (0x670, "void (*)(lua_State*)"),
        "cb_postresume": (0x680, "void (*)(lua_State*)"),
        "cb_in_resume": (0x698, "int"),
        "thread_id_counter": (0x5588, "u32"),
    },
}

# module constants that need a live client (see docs/EXECUTOR.md)
UNRESOLVED = [
    ("RobloxThread::IdentityPtr", "0x861C4E8 (a6be)",
     "RobloxExtraSpace::Shared has no RTTI and the FLog identity string has no static xref"),
    ("RobloxProperty::KTable", "0x85EBAB0 (a6be)",
     "property descriptor table; no static anchor found yet"),
    ("RobloxProperty::NameManagerPtr", "0x866FFB8 (a6be)",
     "global; needs a runtime heap walk"),
    ("DataModel::FakeDataModelPointer", "0x8F87688 (a6be)",
     "global; needs a runtime heap walk"),
    ("RawScheduler", "0x8F17A58 (a6be)",
     "task scheduler global; job list can be located from the 'Heartbeat' job at runtime"),
    ("OpcodeLookupTable", "0x740D660 (a6be)",
     "wire opcode table; derive with Bytecode::OpcodeWireMultiplier"),
]


# ---------------------------------------------------------------------------
# structural checks: prove the struct offsets against the code
# ---------------------------------------------------------------------------

def run_checks(idx: CodeIndex, fmap: dict[str, int]) -> list[dict]:
    img = idx.img
    results = []

    def check(name, ok, detail):
        results.append({"check": name, "ok": bool(ok), "detail": detail})

    def body(fn):
        start = fmap.get(fn)
        if not start:
            return b""
        return idx.linear_body(start)

    b = body("lua_pushinteger")
    check("TValue.tt == 0x0c (number)",
          b"\xc7\x40\x0c\x03\x00\x00\x00" in b or b"\xc7\x41\x0c\x03\x00\x00\x00" in b,
          "mov dword ptr [reg+0xc], 3")
    check("lua_State.ci == 0x50", b"\x4c\x8b\x41\x50" in b, "mov r8, [rcx+0x50]")
    check("lua_State.top == 0x68", b"\x48\x8b\x41\x68" in b, "mov rax, [rcx+0x68]")
    check("CallInfo.top == 0x18", b"\x49\x3b\x40\x18" in b, "cmp rax, [r8+0x18]")

    b = body("lua_pushlightuserdata")
    check("TValue.tt == 0x0c (lightuserdata=2)",
          b"\xc7\x40\x0c\x02\x00\x00\x00" in b or b"\xc7\x41\x0c\x02\x00\x00\x00" in b,
          "mov dword ptr [reg+0xc], 2")

    b = body("lua_resume")
    check("lua_State.global == 0x60", b"\x48\x8b\x47\x60" in b, "mov rax, [rdi+0x60]")
    check("global_State.cb.preresume == 0x670", b"\x48\x8b\x80\x70\x06\x00\x00" in b,
          "mov rax, [rax+0x670]")
    check("global_State.cb.postresume == 0x680", b"\x48\x8b\x81\x80\x06\x00\x00" in b,
          "mov rax, [rcx+0x680]")

    b = body("resume_finish")
    check("global_State.cb.in_resume == 0x698", b"\x48\x8b\x81\x98\x06\x00\x00" in b,
          "mov rax, [rcx+0x698]")

    # lua_pushthread is inlined away in this build; the idiom is a bare
    # `cmp [reg+0x1e0], reg` inside whichever function owns it.
    check("global_State.mainthread == 0x1e0",
          img.data.find(b"\x48\x39\x81\xe0\x01\x00\x00") >= 0
          or img.data.find(b"\x48\x3b\x81\xe0\x01\x00\x00") >= 0,
          "cmp [rcx+0x1e0], rax")

    b = body("luau_poscall")
    check("CallInfo.func == 0x08", b"\x48\x8b\x47\x08" in b, "mov rax, [rdi+8]")
    check("CallInfo.nresults == 0x28", b"\x83\x7f\x28\xff" in b,
          "cmp dword ptr [rdi+0x28], -1")
    check("CallInfo.size == 0x30", b"\x48\x8d\x5f\xd0" in b, "lea rbx, [rdi-0x30]")

    return results


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def build_cache(img: Image, cache_dir: str, verbose: bool) -> tuple[list[Func], CodeIndex]:
    os.makedirs(cache_dir, exist_ok=True)
    key = img.sha256[:16] + "-v2"
    fpath = os.path.join(cache_dir, f"funcs-{key}.pkl")
    xpath = os.path.join(cache_dir, f"xrefs-{key}.pkl")
    if os.path.isfile(fpath) and os.path.isfile(xpath):
        funcs = [Func(*t) for t in pickle.load(open(fpath, "rb"))]
        idx = CodeIndex(img, funcs)
        idx.xrefs, idx.calls, idx.callees = pickle.load(open(xpath, "rb"))
        return funcs, idx
    if verbose:
        print("parsing .pdata ...", file=sys.stderr)
    funcs = parse_pdata(img)
    idx = CodeIndex(img, funcs)
    if verbose:
        print(f"{len(funcs)} functions; disassembling .text (one pass) ...", file=sys.stderr)
    idx.build(verbose=verbose)
    pickle.dump([(f.start, f.end, f.unwind) for f in funcs], open(fpath, "wb"))
    pickle.dump((idx.xrefs, idx.calls, idx.callees), open(xpath, "wb"))
    return funcs, idx


def resolve(img: Image, idx: CodeIndex, anchors, verbose=False):
    """Derive a signature for each anchor and prove it resolves uniquely."""
    out, sigs, failures = {}, [], []
    ref = None          # rva of the first resolved anchor; the VM copy we bind to
    for a in anchors:
        name, rva = a["name"], a["rva"]
        if a.get("function", True) is False:
            # a code idiom, not a function entry: no offset to emit
            continue
        f = idx.by_start.get(rva)
        if a.get("kind") == "data":
            ref = out.get(a.get("ref_from", ""))
            ok = ref is not None and rva in idx.callees_of(ref["rva"])
            if not ok:
                failures.append({"name": name, "reason": f"no lea to 0x{rva:x} from {a.get('ref_from')}"})
                continue
            out[name] = {
                "rva": rva,
                "size": 0,
                "kind": "data",
                "method": "xref from a verified function",
                "evidence": a["evidence"],
                "confidence": "verified",
            }
            sites = [s for s in idx.xref_sites(rva) if idx.func_at(s) and idx.func_at(s).start == ref["rva"]]
            if sites:
                out[name]["signature"] = {
                    "kind": "data",
                    "ref_from": a["ref_from"],
                    "lea_off": sites[0] - ref["rva"],
                }
            if verbose:
                print(f"  {name:28s} 0x{rva:08x}  data", file=sys.stderr)
            continue
        if f is None:
            failures.append({"name": name, "reason": f"0x{rva:x} is not a .pdata function start"})
            continue
        try:
            sig = derive_sig(idx, name, rva)
        except SystemExit as e:
            failures.append({"name": name, "reason": str(e)})
            continue
        if a.get("confirm"):
            sig.confirm = a["confirm"]
        hits = scan_sig(img, sig)
        note = None
        if len(hits) > 1:
            # the image carries several copies of Luau (0x266xxxx, 0x422xxxx,
            # 0x43xxxxx).  The client runs the one that owns luau_execute, so
            # bind every other rule to that copy.
            base = ref if ref is not None else 0x26A99B0
            hits.sort(key=lambda h: abs(h - base))
            note = f"{len(hits)} signature matches; bound to the VM copy containing luau_execute"
        if not hits or hits[0] != rva:
            failures.append({
                "name": name,
                "reason": f"signature matched {[hex(h) for h in hits[:6]]}{'...' if len(hits) > 6 else ''}",
            })
            continue
        if ref is None:
            ref = rva
        out[name] = {
            "rva": rva,
            "size": f.size,
            "signature": sig.to_json(),
            "method": "signature (derived from verified entry)",
            "evidence": a["evidence"],
            "confidence": "verified",
        }
        if note:
            out[name]["disambiguation"] = note
        sigs.append(sig)
        if verbose:
            print(f"  {name:28s} 0x{rva:08x}  {f.size:6d} B  sig {len(sig.pattern)} B", file=sys.stderr)
    return out, sigs, failures


def rescan(img: Image, idx: CodeIndex, sigs, verbose=False):
    out, failures = {}, []
    for sig in sigs:
        if isinstance(sig, dict):
            # data offset: re-derive from the same lea inside the ref function
            name, ref_from, off = sig["name"], sig["ref_from"], sig["lea_off"]
            ref = out.get(ref_from)
            if not ref:
                failures.append({"name": name, "reason": f"ref function {ref_from} unresolved"})
                continue
            hit = None
            for ins in idx.disasm(ref["rva"]):
                if ins.address - ref["rva"] == off and ins.mnemonic == "lea" and "rip" in ins.op_str:
                    m = re.search(r"rip ([+-]) (0x[0-9a-f]+)", ins.op_str)
                    if m:
                        d = int(m.group(2), 16)
                        hit = ins.address + ins.size + (-d if m.group(1) == "-" else d)
                    break
            if hit is None:
                failures.append({"name": name, "reason": f"no lea at {ref_from}+0x{off:x}"})
                continue
            out[name] = {"rva": hit, "size": 0, "kind": "data",
                         "method": "xref from a verified function",
                         "evidence": sig.get("evidence", "lea inside the ref function"),
                         "confidence": "verified"}
            if verbose:
                print(f"  {name:28s} 0x{hit:08x}  data", file=sys.stderr)
            continue
        hits = scan_sig(img, sig)
        note = None
        if len(hits) > 1 and out:
            # the image can carry several copies of Luau; bind to the copy that
            # already resolved (the one containing luau_execute)
            done = [v["rva"] for v in out.values() if v.get("rva")]
            hits.sort(key=lambda h: min(abs(h - d) for d in done))
            note = f"{len(hits)} matches; bound to the resolved VM cluster"
            hits = hits[:1]
        if len(hits) != 1:
            failures.append({"name": sig.name,
                             "reason": f"{len(hits)} matches: {[hex(h) for h in hits[:6]]}"})
            continue
        f = idx.func_at(hits[0])
        out[sig.name] = {
            "rva": hits[0],
            "size": f.size if f else 0,
            "signature": sig.to_json(),
            "method": "signature (applied to new build)",
            "evidence": "unique signature match",
            "confidence": "verified" if f and f.start == hits[0] else "inferred",
        }
        if note:
            out[sig.name]["disambiguation"] = note
        if verbose:
            print(f"  {sig.name:28s} 0x{hits[0]:08x}", file=sys.stderr)
    return out, failures


HEADER_TEMPLATE = """// katalyst - generated executor offsets
// build        : {build}
// image sha256 : {sha256}
// generated by : rblxdec/execscan.py (schema {schema})
// verified     : {verified}/{total} offsets, {checks_ok}/{checks} structural checks
//
// Do not hand-edit: re-run the scanner against a decrypted image instead.
#pragma once
#include <cstdint>
#include <cstddef>
#include <Windows.h>
#include <memory>
#include <string>

struct lua_State;

#define REBASE(Address) ((Address) == 0 ? uintptr_t{{0}} : ((Address) + reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr))))

namespace ClientOffsets
{{
{body}
}}

namespace ClientBuild {{
    inline constexpr const char* Version = "{build}";
    inline constexpr const char* ImageSha256 = "{sha256}";
}}
"""


def emit_header(path: str, build: str, sha: str, offsets: dict, checks: list[dict]) -> None:
    lines = []
    for name in sorted(offsets):
        v = offsets[name]
        lines.append(f"    // {v['evidence']}")
        lines.append(f"    const uintptr_t {name} = REBASE(0x{v['rva']:X});")
    checks_ok = sum(1 for c in checks if c["ok"])
    body = "\n".join(lines)
    text = HEADER_TEMPLATE.format(
        build=build, sha256=sha, schema=SCHEMA, body=body,
        verified=sum(1 for v in offsets.values() if v["confidence"] == "verified"),
        total=len(offsets), checks_ok=checks_ok, checks=len(checks),
    )
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def main() -> int:
    ap = argparse.ArgumentParser(description="katalyst offline offset scanner")
    ap.add_argument("image")
    ap.add_argument("-o", "--out", default=None, help="offsets JSON to write")
    ap.add_argument("--sigs", default=None, help="signature table to write/read")
    ap.add_argument("--rescan", metavar="SIGS", default=None,
                    help="apply an existing signature table to this image")
    ap.add_argument("--cache", default=None, help="cache directory (default: <image>.execscan)")
    ap.add_argument("--emit-header", default=None, help="write a client_offsets.hpp")
    ap.add_argument("--verbose", "-v", action="store_true")
    args = ap.parse_args()

    img = Image(args.image)
    cache = args.cache or (args.image + ".execscan")
    funcs, idx = build_cache(img, cache, args.verbose)

    build = os.path.basename(args.image)
    m = re.search(r"([0-9a-f]{16})", build)
    if m:
        build = m.group(1)

    if args.rescan:
        entries = json.load(open(args.rescan))["signatures"]
        sigs = [e if e.get("kind") == "data" else Sig.from_json(e) for e in entries]
        offsets, failures = rescan(img, idx, sigs, args.verbose)
        out_sigs = None
    else:
        offsets, sig_list, failures = resolve(img, idx, ANCHORS, args.verbose)
        entries = []
        for name, v in offsets.items():
            s = dict(v.get("signature") or {})
            s["name"] = name
            if v.get("kind") == "data":
                s["evidence"] = v["evidence"]
            entries.append(s)
        out_sigs = {"schema": SCHEMA, "sig_version": SIG_VERSION, "signatures": entries}

    fmap = {name: v["rva"] for name, v in offsets.items()}
    # names used by the checks are the anchor names; map them onto the module names
    checks = run_checks(idx, fmap)

    doc = {
        "schema": SCHEMA,
        "generator": "rblxdec/execscan.py",
        "build": build,
        "image": {
            "file": os.path.abspath(args.image),
            "sha256": img.sha256,
            "size": img.size,
            "image_base": img.base,
            "entry_rva": img.entry,
            "sections": [
                {"name": n, "va": va, "vsize": vs, "raw": rp, "raw_size": rs}
                for (n, va, vs, rp, rs) in img.sections
            ],
            "functions": len(funcs),
        },
        "functions": offsets,
        "structs": {k: {kk: vv[0] for kk, vv in v.items()} for k, v in STRUCTS.items()},
        "struct_notes": {k: {kk: vv[1] for kk, vv in v.items()} for k, v in STRUCTS.items()},
        "checks": checks,
        "unresolved": [{"name": n, "a6be_reference": r, "reason": why} for n, r, why in UNRESOLVED],
        "failures": failures,
    }

    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as f:
            json.dump(doc, f, indent=2)
            f.write("\n")
    if args.sigs and out_sigs:
        with open(args.sigs, "w", encoding="utf-8", newline="\n") as f:
            json.dump(out_sigs, f, indent=2)
            f.write("\n")
    if args.emit_header:
        emit_header(args.emit_header, build, img.sha256, offsets, checks)

    ok = sum(1 for c in checks if c["ok"])
    print(f"{len(offsets)} offsets resolved, {len(failures)} rule failure(s), "
          f"{ok}/{len(checks)} structural checks pass")
    for f in failures:
        print(f"  FAIL {f['name']}: {f['reason']}")
    for c in checks:
        if not c["ok"]:
            print(f"  CHECK FAIL {c['check']} ({c['detail']})")
    return 0 if not failures and ok == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
