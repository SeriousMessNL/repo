# Roblox / Hyperion (Byfron) — Binary Protection and Offsets

This document records how the Roblox client protects its binaries, how the
Hyperion (Byfron) runtime works, and the concrete offsets observed in the
artifacts that ship with this project. Numbers were measured from the files
listed in `docs/ARTIFACTS.md`; anything taken from a public tool is marked as
such.

---

## 1. The two builds

Two different client builds appear in this work. They must not be mixed.

| Build | What it is | Where |
| --- | --- | --- |
| `4ea8e85481e34f46` | decrypted client exe + Hyperion module image, captured as IDA databases | the two `.i64` artifacts |
| `a6be0dc9d0dd480e` | protected client installed on disk | `%LOCALAPPDATA%\Roblox\Versions\version-a6be0dc9d0dd480e` |

The `.i64` databases are the decoded (already unpacked) form of build
`4ea8…`. The on-disk `a6be…` files are the protected form of a *different*
build. Offsets and section sizes therefore differ between them, and a
decryptor written for one build does not carry over to the other.

---

## 2. PE layout of the protected client

### 2.1 `RobloxPlayerBeta.exe` (protected, `a6be…`)

File size `0x8A943D0` (145,310,672 bytes), image base `0x140000000`,
`SizeOfImage` `0x94D4000`, `SizeOfHeaders` `0x600`.

| Section | VA | Virtual size | Raw size | Entropy | State |
| --- | --- | --- | --- | --- | --- |
| `.text` | `0x00001000` | `0x0657BA0C` | `0x0657BC00` | **8.0000** | encrypted |
| `.rodata` | `0x0657D000` | `0x000008F0` | `0x00000A00` | 4.31 | plaintext |
| `.rdata` | `0x0657E000` | `0x01CD1474` | `0x01CD1600` | 6.28 | plaintext |
| `.data` | `0x08250000` | `0x00D7D8B0` | `0x00343800` | 6.93 | mostly uninitialised |
| (unnamed) | `0x08FCE000` | `0x0030BB14` | `0x0030BC00` | **7.9999** | encrypted (`.pdata`) |
| `.didat` | `0x092DA000` | `0x00000178` | `0x00000200` | 3.08 | pointer table |
| `CPADinfo` | `0x092DB000` | `0x00000038` | `0x00000200` | 0.77 | CFG metadata |
| `_RDATA` | `0x092DC000` | `0x00000230` | `0x00000400` | 2.96 | pointer table |
| `ls` | `0x092DD000` | `0x00020DB8` | `0x00020E00` | 4.40 | loader table |
| `.xbld` | `0x092FE000` | `0x000001BD` | `0x00000200` | 5.00 | build strings |
| `.rsrc` | `0x092FF000` | `0x000B9CB8` | `0x000B9E00` | 3.57 | plaintext |
| `.reloc` | `0x093B9000` | `0x001187E8` | `0x00118800` | 5.47 | plaintext |
| `tempest` | `0x094D2000` | `0x00000014` | `0x00000200` | 1.12 | entry stub |
| `.byfron` | `0x094D3000` | `0x00000252` | `0x00000400` | 0.67 | module reference |

Key observations:

* **Only executable code is encrypted.** `.text` and the unnamed `.pdata`
  section sit at entropy 8.0; `.rdata`, `.data`, `.rsrc` and `.reloc` are
  ordinary plaintext. This is the core of the design: Hyperion protects
  *code*, not data.
* The unnamed section at `0x08FCE000` is the protected build's `.pdata`
  (exception unwind tables). In the decrypted build it appears as `.pdata`
  at `0x08FCF000`.
* `tempest` holds a 4-byte marker (`95 85 7D DD`) followed by `0xCC`
  padding. `AddressOfEntryPoint` is `0x94D2004`, i.e. the entry point lands
  in that `int3` padding — a deliberate trap. The real entry is installed by
  the Hyperion module at load time.
* `.byfron` in the exe is only 0x252 bytes and contains the ASCII string
  `RobloxPlayerBeta.dll`. It is the dependency record that tells the loader
  which module supplies the protection engine.
* `.didat` and `_RDATA` are arrays of image-relative pointers
  (e.g. `0x145F0D286` = base + `0x5F0D286`), used by the engine to locate
  code it must manage.
* `.xbld` carries the Xbox/GDK build string (`GRDK,June 2024 GRDK Update 2`,
  `GRDK,10.0.25398.4312`).

### 2.2 `RobloxPlayerBeta.dll` (Hyperion engine, `a6be…`)

File size `0x11869F0` (18,377,200 bytes), image base `0x180000000`,
`SizeOfImage` `0x11D0000`, entry point RVA `0x26EE20`.

| Section | VA | Virtual size | Raw size | Entropy | State |
| --- | --- | --- | --- | --- | --- |
| `.rdata` | `0x0010000` | `0x01E9954` | `0x01E9A00` | 5.86 | data |
| `.fptable` | `0x0200000` | `0x0000100` | `0x0000200` | 0.00 | **all zero on disk** |
| `.data` | `0x0210000` | `0x004105A` | `0x0041200` | 0.18 | **98.85 % zero on disk** |
| `.byfron` | `0x0260000` | `0x0F4AD76` | `0x0F4AE00` | 6.79 | engine code |
| `.rsrc` | `0x11B0000` | `0x0006FF8` | `0x0007000` | 7.99 | encrypted resources |
| `.reloc` | `0x11C0000` | `0x0006EC0` | `0x0007000` | 5.46 | relocations |

Key observations:

* `.byfron` is the Hyperion engine itself. Its page-entropy histogram is
  ~6.7 on average with no page at 8.0, so it is **plaintext code**, not an
  encrypted blob. It is the section that performs decryption of the client.
* `.fptable` and `.data` are **empty on disk** and are populated at runtime.
  `.fptable` is a table of function pointers into `.byfron`; `.data` holds
  the engine's global state. This is the single most important fact for
  anyone trying to emulate the engine: without a runtime snapshot of those
  two sections, the engine cannot run.
* The DLL entry point (`0x26EE20`) is inside `.byfron`.

---

## 3. How the encryption works

### 3.1 Selective, page-granular code encryption

Hyperion does not encrypt the whole file. It encrypts the *executable*
sections of the protected module (the client's `.text` and `.pdata`) and
leaves data sections readable. On disk the encrypted pages are uniformly
random (entropy 8.0); after decryption the same pages carry normal x86
(entropy ~6.5).

Decryption is page-granular and lazy: pages are decrypted on demand as they
are first executed, which is why a static dump of the process shows a mix of
plaintext and still-encrypted pages. The engine installs the protection when
the client is loaded, then services page faults, decrypts the faulting page,
re-protects it, and resumes.

### 3.2 The engine lives in a separate module

The client exe does not contain the decryptor. Its `.byfron` section names
`RobloxPlayerBeta.dll`, and the DLL's `.byfron` section is the engine code.
This split is why the client cannot be unpacked from the exe alone: the
decryption logic, keys and page tables are all in the DLL and its runtime
state.

### 3.3 Runtime state that is not on disk

Three things are absent from the static DLL and are created at runtime:

1. `.fptable` — function pointer table (all zero on disk).
2. `.data` — engine globals and key material (98.85 % zero on disk).
3. The per-page key/state that the engine derives during initialisation.

A correct decryptor therefore needs a *runtime image* of the DLL, not just
the file on disk. The `Hyperion.pss.bin` artifact is exactly such a runtime
image (see §4).

### 3.4 Section roles

| Section | Role |
| --- | --- |
| `.text` | client code (encrypted at rest) |
| `.pdata` | exception unwind data (encrypted at rest in the protected build) |
| `.didat` | array of image-relative pointers the engine manages |
| `CPADinfo` | Control-Flow Guard / CET metadata |
| `_RDATA` | read-only pointer array |
| `ls` | loader structures (module/import bookkeeping) |
| `.xbld` | Xbox/GDK build identification |
| `tempest` | entry trap marker |
| `.byfron` | engine reference (exe) / engine code (dll) |
| `.fptable` | runtime function pointer table (dll) |

---

## 4. The decoded artifacts (build `4ea8…`)

### 4.1 Decrypted client exe

Reconstructed from `RobloxPlayerBeta_4ea8e85481e34f46_decrypted.exe.i64`.
Image base `0x140000000`, `SizeOfImage` `0x94CC000`, entry point RVA
`0x5FCC090`, 15 sections:

| Section | VA | Virtual size | Entropy |
| --- | --- | --- | --- |
| `.text` | `0x00001000` | `0x066167DC` | 6.55 |
| `.rodata` | `0x06618000` | `0x000008F0` | 4.31 |
| `.rdata` | `0x06619000` | `0x01BFE60A` | 6.24 |
| `.data` | `0x08218000` | `0x00DB67C0` | 1.66 |
| `.pdata` | `0x08FCF000` | `0x0032C7D8` | 7.25 |
| `.didat` | `0x092FC000` | `0x00000178` | 1.19 |
| `CPADinfo` | `0x092FD000` | `0x00000038` | 0.77 |
| `_RDATA` | `0x092FE000` | `0x00000230` | 2.94 |
| `.xbld` | `0x092FF000` | `0x000001BD` | 5.00 |
| `.rsrc` | `0x09300000` | `0x000B9CB8` | — |
| `.reloc` | `0x093BA000` | `0x0010552C` | — |
| `tempest` | `0x094C0000` | `0x00000014` | 1.12 |
| `.byfron` | `0x094C1000` | `0x00000252` | 0.62 |
| `.idata` | `0x094C2000` | `0x0000639E` | 4.77 |
| `.pexlat` | `0x094C9000` | `0x00002427` | 4.06 |

The `.text` disassembles to ordinary x86-64 (e.g. at `0x140001000`:
`mov r8, rax; mov rcx, [rsp+0x20]; …`), the import directory parses, and
`RobloxPlayerBeta.dll!run` is the first import. `.rsrc` and `.reloc` were
**not stored** in the database and are zero-filled; see §7.

### 4.2 Hyperion module image

Reconstructed from `Hyperion.pss.bin.i64`. This is a runtime image of the
Hyperion module from build `4ea8…`, with named segments recovered from the
database's `$ segstrings` netnode:

| Segment | Start | End | Size | Entropy | Contents |
| --- | --- | --- | --- | --- | --- |
| `.byfron` | `0x00020000` | `0x00F5C600` | `0x00F3C600` | 6.74 | engine code |
| `.rdata` | `0x00F60000` | `0x01148401` | `0x001E8401` | 5.87 | data + import names |
| `.fptable` | `0x01150000` | `0x01150201` | `0x00000201` | 0.45 | populated pointer table |
| `.data` | `0x01160000` | `0x011A1001` | `0x00041001` | 1.85 | engine globals |

The `.rdata` segment contains the engine's import name tables —
`ntdll.dll`, `KERNEL32.dll`, `USER32.dll`, `VirtualProtect`,
`WaitForSingleObject`, `UnhandledExceptionFilter`, `WideCharToMultiByte`,
`WriteFile`, … — and the `.data` segment contains the build path
`G:\WEAO-LIVE-WindowsPlayer-version-4ea8e85481e34f46\RobloxPlayerBeta.exe`.
Unlike the on-disk DLL, `.fptable` here is populated, which confirms the
image is a runtime snapshot.

---

## 5. Offsets

### 5.1 On-disk build `a6be…` (matches the public DecryptBlox layout)

`offsets/a6be0dc9d0dd480e.json` holds the full table. The values that matter
for the engine:

| Name | RVA / offset | Meaning |
| --- | --- | --- |
| `Byfron` | `0x22B200` | file offset of the DLL `.byfron` raw data |
| `ByfronOffset` | `0x260000` | RVA of `.byfron` in the DLL image |
| `ByfronSize` | `0xF4AD76` | size of `.byfron` |
| `Data` | `0x210000` | RVA of `.data` |
| `DataEnd` | `0x260000` | end of `.data` |
| `Tail` | `0x11AA000` | tail region of the DLL image |
| `KuedHandler` | `0x5ED0C0` | page-decryption handler entry |
| `Start1` | `0x60A810` | start of the protected code range |
| `End1` | `0x60A8F8` | end of the protected code range |
| `SyscallCheck` | `0x6464FB` | syscall gate used by the handler |
| `RtlAlloc` | `0xB3845F` | `RtlAllocateHeap` thunk |
| `RtlAlloc2` | `0xB38465` | continuation after allocation |
| `Text` | `0x600` | file offset of the client `.text` raw data |
| `TextRva` | `0x1000` | RVA of `.text` |
| `TextSize` | `0x657BC00` | encrypted `.text` size |
| `TextEnd` | `0x657C000` | end of `.text` |
| `Size3` | `0x8000` | page batch size used by the decryptor |

All `KuedHandler`/`Start1`/`End1`/`SyscallCheck`/`RtlAlloc` offsets fall
inside `.byfron` (`0x260000 … 0x11AAD76`) and were confirmed against the
on-disk DLL.

### 5.2 Decoded build `4ea8…`

`offsets/4ea8e85481e34f46.json` holds the reconstructed client and module
tables. The client entry point is `0x5FCC090`, the module `.byfron` segment
is `0x20000 … 0xF5C600`, and the populated `.fptable` is at `0x1150000`.

### 5.3 Executor offsets for `4ea8…` (katalyst)

`execscan.py` turns the decrypted client image into the offset set the
`katalyst` module consumes. It works from the `.pdata` `RUNTIME_FUNCTION`
table rather than from IDA names (the database has no usable names — RTTI and
import thunks only), and for each anchor emits a byte signature over the
function body with `rel32` operands wildcarded.

Against the image in §4.1 (`sha256 7a0e25ae…`):

| | |
| --- | --- |
| functions resolved | 33 (31 code, 2 data) |
| rule failures | 0 |
| structural checks | 13/13 pass |
| re-scan of the emitted signature table | all 33 reproduce, no mismatch |

Key values (RVA, image base `0x140000000`): `luau_execute 0x26A99B0`,
`luau_load 0x2691BD0`, `luaD_call 0x266A550`, `luaD_precall 0x266D700`,
`luaD_rawrunprotected 0x266A440`, `lua_resume 0x266FF70`,
`luaD_throw 0x266A470`, `luaO_nilobject 0x69919C8`, `luaH_dummynode 0x69767A8`.
Struct layout recovered from disassembly: `lua_State` is `0x130` bytes with
reordered fields (`status 3`, `ci 0x50`, `global 0x60`, `top 0x68`, `base 0x70`,
`proto 0x78`, `thread_id 0xCC`, `thread_ctx 0xE8`), `CallInfo` `0x30` bytes,
`TValue` `0x10` bytes, `global_State.mainthread 0x1E0`,
`cb.preresume 0x670`, `cb.postresume 0x680`, `cb.in_resume 0x698`,
`thread_id_counter 0x5588`.

Engine-side globals are **not** in this table. `RawScheduler`,
`RobloxThread::IdentityPtr`, `RobloxProperty::KTable`/`NameManagerPtr`,
`DataModel::FakeDataModelPointer` and `OpcodeLookupTable` are values written
into engine memory at runtime; the static image holds no anchor for them.
The module emits them as `0` on the `4ea8` target so it fails closed, and the
generated header records that state in `ClientBuild::EngineOffsetsResolved`.

Full pipeline, per-offset evidence and the unresolved list:
`katalyst/docs/EXECUTOR.md`.

---

## 6. Decryption strategies

### 6.1 Static database extraction (works, used here)

When a decrypted image already exists in an IDA database, the bytes can be
recovered exactly by parsing the database, with no emulation:

1. Parse the IDA2 container and inflate the single Zstd stream.
2. Split it into `id0, id1, nam, id2, til, seg`.
3. Parse `id1` (`VaX` v3 or `VaN` v4) to get segment ranges.
4. Each original byte is stored as one `u32`; the low byte is the value and
   bit `0x100` (`FF_IVL`) marks a present byte.
5. Lay the bytes back out at their segment addresses.

This is what `rblxdec.py` does, and it is how both artifacts in this package
were decoded.

### 6.2 Emulation of the engine (version-locked)

The public approach (DecryptBlox and similar) is to run the engine's
page-decryption handler in an emulator:

1. Map the DLL at `0x180000000` and the client `.text` at the client base.
2. Build a minimal TEB/PEB/LDR, import stubs and a fake exception record.
3. Call `KuedHandler` with the faulting page address.
4. Read the decrypted page and repeat.

`decryptblox/emu_decrypt.py` is a port of that method. It is **version
locked**: it reproduces the `a6be…` layout above. It also requires a runtime
image of the DLL (populated `.fptable` and `.data`); without one the handler
follows a zeroed function pointer and exits through the anti-tamper path
without decrypting. The `Hyperion.pss.bin` image is such a snapshot, but it
belongs to `4ea8…`, so it cannot be paired with the `a6be…` client.

In short: static extraction decodes the provided artifacts completely;
emulation is only viable when a matching runtime dump of the same build is
available.

---

## 7. Limitations

* **`.rsrc` and `.reloc` are absent from the decrypted client database.**
  The ID1 byte store only covers RVA `0 … 0x600`, `0x1000 … 0x9300000` and
  `0x94C0000 … 0x94CC000`. The resource and relocation sections were not
  saved, so the reconstructed PE has them zero-filled. This does not affect
  code analysis or decompilation, but the file is not a byte-exact original
  and would not survive a rebase.
* **The `a6be…` client cannot be decrypted statically.** Its key material
  and page tables live in runtime state that is not present on disk, and the
  only available runtime snapshot (`Hyperion.pss.bin`) is from `4ea8…`.
* **Entropy is a heuristic.** The decryptor's success check in the public
  tool (`first 16 bytes changed`) is unreliable; validate a decrypted page
  by its entropy dropping from ~8.0 to ~6.5 and by it disassembling cleanly.
