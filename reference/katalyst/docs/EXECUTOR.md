# katalyst — executor offsets

This tree is the `katalyst` executor module. It builds two ways:

| Target | Flag | Offset set | Status |
| --- | --- | --- | --- |
| `a6be0dc9d0dd480e` (0.749.0.7491426) | `/p:KatalystTargetA6be=1` | the offset dump shipped with the module | fully populated, unmodified |
| `4ea8e85481e34f46` | default (`KatalystTargetA6be=0`) | re-derived from the decrypted 4ea8 image | Luau layer verified, engine globals unresolved |

`Module/RBX/client_offsets.hpp` is generated. Do not hand-edit it; see
[Regenerating](#regenerating-the-header).

---

## 1. Why the offsets are split

The module ships offsets for `a6be…`. `4ea8…` is a different build of the same
client: section layout differs, the Luau VM is LTO/LTCG-compiled, and
`lua_State` is reordered. Nothing in the `a6be…` dump can be reused on `4ea8…`
without re-derivation, so the header is generated per build.

Two classes of offset exist in the module:

1. **Luau VM offsets** — code addresses and two data addresses inside the Luau
   runtime. These are recoverable statically from the decrypted image: every
   entry below was resolved by signature, checked against the `.pdata`
   `RUNTIME_FUNCTION` table, and asserted against the struct layout its own
   disassembly implies.
2. **Engine globals** — `RawScheduler`, `IdentityPtr`, `FakeDataModelPointer`,
   `KTable`, `OpcodeLookupTable`. These are **values stored in engine memory**
   (pointers written at `DataModel` construction, scheduler startup, identity
   push, etc.). They are not present in the static image and cannot be
   confirmed without a live process or heap dump. On the `4ea8` target the
   header emits them as `0`, and `REBASE(0)` stays `0`, so the module fails
   closed instead of jumping to a stale address.

The generated header records which class it is:

```cpp
namespace ClientBuild {
    inline constexpr bool TargetIsA6be          = (KATALYST_TARGET_A6BE != 0);
    inline constexpr bool LuauOffsetsFromImage   = !TargetIsA6be;
    inline constexpr bool EngineOffsetsResolved  = TargetIsA6be;
}
```

`Module/entry.cpp` logs those three values at load.

---

## 2. Verified 4ea8 offsets

Image SHA-256 `7a0e25ae4dac783a1f062c415d2ba5048275b6e301061c44d941ed604b0af3ae`,
base `0x140000000`, `.text` at RVA `0x1000` (size `0x66167DC`), 277,330
`RUNTIME_FUNCTION` entries. RVAs are image-relative; add the module base at
runtime.

### 2.1 Interpreter / call paths

| Symbol | RVA | Evidence |
| --- | --- | --- |
| `luau_execute` | `0x026A99B0` | interpreter body, 52,080 B, references `"C stack overflow"` |
| `luau_execute_singlestep` | `0x026B6569` | second interpreter twin, 49,851 B, no direct caller (reached via pointer) |
| `luaD_call` | `0x0266A550` | 2,189 B; calls `luau_execute` and `luaD_precall` |
| `luaD_precall` | `0x0266D700` | 277 B; called by `luaD_call`, calls `luaV_tryfuncTM`, tests `L->status ∈ {0, 0x7F}` |
| `luaD_rawrunprotected` | `0x0266A440` | 35 B; indirect call through `.rdata` slot `0x661AD40` |
| `luaD_seterrorobj` | `0x0266ADE0` | reached from every resume error path, writes error `TValue` into `L->top` |
| `luaD_growstack` | `0x026642E0` | stack-grow helper called by every push with `edx=1` |
| `luaD_throw` | `0x0266A470` | longjmp/panic path; entered with `errcode=2` from `luaG_runerror` |
| `lua_resume` | `0x0266FF70` | reads `L->global(+0x60)->cb.preresume(+0x670)`, runs `resume` under `rawrunprotected`, then `cb.postresume(+0x680)` |
| `resume` | `0x0266D820` | callback passed to `rawrunprotected`; references `"cannot resume dead coroutine"` |
| `resume_finish` | `0x0266FE80` | called by `lua_resume` after `rawrunprotected`; reads `global+0x698` |
| `resume_handle` | `0x0266EEA0` | error handler supplied to `rawrunprotected` from `resume_finish` |
| `callerrfunc` | `0x0266E2D0` | runs the error function from `CallInfo->errfunc(+0x20)` |
| `luau_poscall` | `0x026A9830` | 148 B; `ci->func(+8)/base(+0x10)/top(+0x18)/nresults(+0x28)`, `cmp nresults,-1` |
| `luau_pospcallsuccess` | `0x026A98D0` | 213 B; `(nresults>0)?nresults-1:nresults`; boolean `TValue`; `ci->errfunc(+0x20)` |

### 2.2 Loader

| Symbol | RVA | Evidence |
| --- | --- | --- |
| `luau_load` | `0x02691BD0` | 23,208 B; reads reader struct `[rdx+0x40]/[rdx+0x48]`; calls `luaO_chunkid` |
| `luaO_chunkid` | `0x026A0350` | 639 B; formats chunk ids; called by `luau_load` and error paths |

### 2.3 Value / object helpers

| Symbol | RVA | Evidence |
| --- | --- | --- |
| `lua_pushlightuserdata` | `0x02665700` | 109 B; bounds-checks `L->top` against `ci->top`, writes `tt=2` at `+0xC` |
| `lua_pushinteger` | `0x026654B0` | 110 B; `cvtdq2pd` then writes `tt=3` at `+0xC` |
| `luaA_toobject` | `0x02664200` | 110 B; `index2addr` using `L->base(+0x70)` / `L->top(+0x68)`; returns `nullptr` for `luaO_nilobject` |
| `luaV_tryfuncTM` | `0x0268AEE0` | 328 B; called by `luaD_precall`, tries `__call` |
| `luaH_newkey` | `0x02687470` | 5,220 B; references `"table index is nil"`; compares `t->node` against `luaH_dummynode` |
| `luaM_newgco_lua_State` | `0x026A2000` | 53 B; hardcodes `0x130` allocation size, links into the GC list |
| `lua_newthread_ctor` | `0x02690E90` | 232 B; allocates `lua_State`, copies status bytes from a descriptor table, encodes `top` |
| `lua_thread_attach` | `0x0269B670` | 128 B; copies `L+0x98`, re-encodes `top`, stores new thread at `[struct+0x10]` |

### 2.4 Error reporting

| Symbol | RVA | Evidence |
| --- | --- | --- |
| `luaG_runerror` | `0x026A17A0` | 88 B; fixed-arity wrapper around `luaG_runerrorL` |
| `luaG_addinfo` | `0x026A0C40` | builds `"%s:%d: %s"` via `luaO_chunkid` + `luaO_pushfstring` |
| `luaO_pushfstring` | `0x026A0320` | variadic formatter called with a literal format by `luaG_addinfo` |
| `luaL_argerrorL` | `0x026730A0` | 236 B; references `"invalid argument #%d to …"` |
| `luaL_errorL` | `0x02674070` | formats and throws; called from every branch of `luaL_argerrorL` |
| `currfuncname` | `0x02672FA0` | called by `luaL_argerrorL` to name the function in the error text |

### 2.5 Data

| Symbol | RVA | Evidence |
| --- | --- | --- |
| `luaO_nilobject` | `0x069919C8` | static nil `TValue`; `luaA_toobject` returns `nullptr` when the computed slot is this address |
| `luaH_dummynode` | `0x069767A8` | `LuaNode` (0x20 B, `val`+`key` both nil); `luaH_newkey` compares `t->node` against it |

### 2.6 Structure offsets (from disassembly, 4ea8)

```text
lua_State      flags 2, status 3, activememcat 4, isactive 5, nCcalls 0x28,
               baseCcalls 0x2A, stacksize 0x44, ci 0x50, global 0x60,
               top 0x68, base 0x70, proto 0x78, thread_id 0xCC,
               thread_ctx 0xE8, allocation size 0x130
CallInfo       func 8, base 0x10, top 0x18, errfunc 0x20, nresults 0x28,
               flags 0x2C (2 = protected, 8 = opyield), size 0x30
TValue         value 0, extra 8, tt 0xC, size 0x10
               tt: nil 0, bool 1, lightud 2, number 3, thread 9
global_State   mainthread 0x1E0, cb.preresume 0x670, cb.postresume 0x680,
               cb.in_resume 0x698, thread_id_counter 0x5588
```

`L->top` is XOR-encoded at construction (`lua_newthread_ctor`) and re-encoded by
`lua_thread_attach`; the plain field offset is still `0x68`, but a user of the
field must account for the encoding, exactly as the module's own code does on
`a6be`.

### 2.7 Structural checks

`execscan.py` runs 13 assertions against the emitted addresses, e.g.
`mov dword ptr [reg+0xc], 3` inside the integer-push body, `mov r8, [rcx+0x50]`
inside `luaD_precall`, `mov rax, [rax+0x670]` inside `lua_resume`,
`cmp [rcx+0x1e0], rax` inside the GC code, `cmp dword ptr [rdi+0x28], -1`
inside `luau_poscall`. Current result: **13/13 pass, 0 rule failures**.

---

## 3. Unresolved engine offsets (4ea8)

Emitted as `0` in `client_offsets.hpp`, with a `// UNRESOLVED for 4ea8` line.

| Symbol | a6be value | Why it is unresolved |
| --- | --- | --- |
| `RobloxThread::IdentityPtr` | `0x861C4E8` | `RobloxExtraSpace::Shared` has no RTTI and the FLog identity string (`0x733A3F0` in 4ea8) has no static xref |
| `RobloxProperty::KTable` | `0x85EBAB0` | property descriptor table; no static anchor yet |
| `RobloxProperty::NameManagerPtr` | `0x866FFB8` | global pointer; written at runtime |
| `DataModel::FakeDataModelPointer` | `0x8F87688` | global pointer; written when `DataModel` is created |
| `RawScheduler` | `0x8F17A58` | task-scheduler global; the job list is reachable from the `"Heartbeat"` job at runtime |
| `OpcodeLookupTable` | `0x740D660` | wire opcode permutation; derive with `Bytecode::OpcodeWireMultiplier` from a live encoder |

Also unresolved by construction, because they are `a6be`-only addresses that
were not re-derived: `Print`, `AppdataInfo`, `SingleSurfaceApp`, `LuaVMLoad`,
`ScriptContextResume`, `GetScriptVMState`, `FireMouseClick`/`FireRightMouseClick`/
`FireMouseHover*`/`FireProximityPrompt`/`FireTouchInterest`, the `BasePart`,
`DataModel`, `Flags`, `Connection`, `CallbackChain` groups, and every other
`REBASE(0x…)` line in that namespace. The full count is 89 rebound pointers and
164 layout constants. All of them stay correct when built with
`/p:KatalystTargetA6be=1`.

Resolving any of them requires a live target of the same build: read the
pointer after the engine has written it (or walk from a statically-located
object such as the `Heartbeat` job), then add the value to the scanner's data
anchors so future builds can find it again.

One more a6be artifact sits outside the generated header:
`Module/RBX/fflags.hpp` holds 15,259 FFlag storage RVAs dumped for a6be. They
are not re-derived for 4ea8, so the FFlag Lua surface (`getfflag`/`setfflag`)
finds nothing on that build — its lookups are `VirtualQuery`/SEH-guarded and
report "not found" instead of writing to a6be addresses. `SyncClientLuauFlags`
reads seven flag bytes directly, so it is skipped unless
`ClientBuild::EngineOffsetsResolved` is true; on 4ea8 the vendored Luau VM
keeps its compiled defaults.

---

## 4. Toolchain

Requirements: Python 3.11+ (`pefile`, `capstone`; `zstandard` only for the
decryptor), the decrypted image, MSBuild with toolset `v145`.

```text
Module/RBX/client_offsets.hpp        generated per build, committed
Module/RBX/client_offsets_a6be.inc   verbatim a6be dump, generated
Module/RBX/client_offsets_a6be_source.hpp  the original hand-maintained header
offsets/executor_4ea8e85481e34f46.json     verified offsets + structs + checks
offsets/execscan_sigs.json                 signature table for --rescan
tools/execscan.py                          scanner / re-scan entry point
tools/emit_module_header.py                header generator
```

### 4.1 Deriving offsets from a decrypted image

```powershell
python tools/execscan.py <image.bin> `
    -o offsets/executor_<build>.json `
    --sigs offsets/execscan_sigs.json
```

The scanner does not pattern-match raw hand-written byte strings. For each
anchor it locates the function in the `.pdata` table, builds a byte signature
from the body with `rel32` operands on `call`/`jmp`/`jcc` wildcarded, trims
trailing wildcards, and requires at least 12 fixed bytes and a unique match in
the image. Result on the 4ea8 image:

```text
33 offsets resolved, 0 rule failure(s), 13/13 structural checks pass
```

Multiple Luau copies exist in the image (clusters around `0x266…`, `0x42…`,
`0x43…`, `0x5A…`). The scanner binds to the copy that contains `luau_execute`;
the JSON records that choice under `disambiguation`.

### 4.2 Re-scanning a new build

```powershell
python tools/execscan.py <new-image.bin> `
    --rescan offsets/execscan_sigs.json `
    -o offsets/executor_<newbuild>.json
```

`--rescan` reuses the emitted signature table instead of re-deriving it. On the
4ea8 image this reproduces all 33 entries byte-for-byte (`mismatch: none`),
which is the regression test for the signature table. A full re-derive on the
same image also reproduces the committed JSON exactly (functions, structs,
checks and unresolved list).

`execscan.py` also accepts `--emit-header`, which writes a header named after
its own scanner symbols. That is not the module header — use
`emit_module_header.py`, which maps scanner entries onto the module's
`ClientOffsets` names.

### 4.3 Regenerating the header

```powershell
python tools/emit_module_header.py `
    --source Module/RBX/client_offsets_a6be_source.hpp `
    --offsets offsets/executor_4ea8e85481e34f46.json `
    --out-dir Module/RBX
```

It walks the a6be header, substitutes every pointer whose module name maps to a
scanner entry, marks the rest unresolved, and regenerates
`client_offsets_a6be.inc` from the source so the a6be target stays exact.

Name mapping lives in `VERIFIED` at the top of `emit_module_header.py`. Add an
entry there when a new offset is verified.

---

## 5. Building

```powershell
# both targets, staged under dist/ (and the offset check runs afterwards)
powershell -ExecutionPolicy Bypass -File scripts/build.ps1

# or one target at a time
msbuild Module/Katalyst.sln /p:Configuration=Release /p:Platform=x64 /m /nologo /v:minimal
msbuild Module/Katalyst.sln /p:Configuration=Release /p:Platform=x64 /p:KatalystTargetA6be=1 /m /nologo /v:minimal
```

Output: `Module/x64/Release/Module.dll`, staged by `scripts/build.ps1` as:

| Path | Target | Size | SHA-256 |
| --- | --- | --- | --- |
| `dist/4ea8/Module.dll` | 4ea8, default | 4,767,232 B | `a2a9f4896bc83c5c8e9ac70518e3bf3cf9b39b003ade39adb22cac8a4a5a51b3` |
| `dist/a6be/Module.dll` | a6be | 4,983,808 B | `14667be9b2e02de9c05ec6b4b89f3415fe7475e59ccdb8ffc68616afe0bb22c1` |

`KatalystTargetA6be` is defined in `Katalyst.vcxproj` and defaults to `0`;
the two preprocessor definitions (`Release` and `Debug`) carry it into
`KATALYST_TARGET_A6BE`. Each DLL contains only its own `ClientBuild::Version`
string, so the pair is distinguishable after the fact.

---

## 6. Verification status

Checked, on this machine:

- Both targets compile and link through `scripts/build.ps1`:
  `dist/4ea8/Module.dll` (4,767,232 B) and `dist/a6be/Module.dll`
  (4,983,808 B), release x64, no errors (warnings: `C4018` in vendored
  Luau, `LNK4098` CRT defaultlib conflict — both present in the original
  module).
- `execscan.py` reproduces all 33 offsets from the signature table with no
  mismatch, and all 13 structural checks pass.
- Every RVA in §2 was read out of the decrypted image's `.pdata` table and
  cross-checked against the instruction pattern quoted in its evidence column.
- `scripts/check_offsets.py` reports `a6be: 103 offsets`, `4ea8: 14 verified,
  89 unresolved`, 0 problems.

Not checked:

- No live `4ea8` client was run, so no offset was validated against a running
  process, and the unresolved engine globals stay unresolved.
- `sUNC`/`debUNC` results for this build are unknown; the module's own claim
  (`100%`) refers to `a6be`.
- The module's runtime behaviour (hook installation, scheduler execution,
  identity) was not exercised.
