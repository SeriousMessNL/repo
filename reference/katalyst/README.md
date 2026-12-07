# katalyst

Roblox executor module (Luau environment + hooks + scheduler bridge), built as
a x64 DLL and injected into `RobloxPlayerBeta.exe`.

Two build targets share one tree:

| Target | Flag | Offsets |
| --- | --- | --- |
| `4ea8e85481e34f46` (default) | none | Luau VM layer re-derived from the decrypted 4ea8 image; engine globals emitted as `0` (fail closed) |
| `a6be0dc9d0dd480e` (0.749.0.7491426) | `/p:KatalystTargetA6be=1` | the module's original offset dump, unchanged |

The `a6be` target is the fully populated one; `katalyst` inherits its
`100% sUNC / 100% debUNC` behaviour from it. The `4ea8` target is the
re-derived build: its Luau offsets are verified, its engine globals are not
(see [`docs/EXECUTOR.md`](docs/EXECUTOR.md) §3).

## Build

Needs MSBuild with toolset `v145` (Visual Studio 2026 build tools).

```powershell
# both targets -> dist/4ea8/Module.dll, dist/a6be/Module.dll
powershell -ExecutionPolicy Bypass -File scripts/build.ps1

# or one target
msbuild Module/Katalyst.sln /p:Configuration=Release /p:Platform=x64 /m /nologo /v:minimal
msbuild Module/Katalyst.sln /p:Configuration=Release /p:Platform=x64 /p:KatalystTargetA6be=1 /m
```

## Offsets

`Module/RBX/client_offsets.hpp` is generated per build — do not hand-edit it.

```powershell
# derive + emit from a decrypted client image
python tools/execscan.py <image.bin> -o offsets/executor_<build>.json `
    --sigs offsets/execscan_sigs.json

# regression: re-apply the signature table to the same image
python tools/execscan.py <image.bin> --rescan offsets/execscan_sigs.json -o rescan.json

# regenerate the header from the verified JSON
python tools/emit_module_header.py --source Module/RBX/client_offsets_a6be_source.hpp `
    --offsets offsets/executor_4ea8e85481e34f46.json --out-dir Module/RBX

# sanity-check both offset sets
python scripts/check_offsets.py
```

Current 4ea8 state: `33 offsets resolved, 0 rule failures, 13/13 structural
checks`, re-scan reproduces all 33 with no mismatch. Verified values, struct
layout, the unresolved engine globals and the full workflow:
[`docs/EXECUTOR.md`](docs/EXECUTOR.md).

## Layout

```text
Module/            module sources, vendored Luau VM, project files
Module/RBX/        client offsets, hooks, execution, environment, scheduler
tools/             execscan.py (offline offset scanner), emit_module_header.py
offsets/           verified offset JSON + signature table
scripts/           build.ps1, offset sanity check, sUNC/debUNC helpers, script sender
docs/EXECUTOR.md   offset pipeline, evidence, build targets, status
```

## Credit

Based on [nildadevalt/module](https://github.com/nildadevalt/module).
