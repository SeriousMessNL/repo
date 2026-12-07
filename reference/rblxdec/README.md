# rblxdec — Roblox / Hyperion artifact decoder

Decodes the two IDA databases that ship with this project into runnable
byte images, and documents how Roblox's Hyperion (Byfron) protection works.

```
rblxdec/
├─ rblxdec.py                 # the decoder (IDA2 → image / PE)
├─ decryptblox/
│  └─ emu_decrypt.py          # version-locked emulation decryptor (port)
├─ offsets/
│  ├─ 4ea8e85481e34f46.json   # decoded build: client exe + Hyperion module
│  └─ a6be0dc9d0dd480e.json   # protected on-disk build (DecryptBlox layout)
├─ docs/
│  ├─ RESEARCH.md             # how the protection works + offsets
│  ├─ FORMAT.md               # IDA2 / ID1 format notes
│  └─ ARTIFACTS.md            # inputs, outputs, hashes
└─ out/                       # generated (see below)
```

## Quick start

```powershell
python rblxdec.py "C:\Users\vyl\Downloads\Hyperion.pss.bin.i64" -o out --sections
python rblxdec.py "C:\Users\vyl\Downloads\RobloxPlayerBeta_4ea8e85481e34f46_decrypted.exe.i64" `
    -o out --repack --sections
```

Requirements: Python 3.10+, `zstandard` (and `pefile` for the emulator).
No IDA installation is needed.

### Outputs

| File | What |
| --- | --- |
| `out/Hyperion.pss.image.bin` | raw Hyperion module image (`4ea8…`) |
| `out/Hyperion.pss.sections/` | `.byfron`, `.rdata`, `.fptable`, `.data` dumps |
| `out/RobloxPlayerBeta_…_decrypted.image.bin` | client laid out at its RVAs |
| `out/RobloxPlayerBeta_…_decrypted.exe` | client repacked as a PE file |
| `out/…_decrypted.sections/` | one file per PE section |
| `out/*.json` | container / segment / section metadata |

The reconstructed client is a complete, valid PE: entry point `0x5FCC090`,
`.text` disassembles to normal x86-64, and the import directory resolves
(`RobloxPlayerBeta.dll!run`, `ADVAPI32`, `COMCTL32`, …). `.rsrc` and
`.reloc` were not stored in the database and are zero-filled — see
`docs/RESEARCH.md` §7.

## Options

```
python rblxdec.py INPUT [-o OUTDIR] [--list] [--no-image] [--repack]
                        [--sections] [-q]
```

* `--list` — print metadata JSON only, write nothing.
* `--repack` — write a compacted PE (sections at file-aligned raw offsets)
  instead of the raw RVA image.
* `--sections` — dump every PE section, or every named segment for a
  non-PE image (the Hyperion PSS).

## The short version of the protection

Roblox encrypts **code**, not data. In the protected client `.text` and
`.pdata` are entropy-8.0 ciphertext while `.rdata`/`.rsrc`/`.reloc` are
plaintext. The decryptor is not in the client: the client's `.byfron`
section names `RobloxPlayerBeta.dll`, and that DLL's `.byfron` section is the
Hyperion engine. Pages are decrypted lazily, on demand. The engine's
`.fptable` and `.data` are empty on disk and filled at runtime, so static
decryption needs a runtime snapshot. Full write-up in `docs/RESEARCH.md`.

## Emulation component

`decryptblox/emu_decrypt.py` ports the public emulation technique for the
`a6be…` build. It is version-locked and needs a matching runtime image of
the DLL (`--clean`) to actually decrypt; the on-disk DLL is not enough.
Use `rblxdec.py` for anything already captured in a database.
