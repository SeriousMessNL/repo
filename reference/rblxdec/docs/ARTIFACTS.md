# Artifacts

## Inputs

| File | Size | SHA-256 |
| --- | --- | --- |
| `Hyperion.pss.bin.i64` | 32,137,744 | `f3875c33b4f2ef25209b4b936baaaa7b12844744f02d095d13fdc07fe110bad9` |
| `RobloxPlayerBeta_4ea8e85481e34f46_decrypted.exe.i64` | 405,250,341 | `53fa540fbf492d29b0d11c5db1fd1e495a58ba715ebb4c4965b376772560dcd2` |
| `version-a6be0dc9d0dd480e/RobloxPlayerBeta.exe` | 145,310,672 | `4011637bb0c8f167a263224ce1d2dc931f8b72fc325b7f57f29c1deef8db62b9` |
| `version-a6be0dc9d0dd480e/RobloxPlayerBeta.dll` | 18,377,200 | `ba90aff4a432b5ed8078f8863ca58e64d4bf32ed91c2d61b4679a8f208a2a579` |

The two `.i64` files are IDA 9.x (IDA2) databases. Their internal version
numbers are 910 (Hyperion) and 950 (client exe). Both are stored as a single
Zstd stream.

## Outputs produced by `rblxdec.py`

| File | Size | SHA-256 |
| --- | --- | --- |
| `out/Hyperion.pss.image.bin` | 18,485,249 | `c302ad7c874a3f93feb054fed96b4097796789e88948ed47baf8e031335df88e` |
| `out/RobloxPlayerBeta_4ea8e85481e34f46_decrypted.image.bin` | 156,024,832 | `7a0e25ae4dac783a1f062c415d2ba5048275b6e301061c44d941ed604b0af3ae` |
| `out/RobloxPlayerBeta_4ea8e85481e34f46_decrypted.exe` | 156,024,832 | `9da8742922994c8e1f6f94ad6930d6faf9f531b19ee38ce599a0a3f0f9817c06` |

* `Hyperion.pss.image.bin` — raw address-space image of the Hyperion module
  (build `4ea8…`), segment layout in `out/Hyperion.pss.json`.
* `…decrypted.image.bin` — the client laid out at its virtual addresses
  (image base `0x140000000`, `SizeOfImage` `0x94CC000`).
* `…decrypted.exe` — the same image repacked into a conventional PE file
  (sections at file-aligned raw offsets). `.rsrc` and `.reloc` are zero
  because those bytes were not stored in the database; see
  `docs/RESEARCH.md` §7.

## Reproduce

```powershell
python rblxdec.py "C:\Users\vyl\Downloads\Hyperion.pss.bin.i64" -o out --sections
python rblxdec.py "C:\Users\vyl\Downloads\RobloxPlayerBeta_4ea8e85481e34f46_decrypted.exe.i64" `
    -o out --repack --sections
```

The output is deterministic, so the hashes above should reproduce exactly.
