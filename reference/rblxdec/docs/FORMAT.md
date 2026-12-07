# IDA2 / ID1 database format (as used by the artifacts)

These notes cover only the parts `rblxdec.py` needs. They were checked
against the reference reader in `Vector35/idb-rs` (`src/id1.rs`,
`src/nam.rs`) and against the two databases in this package.

## 1. Container (`IDA2`)

The file begins with an inline header followed by one compressed stream.

| Offset | Type | Field |
| --- | --- | --- |
| `0x00` | `char[4]` | magic, `IDA0` / `IDA1` / `IDA2` |
| `0x04` | `u16` | format version |
| `0x06` | `u64` | header size (`0x6D` here) |
| `0x0E` | `u64` | data start (`0xED` here) |
| `0x16` | `u32` | unknown |
| `0x1A` | `u32` | signature, `0xAABBCCDD` |
| `0x1E` | `u16` | IDA version (910 / 950) |
| `0x20` | `u8` | compression: `0` none, `1` zlib, `2` lzma, `3` zstd |
| `0x21` | `u64[6]` | uncompressed sizes of `id0, id1, nam, id2, til, seg` |
| `0x51` | `u64` | unknown |
| `0x59` | `u32` | unknown |
| `0x5D` | `byte[16]` | MD5 of the database |

The payload from `data_start` to EOF is a single compressed frame. For the
artifacts it is Zstd. Decompressing it yields the six sections concatenated
in the order above; `id2` is empty in both databases.

## 2. Byte store (`id1`)

`id1` is the only section that holds original bytes. It is a page store:
a `0x2000`-byte header page followed by data pages. Two header variants
appear:

### VaX (magic `VA*\0`, version 3) — Hyperion database

```
u32 magic        'VA*\0'
u32 version      3
u32 nsegments
u32 page_size    0x800
u32 npages
nsegments * { u64 start, u64 end }        # end exclusive, no flag bit
```

Segment data is stored sequentially after the header page, each segment as
`(end - start)` little-endian `u32` words.

### VaN (magic `VA*\0`, version 4) — client exe database

```
u32 magic        'VA*\0'
u32 version      4
u32 nsegments
u32 page_size    0x800
u32 npages
nsegments * { u64 start, u64 end, u64 offset }   # offset into id1
```

Here each segment's data is at an explicit byte `offset` inside `id1`.

### Byte encoding

Each original byte occupies one `u32`:

* bits `0..7` — the byte value;
* bit `0x100` (`FF_IVL`) — the byte is present/loaded.

Bytes without `FF_IVL` are holes and are left as zero. `rblxdec.py`
reconstructs the image by walking every segment and copying present bytes to
`image[address]`.

## 3. Segment names (`nam` + `id0`)

`nam` is just an index of name addresses; it does not contain the strings.
The actual segment names/classes live in the `id0` netnode `$ segstrings`.
For the Hyperion database that netnode contains:

```
.byfron  CODE
.rdata   DATA
.fptable
.data
.idata
XTRN
```

`rblxdec.py` locates the `\x07.byfron` token in `id0`, walks the following
run of length-prefixed ASCII tokens, drops class words (`CODE`, `DATA`,
`XTRN`, …) and attaches the remaining names to the segments in address
order.

## 4. Reference

* `https://github.com/Vector35/idb-rs` — `src/id1.rs`, `src/nam.rs`,
  `src/id0/*`.
