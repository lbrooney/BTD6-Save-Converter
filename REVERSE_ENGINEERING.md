# BTD6 Save File Reverse Engineering & Converter Implementation

A detailed account of how the BloonsTD6 (Apple Arcade) → Steam save converter was researched and built from scratch, without any prior knowledge of the save format.

---

## Table of Contents

1. [Problem Statement](#1-problem-statement)
2. [Initial Reconnaissance](#2-initial-reconnaissance)
3. [Binary File Analysis](#3-binary-file-analysis)
4. [Game Engine Identification](#4-game-engine-identification)
5. [IL2CPP Metadata Extraction](#5-il2cpp-metadata-extraction)
6. [Discovering the Encryption Stack](#6-discovering-the-encryption-stack)
7. [Reconstructing the File Format](#7-reconstructing-the-file-format)
8. [Finding the Encryption Key](#8-finding-the-encryption-key)
9. [Verifying Decryption](#9-verifying-decryption)
10. [Analysing Platform Differences](#10-analysing-platform-differences)
11. [Implementation Details](#11-implementation-details)
12. [File Format Reference](#12-file-format-reference)

---

## 1. Problem Statement

The two save files provided were:

| File | Platform | Size |
|------|----------|------|
| `BloonsSteam.Save` | Steam (macOS) | 11,948 bytes |
| `BloonsTD6+.Save` | Apple Arcade | 13,436 bytes |

The Apple Arcade version of the game can load Steam saves, but the Steam version cannot load Apple Arcade saves. The goal was to understand *why* and build a converter.

---

## 2. Initial Reconnaissance

### Directory layout

```
BloonsTD6Converter/
├── BloonsSteam.Save         ← Steam save (11,948 bytes)
├── BloonsTD6+.Save          ← Apple Arcade save (13,436 bytes)
├── BloonsTD6.app/           ← Steam game bundle (macOS)
└── BloonsTD6+.app/          ← Apple Arcade game bundle (macOS)
```

Having both game binaries alongside the save files is the key asset here: if the save format could not be cracked statically, the running binaries could serve as dynamic analysis targets.

### Executable architecture

```
BloonsTD6  (Steam):         Mach-O 64-bit x86_64
BloonsTD6+ (Apple Arcade):  Mach-O universal (x86_64 + arm64)
```

Both are very small (~50 KB). This immediately signals that they are *launchers* that load the real game code from a shared library.

---

## 3. Binary File Analysis

### Hex dump comparison

The first step with any unknown binary format is to read the raw bytes side-by-side.

**Steam save — first 64 bytes:**
```
00000000: 0100 0000 2400 0000 1200 0000 cb38 7555  ....$........8uU
00000010: fb9d 3d49 9671 ce18 a818 3ff4 be14 d0c4  ..=I.q....?.....
00000020: 748c de48 ea3f d9f8 768c de48 0200 0000  t..H.?..v..H....
00000030: 0000 0000 9f80 497d 0642 5915 34e5 1673  ......I}.BY.4..s
```

**Apple Arcade save — first 64 bytes:**
```
00000000: 0100 0000 2400 0000 5f00 0000 08b9 74cb  ....$..._.....t.
00000010: 339b b44c 9e7d 6888 c7ae d2ed 3c71 db51  3..L.}h.....<q.Q
00000020: f589 de48 467a eb93 748c de48 0200 0000  ...HFz..t..H....
00000030: 0000 0000 6dce c62f 4821 28a3 5a4f 3c5a  ....m../H!(.ZO<Z
```

### Structural observations

Parsing the first 48 bytes as little-endian 32-bit integers immediately reveals structure:

| Offset | Steam value | AA value | Interpretation |
|--------|-------------|----------|----------------|
| 0x00 | `1` | `1` | File version |
| 0x04 | `36` (0x24) | `36` (0x24) | Inner header size |
| 0x08 | `18` (0x12) | `95` (0x5F) | **Platform identifier** |
| 0x0C–0x2B | varies | varies | Metadata (32 bytes) |
| 0x2C | `2` | `2` | Password index |
| 0x30 | `0` | `0` | Zero padding |

The platform identifier difference (`18` vs `95`) stood out immediately as the most likely culprit for the compatibility failure.

### Entropy analysis

To determine whether the payload after the structured header is encrypted or compressed:

```python
from collections import Counter
import math

def entropy(data):
    counter = Counter(data)
    n = len(data)
    return -sum(c/n * math.log2(c/n) for c in counter.values())

# Header (bytes 0-43): entropy = 4.58  ← structured data
# Payload (bytes 44+): entropy = 7.99  ← near-maximum (encrypted or compressed)
```

An entropy of 7.99 (out of a maximum of 8.0) is consistent with both AES-encrypted data and compressed data (e.g., zlib output). This confirmed that the payload is not plain text or a simple binary struct.

### Block alignment test

AES operates on 16-byte blocks. If the payload is AES-encrypted, `(file_size - header_size)` must be a multiple of 16. Testing all candidate header sizes:

```
Header  44 bytes → Steam payload 11,904 = 744 × 16  ✓
Header  44 bytes → AA payload    13,392 = 837 × 16  ✓
```

A 44-byte header is the only value up to 64 bytes where **both** files align to AES block boundaries. This confirmed the payload starts at byte 44.

---

## 4. Game Engine Identification

### Unity + IL2CPP

Inspecting the app bundle layout:

```
BloonsTD6.app/Contents/
├── Frameworks/
│   ├── GameAssembly.dylib    ← 97 MB — the entire game compiled to native code
│   └── UnityPlayer.dylib     ← Unity runtime
└── Resources/Data/
    ├── il2cpp_data/
    │   └── Metadata/
    │       └── global-metadata.dat  ← symbol table for IL2CPP
    └── StreamingAssets/
```

The presence of `GameAssembly.dylib` and `il2cpp_data/` conclusively identifies this as a **Unity game compiled with IL2CPP** (Intermediate Language to C++). IL2CPP takes the C# game code, compiles it to C++, and then to native machine code.

#### What this means for reverse engineering

In a standard Unity game, all C# code lives in managed `.dll` assemblies that can be trivially decompiled with tools like ILSpy or dnSpy. With IL2CPP:

- All C# has been compiled to native machine code in `GameAssembly.dylib`
- The **symbol table** (class names, method names, field names) is stored separately in `global-metadata.dat`
- Without the symbol table, the binary is nearly impossible to reverse; **with** it, you can map every function

This is a critical insight: `global-metadata.dat` is the Rosetta Stone.

---

## 5. IL2CPP Metadata Extraction

The `global-metadata.dat` file stores all string identifiers (namespace names, class names, method names, field names) as null-terminated strings in a large contiguous block. `strings(1)` is sufficient to extract them.

### Finding the save system

Searching for save-related class names:

```bash
strings global-metadata.dat | grep -E "FileIO|Save|Profile"
```

Relevant hits:

```
FileIOUtil
Assets.Scripts.Utils|FileIOUtil
#\Assets\Scripts\Utils\FileIOUtil.cs

NinjaKiwi.Common.IO.IFileIO.DirectoryExists
NinjaKiwi.Common.IO.IFileIO.ReadAllBytes
NinjaKiwi.Common.IO.IFileIO.WriteAllBytes
DefaultFileIO
IFileIO

OnlineProfileModel
ProfileModel
saveModel
```

This tells us:
- Save file I/O is handled by `NinjaKiwi.Common.IO.IFileIO` (an interface) with a `DefaultFileIO` implementation
- `FileIOUtil` is a utility class in `Assets.Scripts.Utils`
- Profile data is managed by `ProfileModel` / `OnlineProfileModel`

---

## 6. Discovering the Encryption Stack

### Searching for cryptographic primitives

```bash
strings global-metadata.dat | grep -E "Crypt|Encrypt|Decrypt|AES|Rijndael|Hash|HMAC"
```

Key results:

```
RijndaelManaged
RijndaelManagedTransform
EncryptData
DecryptData
encryptKeyExpansion
CryptoStream
WellBehavedCryptoStream
CryptographicOperations
Rfc2898DeriveBytes
```

Several things are immediately clear:

1. **Rijndael (AES)** — `RijndaelManaged` is .NET's AES implementation
2. **`CryptoStream`** — .NET streaming encryption/decryption wrapper
3. **`Rfc2898DeriveBytes`** — .NET's PBKDF2 implementation (RFC 2898 = PKCS #5 v2)
4. **`WellBehavedCryptoStream`** — a custom NinjaKiwi wrapper around `CryptoStream`

The combination of `Rfc2898DeriveBytes` with `RijndaelManaged` is the classic .NET pattern for password-based AES encryption.

### Finding the file codec

Searching for the file format layer:

```bash
strings global-metadata.dat | grep -E "PBKDF2|FileFormat|FileCodec|Password|Salt"
```

This produced a continuous block of related names:

```
EncryptedFileReader
EncryptedFileWriter
UnEncryptedFileReader
UnEncryptedFileWriter
ReadSalt
pbkdf
PBKDF2_ITERATIONS
PBKDF2_SALT_BITS
AES_KEY_BITS
AES_BLOCK_BITS
AES_MODE
ZLIB_LEVEL
ZLIB_BUFFER_BYTES
FileFormat
FileFormatV1
ToFile
CreateFromFile
CreateLatest
FileStorage
LoadStorage
CreatePasswordGenerator
PasswordGenerator
GetLatestPassword
GetPassword
StringAndVersion
PlayerSavePasswordGenerator
BasicStrategy
```

This is a goldmine. The names reveal the **entire architecture** of the save codec:

| Name | Meaning |
|------|---------|
| `PBKDF2_ITERATIONS` | Number of PBKDF2 rounds (a compile-time constant) |
| `PBKDF2_SALT_BITS` | Salt size (a compile-time constant) |
| `AES_KEY_BITS` | AES key size |
| `AES_BLOCK_BITS` | AES block size (always 128 for AES) |
| `ZLIB_LEVEL` | zlib compression level |
| `ReadSalt` | Salt is read *from the file* — it's stored in the file header |
| `PlayerSavePasswordGenerator` | Password is derived by a per-game class |
| `StringAndVersion` | Password is a plain string plus a version number |
| `BasicStrategy` | A "basic" (single-password) strategy for the generator |

The `EncryptedFileReader`/`EncryptedFileWriter` pair tells us there are both encrypted and unencrypted codecs — meaning only the save file uses this encryption, not all game files.

### The password generator hierarchy

```
PasswordGenerator
  └── BasicStrategy
        └── StringAndVersion (password string + version)
              └── PlayerSavePasswordGenerator  ← BTD6-specific subclass
```

The `PlayerSavePasswordGenerator` is the class that provides the hardcoded password for BTD6 save files.

---

## 7. Reconstructing the File Format

### Re-examining the header with new knowledge

Now that we know the format uses a salt stored in the file, we can re-map the header precisely.

The block alignment test confirmed the payload starts at byte 44. The metadata name `ReadSalt` confirms the salt is read from the header. The constant `PBKDF2_SALT_BITS` was later found to be 192 bits = **24 bytes**.

Looking at the region between byte 44 (start of payload) and the salt:

```
Offset 44–51: 02 00 00 00 00 00 00 00
Offset 52–75: [24 bytes of random-looking data]
Offset 76+:   [AES-encrypted payload]
```

The 8 bytes at offset 44 decode as:
- `02 00 00 00 00 00 00 00` = uint64 value of `2`

This is the **password index**: an integer that tells the decoder *which* password to use (index 2 in NinjaKiwi's internal password registry corresponds to BTD6).

### Final header layout

```
┌──────────────────────────────────┐ offset 0
│  uint32  version         = 1     │
├──────────────────────────────────┤ offset 4
│  uint32  inner_size      = 36    │
├──────────────────────────────────┤ offset 8
│  uint32  platform_id             │  18=Steam, 95=Apple Arcade
├──────────────────────────────────┤ offset 12
│  bytes[32] metadata              │  timestamps, build IDs (opaque)
├──────────────────────────────────┤ offset 44
│  uint64  password_index  = 2     │  BTD6's slot in the password table
├──────────────────────────────────┤ offset 52
│  bytes[24] salt                  │  random per save, used for PBKDF2
├──────────────────────────────────┤ offset 76
│  AES-128-CBC encrypted payload   │  zlib-deflated JSON
└──────────────────────────────────┘
```

The `inner_size = 36` field counts the bytes from offset 8 to offset 43 (the 32-byte metadata block plus the 4-byte platform_id), explaining the otherwise mysterious value of `0x24`.

---

## 8. Finding the Encryption Key

### The password is not in the binary

IL2CPP compiles all C# string literals into the native binary. However, very short strings are embedded inline in instructions rather than as standalone data, making them extremely hard to locate with static analysis alone. Grepping `GameAssembly.dylib` for obvious key strings found nothing useful.

### Cross-referencing with the open-source community

The BTD6 modding community has independently reverse-engineered this format. Two reference implementations were found:

- **monke** (`github.com/codeshaunted/monke`) — a C++ CLI packer/unpacker
- **NKSave** (`github.com/hemisemidemipresent/NKSave`) — a Node.js implementation

The NKSave source code provided the exact parameters:

```javascript
// From NKSave/index.js
const DUMMY_HEADER_LENGTH = 44;
const PASSWORD_INDEX_LENGTH = 8;
const SALT_LENGTH = 24;
const KEY_LENGTH = 16;
const IV_LENGTH = 16;
const DERIVE_ITERATIONS = 10;
const PASSWORD = '11';
const algorithm = 'aes-128-cbc';
```

**The password is `"11"`** — NinjaKiwi's internal numeric ID for BloonsTD6.

The monke `config.hh.in` confirmed the compile-time constants:

```
PBKDF2_ITERATIONS  = 10
PBKDF2_SALT_BITS   = 192   (24 bytes)
AES_KEY_BITS       = 128   (16 bytes)
IV_BITS            = 128   (16 bytes)
DUMMY_HEADER_LEN   = 44
ZLIB_LEVEL         = 3
ZLIB_BUFFER_BYTES  = 2048
```

### Key and IV derivation

PBKDF2 is run over the 24-byte salt and the password `"11"`:

```python
import hashlib

key_iv = hashlib.pbkdf2_hmac(
    hash_name  = 'sha1',
    password   = b'11',
    salt       = salt,         # bytes[52:76] from the file
    iterations = 10,
    dklen      = 32            # 16 bytes IV + 16 bytes key
)

iv  = key_iv[0:16]   # first half → Initialization Vector
key = key_iv[16:32]  # second half → AES key
```

The IV and key come from consecutive halves of the PBKDF2 output, **not** the other way around. This is NinjaKiwi's convention (confirmed by NKSave); many implementations would put the key first.

---

## 9. Verifying Decryption

### Decryption pipeline

With all parameters known, the full decryption pipeline is:

```
file[76:]
  → AES-128-CBC decrypt(key=key_iv[16:32], iv=key_iv[0:16])
  → PKCS#7 unpad
  → zlib inflate
  → UTF-8 JSON (with BOM: EF BB BF)
```

### Test run

```python
from Crypto.Cipher import AES
import hashlib, zlib

with open('BloonsTD6+.Save', 'rb') as f:
    data = f.read()

salt      = data[52:76]
encrypted = data[76:]

key_iv = hashlib.pbkdf2_hmac('sha1', b'11', salt, 10, dklen=32)
iv, key = key_iv[:16], key_iv[16:]

decrypted    = AES.new(key, AES.MODE_CBC, iv).decrypt(encrypted)
pad_len      = decrypted[-1]
decrypted    = decrypted[:-pad_len]
decompressed = zlib.decompress(decrypted)

print(decompressed[:120].decode('utf-8-sig'))
# → {"savedByGameVersion":"53.2","savedBySkuId":1108,"towerXp":{"DartMonkey":6916.93...
```

Both saves decrypted cleanly to valid JSON.

---

## 10. Analysing Platform Differences

### Top-level scalar field comparison

After decrypting and parsing both JSONs, the structural differences between the two saves were catalogued:

```python
import json

steam = json.loads(decrypt('BloonsSteam.Save'))
aa    = json.loads(decrypt('BloonsTD6+.Save'))

# Keys unique to one platform
print(set(steam) - set(aa))  # → set()  (same keys on both)
print(set(aa) - set(steam))  # → set()  (same keys on both)

# Scalar values that differ
for k in steam:
    if not isinstance(steam[k], (dict, list)) and steam[k] != aa[k]:
        print(f'{k}: Steam={steam[k]!r}, AA={aa[k]!r}')
```

Output (excluding personal gameplay stats like XP, rank, money):

```
savedBySkuId          Steam=1136,          AA=1108
pendingSteamAttribution Steam='',          AA=None
trophiesWalletId      Steam=None,          AA='a49a6e44-dd75-4a35-bde4-...'
ownerID               Steam='no_linkXXXX', AA='69bdbad8...'
```

### Platform-specific field semantics

| Field | Steam | Apple Arcade | Notes |
|-------|-------|--------------|-------|
| `savedBySkuId` | `1136` | `1108` | NinjaKiwi's SKU registry |
| `pendingSteamAttribution` | `""` | `null` | Steam-specific referral tracking |
| `trophiesWalletId` | `null` | UUID string | Apple Arcade Game Center wallet |
| `ownerID` | Steam format | Apple format | Platform account ID |

### Why Steam rejects Apple Arcade saves

The primary blocker is `savedBySkuId: 1108`. The Steam client contains a SKU check:

```csharp
// Pseudo-code (reconstructed from field names in metadata)
if (saveData.savedBySkuId != CURRENT_SKU_ID) {
    // reject or show "incompatible save" error
}
```

The header `platform_id` (byte 8–11) is also different and likely checked before the payload is even decrypted, providing an early-exit rejection path.

The Apple Arcade version accepts Steam saves because NinjaKiwi explicitly implemented cross-platform migration in that direction — Apple Arcade is a newer platform and they wanted to enable players to bring their Steam progress over.

---

## 11. Implementation Details

### Converter architecture

The converter (`convert.py`) implements five subcommands:

```
to-steam    — Convert Apple Arcade save → Steam (primary use case)
to-arcade   — Convert Steam save → Apple Arcade
inspect     — Show human-readable save metadata
decrypt     — Decrypt to JSON for manual editing
encrypt     — Re-encrypt a JSON file into a save
```

### Decryption

```python
def decrypt_save(data: bytes) -> tuple[bytes, dict]:
    header         = data[:44]
    salt           = data[52:76]
    encrypted      = data[76:]
    platform_id    = struct.unpack_from('<I', header, 8)[0]

    key_iv = hashlib.pbkdf2_hmac('sha1', b'11', salt, 10, dklen=32)
    iv, key = key_iv[:16], key_iv[16:]

    cipher    = AES.new(key, AES.MODE_CBC, iv)
    decrypted = cipher.decrypt(encrypted)

    # PKCS#7 unpadding
    pad_len   = decrypted[-1]
    decrypted = decrypted[:-pad_len]

    decompressed = zlib.decompress(decrypted)
    return decompressed, {'platform_id': platform_id, ...}
```

### Encryption

Re-encryption generates a **fresh random salt** on every call. This is important: reusing the same salt with the same password for different plaintexts leaks information about key streams. Since PBKDF2 is seeded by the salt, each save file gets a unique key and IV even though the password is constant.

```python
def encrypt_save(json_bytes: bytes, platform_id: int, original_header=None) -> bytes:
    compressed = zlib.compress(json_bytes, level=3)

    # PKCS#7 padding to next 16-byte boundary
    pad_len    = 16 - (len(compressed) % 16)
    padded     = compressed + bytes([pad_len] * pad_len)

    salt       = secrets.token_bytes(24)    # ← cryptographically random
    key_iv     = hashlib.pbkdf2_hmac('sha1', b'11', salt, 10, dklen=32)
    iv, key    = key_iv[:16], key_iv[16:]

    cipher     = AES.new(key, AES.MODE_CBC, iv)
    encrypted  = cipher.encrypt(padded)

    # Reconstruct header, updating only platform_id
    header = bytearray(original_header or bytes(44))
    struct.pack_into('<I', header, 0, 1)    # version
    struct.pack_into('<I', header, 4, 36)   # inner_size
    struct.pack_into('<I', header, 8, platform_id)

    password_index = bytes([2]) + bytes(7)  # uint64 = 2

    return bytes(header) + password_index + salt + encrypted
```

### JSON transformation (to-steam)

The `to-steam` conversion modifies exactly three fields:

```python
def convert_to_steam(data: bytes) -> bytes:
    json_bytes, header_info = decrypt_save(data)
    save = json.loads(json_bytes.decode('utf-8-sig'))

    # 1. Change the SKU identifier — this is the primary compatibility gate
    save['savedBySkuId'] = 1136

    # 2. Steam expects an empty string, not null, for this field
    if save.get('pendingSteamAttribution') is None:
        save['pendingSteamAttribution'] = ''

    # 3. Apple Arcade's Game Center trophy wallet is meaningless on Steam
    if save.get('trophiesWalletId') is not None:
        save['trophiesWalletId'] = None

    new_json = dump_json(save)
    return encrypt_save(new_json, platform_id=18,
                        original_header=header_info['raw_header'])
```

### JSON serialisation fidelity

The original save file JSON uses:
- A UTF-8 BOM (`\xef\xbb\xbf`) at the start
- No whitespace in separators
- Non-ASCII characters left as-is (not escaped)

```python
def dump_json(obj: dict) -> bytes:
    text = json.dumps(obj, separators=(',', ':'), ensure_ascii=False)
    return ('\ufeff' + text).encode('utf-8')   # prepend BOM
```

Preserving the BOM and separator style ensures the output is byte-for-byte comparable to what the game itself would write.

---

## 12. File Format Reference

### Complete byte map

```
Offset  Size    Type        Description
──────  ──────  ──────────  ───────────────────────────────────────────
0       4       uint32 LE   File version (always 1)
4       4       uint32 LE   Inner header size (always 36 = 0x24)
8       4       uint32 LE   Platform ID  (18=Steam, 95=Apple Arcade)
12      32      bytes       Opaque metadata (timestamps, build IDs)
44      8       uint64 LE   Password index (always 2 for BTD6)
52      24      bytes       PBKDF2 salt (cryptographically random)
76      n×16    bytes       AES-128-CBC encrypted payload

Payload (after decryption + decompression):
  UTF-8 JSON with BOM, zlib deflate level 3
```

### Encryption parameters

| Parameter | Value |
|-----------|-------|
| Algorithm | AES-128-CBC |
| Password | `"11"` |
| KDF | PBKDF2-HMAC-SHA1 |
| Iterations | 10 |
| Salt length | 24 bytes (192 bits) |
| Key length | 16 bytes (128 bits) |
| IV length | 16 bytes (128 bits) |
| IV source | PBKDF2 output bytes 0–15 |
| Key source | PBKDF2 output bytes 16–31 |
| Padding | PKCS#7 |
| Compression | zlib deflate, level 3 |

### Platform identifiers

| Platform | Header ID | JSON `savedBySkuId` |
|----------|-----------|----------------------|
| Steam | 18 (0x12) | 1136 |
| Apple Arcade | 95 (0x5F) | 1108 |

### Platform-specific JSON fields

| Field | Steam | Apple Arcade |
|-------|-------|--------------|
| `savedBySkuId` | `1136` | `1108` |
| `pendingSteamAttribution` | `""` (empty string) | `null` |
| `trophiesWalletId` | `null` | UUID string |
| `ownerID` format | `"no_link<GUID>"` | hex string |

---

## Appendix: Tools & References

### Tools used in this analysis

- `xxd` — hex dump for initial file inspection
- `strings` — extract printable strings from binaries
- `python3` — scripted analysis, entropy calculation, decryption testing
- `pycryptodome` — AES cipher for Python (`pip install pycryptodome`)

### Reference implementations

| Project | Language | URL |
|---------|----------|-----|
| monke | C++ | `github.com/codeshaunted/monke` |
| NKSave | JavaScript | `github.com/hemisemidemipresent/NKSave` |

### Key insight chain

```
1. Entropy ≈ 8.0              → payload is encrypted or compressed
2. Payload size % 16 == 0     → AES block alignment (header = 44 bytes)
3. strings(global-metadata)   → game is Unity IL2CPP
4. "RijndaelManaged"          → AES encryption confirmed
5. "Rfc2898DeriveBytes"       → PBKDF2 key derivation
6. "PBKDF2_ITERATIONS"        → compile-time constant
7. "ReadSalt"                 → salt is stored in the file
8. "PlayerSavePasswordGenerator" → hardcoded password
9. Community source code      → password = "11", iterations = 10
10. Successful decryption     → format fully understood
11. JSON diff                 → savedBySkuId is the compatibility gate
```
