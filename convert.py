#!/usr/bin/env python3
# /// script
# dependencies = [
#     "pycryptodome>=3.23.0",
# ]
# ///
"""
BTD6 Save Converter - Convert BloonsTD6+ (Apple Arcade) saves to Steam format.

Save file format (discovered via reverse engineering):
  Bytes 0-43:  Header (version, inner_size, platform_id, metadata)
  Bytes 44-51: Password index (uint64, value=2 for BTD6)
  Bytes 52-75: Salt (24 bytes, random per save)
  Bytes 76+:   AES-128-CBC encrypted, zlib-deflate compressed JSON

Encryption:
  Password:    "11" (NinjaKiwi's internal BTD6 app ID)
  PBKDF2:      HMAC-SHA1, 10 iterations, 32 bytes output
  IV:          PBKDF2 output bytes 0-15
  Key:         PBKDF2 output bytes 16-31
"""

import os
import json
import zlib
import hashlib
import secrets
import struct
import argparse
from Crypto.Cipher import AES

DUMMY_HEADER_LEN = 44
PASSWORD_INDEX_LEN = 8
SALT_LEN = 24
DATA_OFFSET = DUMMY_HEADER_LEN + PASSWORD_INDEX_LEN + SALT_LEN  # 76

PASSWORD = b"11"
PBKDF2_ITERATIONS = 10

# Platform IDs found in the header at bytes 8-11
PLATFORM_STEAM = 18        # 0x12
PLATFORM_APPLE_ARCADE = 95 # 0x5F

# savedBySkuId values in the JSON
SKU_STEAM = 1136
SKU_APPLE_ARCADE = 1108

PLATFORM_NAMES = {
    PLATFORM_STEAM: "Steam",
    PLATFORM_APPLE_ARCADE: "Apple Arcade",
}
SKU_NAMES = {
    SKU_STEAM: "Steam",
    SKU_APPLE_ARCADE: "Apple Arcade",
}


def _pkcs7_unpad(data: bytes) -> bytes:
    pad_len = data[-1]
    if 0 < pad_len <= 16 and all(b == pad_len for b in data[-pad_len:]):
        return data[:-pad_len]
    return data


def _pkcs7_pad(data: bytes) -> bytes:
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len] * pad_len)


def _derive_key_iv(salt: bytes) -> tuple[bytes, bytes]:
    key_iv = hashlib.pbkdf2_hmac("sha1", PASSWORD, salt, PBKDF2_ITERATIONS, dklen=32)
    iv = key_iv[0:16]
    key = key_iv[16:32]
    return key, iv


def decrypt_save(data: bytes) -> tuple[bytes, dict]:
    """Decrypt and decompress a BTD6 save file.

    Returns (raw_bytes, header_info) where header_info has metadata about
    the file's platform and structure.
    """
    if len(data) < DATA_OFFSET + 16:
        raise ValueError("File too small to be a valid BTD6 save")

    header = data[:DUMMY_HEADER_LEN]
    salt = data[DUMMY_HEADER_LEN + PASSWORD_INDEX_LEN : DATA_OFFSET]
    encrypted = data[DATA_OFFSET:]

    if len(encrypted) % 16 != 0:
        raise ValueError(f"Encrypted payload size {len(encrypted)} is not a multiple of 16")

    platform_id = struct.unpack_from("<I", header, 8)[0] if len(header) >= 12 else 0
    password_index = data[DUMMY_HEADER_LEN : DUMMY_HEADER_LEN + PASSWORD_INDEX_LEN]

    key, iv = _derive_key_iv(salt)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted = _pkcs7_unpad(cipher.decrypt(encrypted))

    try:
        decompressed = zlib.decompress(decrypted)
    except zlib.error as e:
        raise ValueError(f"Failed to decompress decrypted data: {e}")

    header_info = {
        "platform_id": platform_id,
        "platform_name": PLATFORM_NAMES.get(platform_id, f"Unknown({platform_id})"),
        "password_index": password_index,
        "salt": salt,
        "raw_header": header,
    }

    return decompressed, header_info


def encrypt_save(json_bytes: bytes, platform_id: int, original_header=None) -> bytes:
    """Compress, encrypt, and assemble a BTD6 save file.

    Args:
        json_bytes: UTF-8 encoded JSON (with optional BOM)
        platform_id: Target platform ID (PLATFORM_STEAM or PLATFORM_APPLE_ARCADE)
        original_header: If provided, use this as the base for the 44-byte header
                         (only platform_id bytes 8-11 will be modified).
                         If None, writes a minimal header.
    """
    compressed = zlib.compress(json_bytes, level=3)
    padded = _pkcs7_pad(compressed)

    salt = secrets.token_bytes(SALT_LEN)
    key, iv = _derive_key_iv(salt)

    cipher = AES.new(key, AES.MODE_CBC, iv)
    encrypted = cipher.encrypt(padded)

    # Build the 44-byte header
    if original_header is not None:
        header = bytearray(original_header[:DUMMY_HEADER_LEN])
        # Ensure header is exactly 44 bytes
        header = bytearray(header.ljust(DUMMY_HEADER_LEN, b"\x00")[:DUMMY_HEADER_LEN])
    else:
        header = bytearray(DUMMY_HEADER_LEN)
        # Write version=1, inner_size=36
        struct.pack_into("<I", header, 0, 1)
        struct.pack_into("<I", header, 4, 36)

    # Set platform_id at bytes 8-11
    struct.pack_into("<I", header, 8, platform_id)

    # Password index: first byte = 2, rest = 0
    password_index = bytes([2]) + bytes(PASSWORD_INDEX_LEN - 1)

    return bytes(header) + password_index + salt + encrypted


def load_json(raw: bytes) -> dict:
    text = raw.decode("utf-8-sig")  # handles BOM
    return json.loads(text)


def dump_json(obj: dict) -> bytes:
    # Match the original format: no extra spaces, no sorting
    text = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
    return ("\ufeff" + text).encode("utf-8")  # add BOM like the original


def convert_to_steam(data: bytes) -> bytes:
    """Convert an Apple Arcade BTD6 save to Steam format."""
    json_bytes, header_info = decrypt_save(data)
    platform_id = header_info["platform_id"]

    if platform_id == PLATFORM_STEAM:
        print("  Note: This save already has a Steam platform ID in the header.")

    save = load_json(json_bytes)
    sku_id = save.get("savedBySkuId")

    if sku_id == SKU_STEAM:
        print("  Note: savedBySkuId already set to Steam (1136).")
    elif sku_id != SKU_APPLE_ARCADE:
        print(f"  Warning: Unexpected savedBySkuId={sku_id}, converting anyway.")

    # Apply platform-specific transformations
    save["savedBySkuId"] = SKU_STEAM

    # pendingSteamAttribution: Steam expects an empty string, not null
    if save.get("pendingSteamAttribution") is None:
        save["pendingSteamAttribution"] = ""

    # trophiesWalletId: Apple Arcade-specific trophy wallet, null it out for Steam
    if save.get("trophiesWalletId") is not None:
        save["trophiesWalletId"] = None

    new_json = dump_json(save)
    return encrypt_save(new_json, PLATFORM_STEAM, original_header=header_info["raw_header"])


def convert_to_apple_arcade(data: bytes) -> bytes:
    """Convert a Steam BTD6 save to Apple Arcade format."""
    json_bytes, header_info = decrypt_save(data)
    platform_id = header_info["platform_id"]

    if platform_id == PLATFORM_APPLE_ARCADE:
        print("  Note: This save already has an Apple Arcade platform ID in the header.")

    save = load_json(json_bytes)
    sku_id = save.get("savedBySkuId")

    if sku_id == SKU_APPLE_ARCADE:
        print("  Note: savedBySkuId already set to Apple Arcade (1108).")

    save["savedBySkuId"] = SKU_APPLE_ARCADE

    # pendingSteamAttribution: null it out for Apple Arcade
    if "pendingSteamAttribution" in save:
        save["pendingSteamAttribution"] = None

    new_json = dump_json(save)
    return encrypt_save(new_json, PLATFORM_APPLE_ARCADE, original_header=header_info["raw_header"])


def inspect_save(data: bytes) -> None:
    """Print information about a BTD6 save file."""
    try:
        json_bytes, header_info = decrypt_save(data)
        save = load_json(json_bytes)

        print(f"  Header platform ID : {header_info['platform_id']} "
              f"({header_info['platform_name']})")
        print(f"  savedBySkuId       : {save.get('savedBySkuId')} "
              f"({SKU_NAMES.get(save.get('savedBySkuId'), 'Unknown')})")
        print(f"  savedByGameVersion : {save.get('savedByGameVersion')}")
        print(f"  rank               : {save.get('rank')}")
        print(f"  xp                 : {save.get('xp')}")
        print(f"  monkeyMoney        : {save.get('monkeyMoney')}")
        print(f"  ownerID            : {save.get('ownerID')}")
        print(f"  timeStamp          : {save.get('timeStamp')}")
        print(f"  JSON size          : {len(json_bytes):,} bytes")
    except Exception as e:
        print(f"  Error reading save: {e}")


def main():
    parser = argparse.ArgumentParser(
        description="Convert BTD6 save files between Steam and Apple Arcade formats.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Convert Apple Arcade save to Steam:
  python3 convert.py to-steam BloonsTD6+.Save output.Save

  # Convert Steam save to Apple Arcade:
  python3 convert.py to-arcade BloonsSteam.Save output.Save

  # Inspect a save file:
  python3 convert.py inspect BloonsTD6+.Save

  # Decrypt to JSON (for manual editing):
  python3 convert.py decrypt BloonsTD6+.Save output.json

  # Encrypt from JSON back to save:
  python3 convert.py encrypt output.json result.Save --platform steam
        """,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # to-steam
    p = subparsers.add_parser("to-steam", help="Convert Apple Arcade save → Steam")
    p.add_argument("input", help="Input Apple Arcade .Save file")
    p.add_argument("output", help="Output Steam .Save file")

    # to-arcade
    p = subparsers.add_parser("to-arcade", help="Convert Steam save → Apple Arcade")
    p.add_argument("input", help="Input Steam .Save file")
    p.add_argument("output", help="Output Apple Arcade .Save file")

    # inspect
    p = subparsers.add_parser("inspect", help="Show information about a save file")
    p.add_argument("input", help="Input .Save file")

    # decrypt
    p = subparsers.add_parser("decrypt", help="Decrypt save to JSON")
    p.add_argument("input", help="Input .Save file")
    p.add_argument("output", help="Output .json file")

    # encrypt
    p = subparsers.add_parser("encrypt", help="Encrypt JSON back to a save file")
    p.add_argument("input", help="Input .json file")
    p.add_argument("output", help="Output .Save file")
    p.add_argument(
        "--platform",
        choices=["steam", "arcade"],
        default="steam",
        help="Target platform (default: steam)",
    )

    args = parser.parse_args()

    if args.command == "inspect":
        print(f"Inspecting: {args.input}")
        with open(args.input, "rb") as f:
            data = f.read()
        inspect_save(data)

    elif args.command == "to-steam":
        print(f"Converting {args.input} → Steam → {args.output}")
        with open(args.input, "rb") as f:
            data = f.read()
        print("  Input save info:")
        inspect_save(data)
        result = convert_to_steam(data)
        with open(args.output, "wb") as f:
            f.write(result)
        print(f"  Written {len(result):,} bytes to {args.output}")
        print("  Output save info:")
        inspect_save(result)

    elif args.command == "to-arcade":
        print(f"Converting {args.input} → Apple Arcade → {args.output}")
        with open(args.input, "rb") as f:
            data = f.read()
        print("  Input save info:")
        inspect_save(data)
        result = convert_to_apple_arcade(data)
        with open(args.output, "wb") as f:
            f.write(result)
        print(f"  Written {len(result):,} bytes to {args.output}")
        print("  Output save info:")
        inspect_save(result)

    elif args.command == "decrypt":
        print(f"Decrypting {args.input} → {args.output}")
        with open(args.input, "rb") as f:
            data = f.read()
        json_bytes, header_info = decrypt_save(data)
        save = load_json(json_bytes)
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(save, f, indent=2, ensure_ascii=False)
        print(f"  Written {os.path.getsize(args.output):,} bytes")
        print(f"  Platform: {header_info['platform_name']} (ID={header_info['platform_id']})")

    elif args.command == "encrypt":
        platform_id = PLATFORM_STEAM if args.platform == "steam" else PLATFORM_APPLE_ARCADE
        print(f"Encrypting {args.input} → {args.platform} → {args.output}")
        with open(args.input, "r", encoding="utf-8") as f:
            save = json.load(f)
        json_bytes = dump_json(save)
        result = encrypt_save(json_bytes, platform_id)
        with open(args.output, "wb") as f:
            f.write(result)
        print(f"  Written {len(result):,} bytes")


if __name__ == "__main__":
    main()
