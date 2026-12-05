#!/usr/bin/env python3
"""
pup_extract.py -- PS3UPDAT.PUP and PS Vita PSP2UPDAT.PUP / PSVUPDAT.PUP
extractor, with recovery for the damaged PS3 0.90 DECR image.

The PS Vita container is a different layout (all fields little-endian):

    0x000  char[7]   "SCEUF\\0\\0"
    0x007  u8        format flag (usually 1)
    0x008  u64       format version
    0x010  u32       firmware version (e.g. 0x03650000 = 3.65)
    0x014  u32       build number
    0x018  u64       segment count
    0x020  u64       data offset (usually 0x1000)
    0x028  u64       data length
    0x030  u32       signing algorithm
    0x034  u32       signing key index
    0x038  u8[4]     attributes
    0x03C  u32       target
    0x040  u32       sub target
    0x044  u32       support list
    0x048  u32       base version
    0x04C  u32       base build number
    0x050  u8[0x30]  unknown
    0x080  Segment[segment_count]       (32 bytes each)

    Segment = u64le entry_id, u64le data_offset, u64le data_length,
              u64le flags

Only the container is unpacked.  The extracted .self/.wm/.as files are
still encrypted/signed and need Vita keys to go further.

The normal PS3 PUP container is:

    0x000  char[8]   "SCEUF\\0\\0\\0"
    0x008  u64be     package version
    0x010  u64be     image version
    0x018  u64be     file count
    0x020  u64be     header length
    0x028  u64be     data length
    0x030  FileEntry[file_count]        (32 bytes each)
    0x...  HashEntry[file_count]        (32 bytes each)
    0x...  footer: HMAC-SHA1[20] + pad[12]

    FileEntry = u64be entry_id, u64be data_offset, u64be data_length, pad[8]
    HashEntry = u64be index, HMAC-SHA1[20], pad[4]

All offsets are absolute from the start of the PUP.  The hashes are HMAC-SHA1
with Sony's PUP key, not plain SHA-1.

The 0.90 DECR release is a normal PUP.  Its layout is:

    version.txt       0x100   offset 0x00000190  length          4
    license.xml       0x101   offset 0x00000194  length          3
    ps3swu.self       0x200   offset 0x00000197  length    6419952
    vsh.tar           0x201   offset 0x00061F787 length   17991680
    update_files.tar  0x300   offset 0x001747F87 length   92600320

This script also recognises a damaged variant of that file in which the first
29,252,064 bytes have been replaced by an AES-128-CTR keystream (zero key and
zero IV).  That prefix is not recoverable.  The script finds the first intact
tar header after the damage and recovers the members that are still present.

No third-party modules are required.  AES-128 is implemented below so the
keystream check works without OpenSSL or pycryptodome.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import struct
import sys
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

PUP_MAGIC = b"SCEUF\x00\x00\x00"
PUP_KEY = bytes.fromhex(
    "f491ad94c6811096915fd5d24481aedc"
    "ededbe6be513724dd8f7b691e88a38f4"
    "b5162bfbecbe3a62185dd7c94da2225a"
    "da3fbfce555b9ea9649829eb30ce8366"
)

# Names used by Sony's PUP entry IDs.  Unknown IDs are still extracted.
ENTRY_NAMES = {
    0x100: "version.txt",
    0x101: "license.xml",
    0x102: "promo_flags.txt",
    0x103: "update_flags.txt",
    0x104: "patch_build.txt",
    0x200: "ps3swu.self",
    0x201: "vsh.tar",
    0x202: "dots.txt",
    0x203: "patch_data.pkg",
    0x300: "update_files.tar",
}

# PS Vita / PSP2 container.
VITA_MAGIC = b"SCEUF"
VITA_HEADER_SIZE = 0x80
VITA_FILEREC_SIZE = 0x20
VITA_MAX_SEGMENTS = 4096
VITA_SCE_MAGIC = b"SCE\x00"
VITA_SCE_HEADER_LENGTH = 0x1000

# Names used by Sony's Vita PUP segment IDs (from Vita3K's PUP_TYPES).
VITA_ENTRY_NAMES = {
    0x100: "version.txt",
    0x101: "license.xml",
    0x200: "psp2swu.self",
    0x204: "cui_setupper.self",
    0x400: "package_scewm.wm",
    0x401: "package_sceas.as",
    0x2005: "UpdaterES1.CpUp",
    0x2006: "UpdaterES2.CpUp",
}

# Filesystem types used for unnamed firmware segments (from Vita3K's FSTYPE).
VITA_FSTYPE = [
    "unknown0", "os0", "unknown2", "unknown3",
    "vs0_chmod", "unknown5", "unknown6", "unknown7",
    "pervasive8", "boot_slb2", "vs0", "devkit_cp",
    "motionC", "bbmc", "unknownE", "motionF",
    "touch10", "touch11", "syscon12", "syscon13",
    "pervasive14", "unknown15", "vs0_tarpatch", "sa0",
    "pd0", "pervasive19", "unknown1A", "psp_emulist",
]

# The known 0.90 DECR PUP, from psdevwiki (090.002 - DECR).
# total = 117,012,359 bytes, header = 400 bytes, data = 117,011,959 bytes.
DECR_090_TOTAL = 117012359
DECR_090_HEADER_LENGTH = 400
DECR_090_DATA_LENGTH = 117011959
DECR_090_IMAGE_VERSION = 400
DECR_090_PUP_HMAC = "FA3979FCE0C823F99E3BF5E56DD1072D55111381"

# (entry_id, name, data_offset, data_length, HMAC-SHA1 of data)
DECR_090_FILES = [
    (0x100, "version.txt", 0x190, 4,
     "120ECC8E1A940D4ED13FC092E7E7BBE48C59739D"),
    (0x101, "license.xml", 0x194, 3,
     "1AA4749D0EE0D0AE937FBF73BC4B9ACD352F732A"),
    (0x200, "ps3swu.self", 0x197, 6419952,
     "AA0B71E5527711903F506A5E342A32382800B822"),
    (0x201, "vsh.tar", 0x61F787, 17991680,
     "13F33204A67EEF823C3957FF679C42F988A30605"),
    (0x300, "update_files.tar", 0x1747F87, 92600320,
     "4A2050E8DA3C330A153F0153299F2A8312790E61"),
]


# ---------------------------------------------------------------------------
# Minimal AES-128 (encryption only, for the zero-key CTR keystream check)
# ---------------------------------------------------------------------------

SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc,
    0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
    0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
    0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
    0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17,
    0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9,
    0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6,
    0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94,
    0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68,
    0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]

RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _xtime(a: int) -> int:
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def _expand_key(key: bytes) -> List[List[int]]:
    if len(key) != 16:
        raise ValueError("AES-128 key must be 16 bytes")
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = words[i - 1][:]
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[b] for b in temp]
            temp[0] ^= RCON[i // 4 - 1]
        words.append([words[i - 4][j] ^ temp[j] for j in range(4)])
    return [[b for word in words[4 * r:4 * r + 4] for b in word]
            for r in range(11)]


def _add_round_key(state: List[int], round_key: List[int]) -> None:
    for i in range(16):
        state[i] ^= round_key[i]


def _sub_bytes(state: List[int]) -> None:
    for i in range(16):
        state[i] = SBOX[state[i]]


def _shift_rows(state: List[int]) -> None:
    # State is column-major: state[r + 4*c].
    for r in range(1, 4):
        row = [state[r + 4 * c] for c in range(4)]
        row = row[r:] + row[:r]
        for c in range(4):
            state[r + 4 * c] = row[c]


def _mix_columns(state: List[int]) -> None:
    for c in range(4):
        a = state[4 * c:4 * c + 4]
        t = a[0] ^ a[1] ^ a[2] ^ a[3]
        state[4 * c + 0] ^= t ^ _xtime(a[0] ^ a[1])
        state[4 * c + 1] ^= t ^ _xtime(a[1] ^ a[2])
        state[4 * c + 2] ^= t ^ _xtime(a[2] ^ a[3])
        state[4 * c + 3] ^= t ^ _xtime(a[3] ^ a[0])


def aes128_encrypt_block(key: bytes, block: bytes) -> bytes:
    if len(block) != 16:
        raise ValueError("AES block must be 16 bytes")
    round_keys = _expand_key(key)
    state = list(block)
    _add_round_key(state, round_keys[0])
    for rnd in range(1, 10):
        _sub_bytes(state)
        _shift_rows(state)
        _mix_columns(state)
        _add_round_key(state, round_keys[rnd])
    _sub_bytes(state)
    _shift_rows(state)
    _add_round_key(state, round_keys[10])
    return bytes(state)


# Sanity checks against the FIPS-197 / NIST vectors.
assert aes128_encrypt_block(bytes(16), bytes(16)).hex() == (
    "66e94bd4ef8a2c3b884cfa59ca342b2e"
)
assert aes128_encrypt_block(
    bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
    bytes.fromhex("00112233445566778899aabbccddeeff"),
).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"


ZERO_KEY = bytes(16)
ZERO_BLOCK = bytes(16)


def zero_key_keystream_block(index: int) -> bytes:
    """AES-128-CTR keystream block with key=0, IV=0 and counter=index."""
    return aes128_encrypt_block(ZERO_KEY, index.to_bytes(16, "big"))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def u64be(data: bytes, offset: int) -> int:
    return struct.unpack_from(">Q", data, offset)[0]


def u64le(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def u32le(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def hmac_sha1(data: bytes, key: bytes = PUP_KEY) -> bytes:
    return hmac.new(key, data, hashlib.sha1).digest()


def hmac_hex(data: bytes) -> str:
    return hmac_sha1(data).hex().upper()


def sanitize_name(name: str) -> str:
    name = name.replace("\\", "/").lstrip("/")
    parts = [p for p in name.split("/") if p not in ("", ".", "..")]
    return os.path.join(*parts) if parts else "unnamed"


def parse_octal(field: bytes) -> int:
    field = field.split(b"\x00", 1)[0].strip()
    if not field:
        return 0
    try:
        return int(field, 8)
    except ValueError:
        return 0


def human_size(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.2f} {unit}"
        n /= 1024
    return f"{n} B"


# ---------------------------------------------------------------------------
# Standard PUP
# ---------------------------------------------------------------------------

@dataclass
class PupFile:
    entry_id: int
    name: str
    offset: int
    length: int
    expected_hmac: bytes
    index: int


@dataclass
class ParsedPup:
    package_version: int
    image_version: int
    file_count: int
    header_length: int
    data_length: int
    files: List[PupFile]
    footer_hmac: bytes
    footer_ok: bool


def parse_standard_pup(data: bytes) -> Optional[ParsedPup]:
    if len(data) < 48 or data[:8] != PUP_MAGIC:
        return None

    package_version = u64be(data, 0x08)
    image_version = u64be(data, 0x10)
    file_count = u64be(data, 0x18)
    header_length = u64be(data, 0x20)
    data_length = u64be(data, 0x28)

    if file_count > 4096:
        raise ValueError(f"implausible file count: {file_count}")
    expected_header = 48 + 64 * file_count + 32
    if header_length != expected_header:
        raise ValueError(
            f"header length {header_length} does not match {expected_header} "
            f"for {file_count} files"
        )
    if header_length > len(data):
        raise ValueError("header length is larger than the file")

    files: List[PupFile] = []
    for i in range(file_count):
        off = 48 + i * 32
        entry_id, data_offset, length = struct.unpack_from(">QQQ", data, off)
        files.append(PupFile(
            entry_id=entry_id,
            name=ENTRY_NAMES.get(entry_id, f"entry_{entry_id:03x}.bin"),
            offset=data_offset,
            length=length,
            expected_hmac=b"",
            index=i,
        ))

    hash_base = 48 + file_count * 32
    for i, pf in enumerate(files):
        off = hash_base + i * 32
        pf.expected_hmac = data[off + 8:off + 28]

    footer_off = 48 + file_count * 64
    footer_hmac = data[footer_off:footer_off + 20]
    footer_ok = hmac_sha1(data[:footer_off]) == footer_hmac

    return ParsedPup(
        package_version=package_version,
        image_version=image_version,
        file_count=file_count,
        header_length=header_length,
        data_length=data_length,
        files=files,
        footer_hmac=footer_hmac,
        footer_ok=footer_ok,
    )


def extract_standard_pup(data: bytes, pup: ParsedPup, outdir: str,
                         recursive: bool) -> List[str]:
    os.makedirs(outdir, exist_ok=True)
    written: List[str] = []

    print()
    print("PUP files:")
    for pf in pup.files:
        if pf.offset + pf.length > len(data):
            print(f"  [MISSING] {pf.name}: data outside file")
            continue
        blob = data[pf.offset:pf.offset + pf.length]
        actual = hmac_sha1(blob)
        ok = actual == pf.expected_hmac
        status = "OK" if ok else "HASH MISMATCH"
        print(f"  [{status}] {pf.name}  ({human_size(pf.length)}, "
              f"offset {pf.offset:#x})")
        dest = os.path.join(outdir, sanitize_name(pf.name))
        os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
        with open(dest, "wb") as f:
            f.write(blob)
        written.append(dest)
        if recursive and pf.name.endswith(".tar"):
            tar_dir = os.path.join(outdir, pf.name + ".d")
            n = extract_tar_blob(blob, tar_dir)
            print(f"      extracted {n} tar member(s) to {tar_dir}")
            written.append(tar_dir)

    return written


# ---------------------------------------------------------------------------
# PS Vita / PSP2 PUP
# ---------------------------------------------------------------------------

@dataclass
class VitaPupFile:
    entry_id: int
    name: str
    offset: int
    length: int
    flags: int
    index: int


@dataclass
class ParsedVitaPup:
    format_version: int
    firmware_version: int
    build_number: int
    file_count: int
    data_offset: int
    data_length: int
    files: List[VitaPupFile]


def vita_segment_name(data: bytes, offset: int, entry_id: int,
                      typecounter: int) -> Tuple[str, int]:
    """
    Name a Vita segment.

    Known PUP IDs have fixed names.  Other firmware segments are SCE
    containers; Vita3K names those from the filesystem type stored in the
    SCE metadata block.  The counter is shared across unnamed segments so
    repeated types (e.g. two vs0_chmod packages) do not collide.
    """
    known = VITA_ENTRY_NAMES.get(entry_id)
    if known is not None:
        return known, typecounter

    header = data[offset:offset + VITA_SCE_HEADER_LENGTH]
    if len(header) >= 0x20 and header[:4] == VITA_SCE_MAGIC:
        version = u32le(header, 0x04)
        flags = u32le(header, 0x08)
        meta_offset = u64le(header, 0x10)
        if (version == 3 and flags == 0x30040
                and 0x20 <= meta_offset + 5 <= len(header)):
            fstype = header[meta_offset + 4]
            if fstype < len(VITA_FSTYPE):
                return (f"{VITA_FSTYPE[fstype]}-{typecounter:02}.pkg",
                        typecounter + 1)

    return f"unknown-0x{entry_id:X}.pkg", typecounter


def parse_vita_pup(data: bytes) -> Optional[ParsedVitaPup]:
    if len(data) < VITA_HEADER_SIZE or data[:5] != VITA_MAGIC:
        return None

    format_version = u64le(data, 0x08)
    firmware_version = u32le(data, 0x10)
    build_number = u32le(data, 0x14)
    file_count = u64le(data, 0x18)
    data_offset = u64le(data, 0x20)
    data_length = u64le(data, 0x28)

    if file_count == 0 or file_count > VITA_MAX_SEGMENTS:
        raise ValueError(f"implausible Vita segment count: {file_count}")

    table_end = VITA_HEADER_SIZE + VITA_FILEREC_SIZE * file_count
    if table_end > len(data):
        raise ValueError("Vita segment table is larger than the file")
    if not table_end <= data_offset <= len(data):
        raise ValueError(
            f"Vita data offset 0x{data_offset:x} is outside the file"
        )

    files: List[VitaPupFile] = []
    typecounter = 0
    for i in range(file_count):
        off = VITA_HEADER_SIZE + i * VITA_FILEREC_SIZE
        entry_id, seg_offset, seg_length, flags = struct.unpack_from(
            "<QQQQ", data, off)
        if seg_offset < table_end:
            raise ValueError(
                f"Vita segment {i} overlaps the segment table "
                f"(offset 0x{seg_offset:x})"
            )
        name, typecounter = vita_segment_name(
            data, seg_offset, entry_id, typecounter)
        files.append(VitaPupFile(
            entry_id=entry_id,
            name=name,
            offset=seg_offset,
            length=seg_length,
            flags=flags,
            index=i,
        ))

    return ParsedVitaPup(
        format_version=format_version,
        firmware_version=firmware_version,
        build_number=build_number,
        file_count=file_count,
        data_offset=data_offset,
        data_length=data_length,
        files=files,
    )


def format_vita_version(version: int) -> str:
    """Turn the BCD version 0x03650000 into '3.65'."""
    return f"{version >> 24}.{(version >> 16) & 0xFF:02x}"


def extract_vita_pup(data: bytes, pup: ParsedVitaPup,
                     outdir: str) -> List[str]:
    os.makedirs(outdir, exist_ok=True)
    written: List[str] = []
    used_names = set()

    print()
    print("Vita PUP files:")
    for vf in pup.files:
        if vf.offset + vf.length > len(data):
            print(f"  [MISSING] {vf.name}: data outside file")
            continue
        blob = data[vf.offset:vf.offset + vf.length]
        print(f"  [OK] {vf.name}  ({human_size(vf.length)}, "
              f"offset {vf.offset:#x}, flags {vf.flags:#x})")

        name = vf.name
        dest = os.path.join(outdir, sanitize_name(name))
        if dest in used_names:
            base, ext = os.path.splitext(dest)
            dest = f"{base}_{vf.index}{ext}"
        used_names.add(dest)
        os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
        with open(dest, "wb") as f:
            f.write(blob)
        written.append(dest)

    return written


# ---------------------------------------------------------------------------
# Tar parsing / recovery
# ---------------------------------------------------------------------------

@dataclass
class TarEntry:
    header_offset: int
    data_offset: int
    size: int
    name: str
    typeflag: bytes
    checksum_ok: bool


def tar_header_ok(header: bytes) -> bool:
    if len(header) != 512 or header[257:262] != b"ustar":
        return False
    stored = parse_octal(header[148:156])
    calc = sum(header[:148]) + 8 * 0x20 + sum(header[156:])
    return stored == calc


def parse_tar_header(header: bytes, header_offset: int) -> TarEntry:
    raw_name = header[:100].split(b"\x00", 1)[0]
    prefix = header[345:500].split(b"\x00", 1)[0]
    if prefix:
        raw_name = prefix + b"/" + raw_name
    name = raw_name.decode("utf-8", "replace")
    size = parse_octal(header[124:136])
    return TarEntry(
        header_offset=header_offset,
        data_offset=header_offset + 512,
        size=size,
        name=name,
        typeflag=header[156:157],
        checksum_ok=tar_header_ok(header),
    )


def find_tar_headers(data: bytes, start: int = 0) -> List[int]:
    """Return offsets of checksum-valid tar headers at or after start."""
    found: List[int] = []
    pos = start
    while True:
        i = data.find(b"ustar", pos)
        if i < 0:
            break
        header_offset = i - 257
        if header_offset >= start and header_offset + 512 <= len(data):
            if tar_header_ok(data[header_offset:header_offset + 512]):
                found.append(header_offset)
        pos = i + 1
    return found


def parse_tar_chain(data: bytes, first_header: int) -> List[TarEntry]:
    """Follow a tar stream from first_header until a zero block / bad header."""
    entries: List[TarEntry] = []
    off = first_header
    while off + 512 <= len(data):
        header = data[off:off + 512]
        if header == bytes(512):
            break
        if not tar_header_ok(header):
            break
        entry = parse_tar_header(header, off)
        entries.append(entry)
        off = entry.data_offset + ((entry.size + 511) // 512) * 512
    return entries


def extract_tar_blob(blob: bytes, outdir: str) -> int:
    headers = find_tar_headers(blob)
    if not headers:
        return 0
    entries = parse_tar_chain(blob, headers[0])
    os.makedirs(outdir, exist_ok=True)
    count = 0
    for entry in entries:
        if entry.typeflag not in (b"0", b"\x00", b"7"):
            continue
        end = entry.data_offset + entry.size
        if end > len(blob):
            print(f"      [MISSING] {entry.name}: truncated")
            continue
        dest = os.path.join(outdir, sanitize_name(entry.name))
        os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
        with open(dest, "wb") as f:
            f.write(blob[entry.data_offset:end])
        count += 1
    return count


# ---------------------------------------------------------------------------
# Damaged 0.90 DECR recovery
# ---------------------------------------------------------------------------

def looks_like_zero_key_keystream(data: bytes) -> bool:
    return len(data) >= 16 and data[:16] == zero_key_keystream_block(0)


def find_keystream_end(data: bytes) -> int:
    """
    Return the first byte after the contiguous AES-128-CTR (zero key/IV)
    keystream prefix.  Returns 0 if the file does not start with it.
    """
    if not looks_like_zero_key_keystream(data):
        return 0

    nblocks = len(data) // 16
    if nblocks == 0:
        return 0

    def is_good(i: int) -> bool:
        return data[i * 16:(i + 1) * 16] == zero_key_keystream_block(i)

    if not is_good(0):
        return 0

    # The keystream is a contiguous prefix.  Binary search for the first bad
    # block, then make sure the next few blocks really are bad.
    lo, hi = 0, nblocks  # lo is good, hi is the first bad candidate
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if is_good(mid):
            lo = mid
        else:
            hi = mid

    # If everything matched, the whole file is keystream.
    if hi == nblocks:
        return nblocks * 16

    # If the block after the candidate is good, the prefix is not contiguous;
    # fall back to a linear scan from the candidate.  (Not expected here.)
    if hi + 1 < nblocks and is_good(hi + 1):
        i = hi
        while i < nblocks and not is_good(i):
            i += 1
        # We cannot trust the binary-search result; return the first bad block.
        return hi * 16

    return hi * 16


def build_090_header() -> bytes:
    header = struct.pack(
        ">8sQQQQQ",
        PUP_MAGIC,
        1,                       # package version
        DECR_090_IMAGE_VERSION,
        len(DECR_090_FILES),
        DECR_090_HEADER_LENGTH,
        DECR_090_DATA_LENGTH,
    )
    entries = b"".join(
        struct.pack(">QQQ8s", entry_id, offset, length, b"\x00" * 8)
        for entry_id, _name, offset, length, _hash in DECR_090_FILES
    )
    hashes = b"".join(
        struct.pack(">Q", i) + bytes.fromhex(file_hash) + b"\x00" * 4
        for i, (_id, _name, _off, _len, file_hash) in enumerate(DECR_090_FILES)
    )
    mac = hmac_sha1(header + entries + hashes)
    return header + entries + hashes + mac + b"\x00" * 12


def recover_090_decr(data: bytes, outdir: str, recursive: bool) -> None:
    os.makedirs(outdir, exist_ok=True)
    report: List[str] = []

    def say(line: str = "") -> None:
        print(line)
        report.append(line)

    say("=" * 78)
    say("PS3UPDAT.PUP -- 0.90 DECR recovery")
    say("=" * 78)
    say(f"File size : {len(data):,} bytes ({human_size(len(data))})")
    say(f"MD5       : {hashlib.md5(data).hexdigest()}")
    say(f"SHA-1     : {hashlib.sha1(data).hexdigest()}")
    say()

    # 1. Verify the known 0.90 header reconstruction.
    header = build_090_header()
    header_ok = hmac_sha1(header[:368]).hex().upper() == DECR_090_PUP_HMAC
    header_path = os.path.join(outdir, "reconstructed_pup_header.bin")
    with open(header_path, "wb") as f:
        f.write(header)
    say(f"Reconstructed 0.90 DECR header: {header_path}")
    say(f"Header HMAC matches psdevwiki: {'YES' if header_ok else 'NO'}")
    say()

    # 2. Find the damage.
    ks_end = find_keystream_end(data)
    if ks_end:
        say("Damage detected:")
        say(f"  The first {ks_end:,} bytes (0x{ks_end:x}) are an AES-128-CTR")
        say("  keystream with a zero key and zero IV, not PUP data.")
        say("  This region cannot be recovered from this file.")
    else:
        say("No zero-key AES-CTR keystream prefix detected.")
    say()

    # 3. Report the five top-level PUP files.
    say("0.90 DECR PUP layout:")
    for entry_id, name, offset, length, _hash in DECR_090_FILES:
        end = offset + length
        if ks_end and offset < ks_end:
            if end <= ks_end:
                status = "LOST"
            else:
                status = f"PARTIAL (lost {ks_end - offset:,} of {length:,} bytes)"
        else:
            status = "present"
        say(f"  0x{entry_id:03x} {name:<18} offset 0x{offset:08x} "
            f"length {length:>9,}  {status}")
    say()

    # 4. Locate the intact tar stream inside update_files.tar.
    #    The known layout gives us the tar start, which lets us describe the
    #    one entry whose header fell inside the lost region.
    update_off = next(
        offset for entry_id, _name, offset, _length, _hash in DECR_090_FILES
        if entry_id == 0x300
    )
    headers = find_tar_headers(data, max(ks_end, update_off))
    if not headers:
        say("No intact tar headers found after the damaged region.")
        with open(os.path.join(outdir, "report.txt"), "w") as f:
            f.write("\n".join(report) + "\n")
        return

    first_header = headers[0]
    entries = parse_tar_chain(data, first_header)
    say("Recovered update_files.tar members:")
    say(f"  First intact tar header: 0x{first_header:x}")

    # Describe the entry whose header/data starts inside the lost region.
    if first_header > update_off + 512:
        unknown_header = update_off
        unknown_data = update_off + 512
        unknown_size = first_header - unknown_data
        lost = max(0, min(ks_end, first_header) - unknown_data)
        present = max(0, first_header - max(ks_end, unknown_data))
        say()
        say("  Entry 0 (header lost):")
        say(f"    inferred header offset : 0x{unknown_header:x}")
        say(f"    inferred data offset   : 0x{unknown_data:x}")
        say(f"    inferred data length   : {unknown_size:,} bytes")
        say(f"    lost                   : {lost:,} bytes")
        say(f"    recoverable tail       : {present:,} bytes")
        if present > 0:
            start = max(ks_end, unknown_data)
            dest = os.path.join(outdir, "update_files.tar",
                                "unknown_entry_0.partial.bin")
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as f:
                f.write(data[start:first_header])
            say(f"    wrote                  : {dest}")
        say()

    say(f"  {'name':<48} {'size':>12}  status")
    say(f"  {'-' * 48} {'-' * 12}  {'-' * 24}")
    tar_dir = os.path.join(outdir, "update_files.tar")
    os.makedirs(tar_dir, exist_ok=True)
    recovered = 0
    for entry in entries:
        end = entry.data_offset + entry.size
        if end > len(data):
            status = "TRUNCATED"
        else:
            status = "OK"
            if entry.typeflag in (b"0", b"\x00", b"7"):
                dest = os.path.join(tar_dir, sanitize_name(entry.name))
                os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
                with open(dest, "wb") as f:
                    f.write(data[entry.data_offset:end])
                recovered += 1
        say(f"  {entry.name:<48} {entry.size:>12,}  {status}")

    say()
    say(f"Extracted {recovered} intact tar member(s) to {tar_dir}")

    # 5. Also write a valid tar containing only the intact members, so the
    #    recovered data can be opened with ordinary tar tools.
    recovered_tar = os.path.join(outdir, "update_files.recovered.tar")
    with open(recovered_tar, "wb") as f:
        for entry in entries:
            end = entry.data_offset + entry.size
            if end > len(data) or entry.typeflag not in (b"0", b"\x00", b"7"):
                continue
            f.write(data[entry.header_offset:entry.header_offset + 512])
            f.write(data[entry.data_offset:end])
            pad = (-entry.size) % 512
            if pad:
                f.write(b"\x00" * pad)
        f.write(b"\x00" * 1024)
    say(f"Wrote intact-member tar: {recovered_tar}")

    # 6. Optionally, write the present tail of update_files.tar exactly as it
    #    appears (it starts in the middle of the lost entry's data).
    if ks_end and ks_end < len(data):
        partial = os.path.join(outdir, "update_files.tar.partial")
        with open(partial, "wb") as f:
            f.write(data[ks_end:])
        say(f"Wrote raw present tail : {partial}")

    # 7. Save the report.
    report_path = os.path.join(outdir, "report.txt")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(report) + "\n")
    print()
    print(f"Report written to {report_path}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv: Optional[Iterable[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Extract a PS3UPDAT.PUP or PS Vita PSP2UPDAT.PUP, "
                    "including the damaged PS3 0.90 DECR image.",
    )
    parser.add_argument(
        "pup", help="path to PS3UPDAT.PUP / PSP2UPDAT.PUP / PSVUPDAT.PUP")
    parser.add_argument(
        "-x", "--extract", metavar="DIR",
        help="extract to DIR (default: <pup>_extracted)",
    )
    parser.add_argument(
        "-l", "--list", action="store_true",
        help="only list the container contents; do not write files",
    )
    parser.add_argument(
        "-r", "--recursive", action="store_true",
        help="also unpack top-level .tar members of a normal PS3 PUP",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        with open(args.pup, "rb") as f:
            data = f.read()
    except OSError as exc:
        print(f"error: cannot read {args.pup}: {exc}", file=sys.stderr)
        return 1

    outdir = args.extract or (args.pup + "_extracted")

    ps3_error: Optional[ValueError] = None
    try:
        pup = parse_standard_pup(data)
    except ValueError as exc:
        pup = None
        ps3_error = exc

    if pup is not None:
        print("Standard PS3 PUP container")
        print(f"  package version : {pup.package_version}")
        print(f"  image version   : {pup.image_version}")
        print(f"  file count      : {pup.file_count}")
        print(f"  header length   : {pup.header_length}")
        print(f"  data length     : {pup.data_length}")
        print(f"  header HMAC     : {'OK' if pup.footer_ok else 'MISMATCH'}")
        if args.list:
            for pf in pup.files:
                print(f"  0x{pf.entry_id:03x} {pf.name:<18} "
                      f"offset 0x{pf.offset:08x} length {pf.length:,}")
            return 0
        try:
            extract_standard_pup(data, pup, outdir, args.recursive)
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(f"\nExtracted to {outdir}")
        return 0

    # Not a PS3 PUP.  Try the PS Vita / PSP2 layout.
    try:
        vita = parse_vita_pup(data)
    except ValueError:
        vita = None

    if vita is not None:
        print("PS Vita / PSP2 PUP container")
        print(f"  format version  : {vita.format_version}")
        print(f"  firmware version: 0x{vita.firmware_version:08X} "
              f"({format_vita_version(vita.firmware_version)})")
        print(f"  build number    : {vita.build_number}")
        print(f"  segment count   : {vita.file_count}")
        print(f"  data offset     : 0x{vita.data_offset:x}")
        print(f"  data length     : {vita.data_length:,}")
        if args.list:
            for vf in vita.files:
                print(f"  0x{vf.entry_id:04x} {vf.name:<24} "
                      f"offset 0x{vf.offset:08x} length {vf.length:,} "
                      f"flags 0x{vf.flags:x}")
            return 0
        try:
            extract_vita_pup(data, vita, outdir)
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(f"\nExtracted to {outdir}")
        print("Note: Vita .self/.wm/.as members are still encrypted/signed.")
        return 0

    # Not a standard PUP.  Is it the damaged 0.90 DECR image?
    if len(data) == DECR_090_TOTAL or looks_like_zero_key_keystream(data):
        if args.list:
            print("Damaged 0.90 DECR image (not a standard PUP container)")
            ks_end = find_keystream_end(data)
            print(f"  keystream prefix : {ks_end:,} bytes (0x{ks_end:x})")
            print("  top-level files  :")
            for entry_id, name, offset, length, _hash in DECR_090_FILES:
                print(f"    0x{entry_id:03x} {name:<18} "
                      f"offset 0x{offset:08x} length {length:,}")
            return 0
        try:
            recover_090_decr(data, outdir, args.recursive)
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        return 0

    print("error: not a PS3 PUP, PS Vita PUP, or the known 0.90 DECR image",
          file=sys.stderr)
    if ps3_error is not None:
        print(f"  PS3 parser : {ps3_error}", file=sys.stderr)
    print(f"  first 16 bytes: {data[:16].hex()}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
