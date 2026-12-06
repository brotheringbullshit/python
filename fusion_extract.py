#!/usr/bin/env python3
"""
fusion_extract.py - extract assets from Clickteam Fusion / MMF2 executables.

No external dependencies: everything (PE parsing, Fusion pack, chunk stream,
modified-RC4 decryption, zlib, LZ4 block decompression, PNG encoding, audio
sniffing) is implemented with the Python standard library.

Usage
-----
    python3 fusion_extract.py game.exe                 # extract next to the exe
    python3 fusion_extract.py game.exe -o out_dir
    python3 fusion_extract.py game.exe --list          # only print a summary
    python3 fusion_extract.py game.exe --chunks        # also dump decoded chunks

Supported layouts
-----------------
  * Windows EXE: PE overlay -> Fusion "pack" (optional) -> PAME/PAMU game data
  * Raw .ccn/.dat/.bin/.mfa-independent game data starting with PAME/PAMU

Output
------
    pack/       files embedded by the developer (DLLs, extensions, ...)
    images/     decoded sprites/backgrounds as PNG
    sounds/     sounds and music with sniffed extensions
    fonts/      font bank and TTF data
    binary/     "Binary files" data elements (chunk 8760)
    chunks/     decoded top-level chunks (with --chunks)
    manifest.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
import zlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

PACK_HEADER = 0x77777777
PACK_MAGIC = 0x12478749
GAME_HEADERS = (b"PAMU", b"PAME")
MAGIC_CHAR = 54

CHUNK_LAST = 32639
CHUNK_IMAGE_BANK = 26214
CHUNK_FONT_BANK = 26215
CHUNK_SOUND_BANK = 26216
CHUNK_MUSIC_BANK = 26217
CHUNK_IMAGE_HANDLES = 21845
CHUNK_FONT_HANDLES = 21846
CHUNK_SOUND_HANDLES = 21847
CHUNK_MUSIC_HANDLES = 21848
CHUNK_BINARY_FILES = 8760
CHUNK_TTF = 8793
CHUNK_NAME = 8740
CHUNK_AUTHOR = 8741
CHUNK_COPYRIGHT = 8763
CHUNK_EDITOR = 8750
CHUNK_TARGET = 8751
CHUNK_25_HEADERS = 8787

CHUNK_NAMES = {
    4386: "Preview", 8738: "MiniHeader", 8739: "Header", 8740: "Name",
    8741: "Author", 8742: "Menu", 8743: "Extension Path", 8744: "Extensions",
    8745: "Frame Items", 8746: "Global Events", 8747: "Frame Handles",
    8748: "Extension Data", 8749: "Additional Extension", 8750: "Editor Filename",
    8751: "Target Filename", 8752: "App Docs", 8753: "Other Extensions",
    8754: "Global Values", 8755: "Global Strings", 8756: "Extension List",
    8757: "Icon", 8758: "Is Demo", 8759: "Serial Number", 8760: "Binary Files",
    8761: "Menu Images", 8762: "About Text", 8763: "Copyright",
    8764: "Global Value Names", 8765: "Global String Names",
    8766: "Movement Extensions", 8767: "Frame Items 2", 8768: "Exe Only",
    8770: "Protection", 8771: "Shaders", 8773: "Extended Header",
    8774: "Spacer", 8775: "Frame Offset", 8779: "Android Menu",
    8787: "2.5+ Object Headers", 8788: "2.5+ Object Names",
    8789: "2.5+ Object Shaders", 8790: "2.5+ Object Properties",
    8792: "Font Info", 8793: "TTF Fonts", 8794: "Shaders",
    13107: "Frame", 13108: "Frame Header", 13109: "Frame Name",
    13112: "Frame Item Instances", 13117: "Frame Events", 13121: "Frame Layers",
    17476: "Object Info Header", 17477: "Object Info Name",
    17478: "Object Common", 21845: "Image Handles", 21846: "Font Handles",
    21847: "Sound Handles", 21848: "Music Handles", 26213: "Bank Offsets",
    26214: "Images", 26215: "Fonts", 26216: "Sounds", 26217: "Music",
    32639: "Last",
}

# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------


class ExtractError(ValueError):
    """Raised when the input is not a supported Fusion file."""


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def i16(b, o):
    return struct.unpack_from("<h", b, o)[0]


def i32(b, o):
    return struct.unpack_from("<i", b, o)[0]


def safe_name(name: str, fallback: str = "entry.bin") -> str:
    name = name.replace("/", "_").replace("\\", "_").replace("\x00", "")
    name = "".join(c if (c.isalnum() or c in " .-_()[]{}!+") else "_"
                   for c in name).strip(" .")
    return name or fallback


def human(n: int) -> str:
    if n >= 1 << 30:
        return f"{n / (1 << 30):.2f} GiB"
    if n >= 1 << 20:
        return f"{n / (1 << 20):.2f} MiB"
    if n >= 1 << 10:
        return f"{n / (1 << 10):.1f} KiB"
    return f"{n} B"


def zlib_inflate(data: bytes, limit: int = 1 << 30) -> bytes:
    """Decompress a zlib stream, with a cheap output-size guard."""
    obj = zlib.decompressobj()
    out = obj.decompress(data, limit)
    if not obj.eof and len(out) >= limit:
        raise ValueError("zlib stream exceeded limit")
    return out


def read_yuniversal(data: bytes, pos: int, unicode: bool,
                    max_len: int = 4096) -> Tuple[str, int]:
    """Fusion's UTF-16 (PAMU) / ASCII (PAME) NUL-terminated string."""
    out = []
    step = 2 if unicode else 1
    end = min(len(data), pos + max_len * step)
    while pos + step <= end:
        if unicode:
            ch = u16(data, pos)
            pos += 2
        else:
            ch = data[pos]
            pos += 1
        if ch == 0:
            break
        out.append(chr(ch))
    return "".join(out), pos


# ---------------------------------------------------------------------------
# LZ4 block decompression (Fusion 2.5+ image payloads)
# ---------------------------------------------------------------------------


def lz4_block_decompress(src: bytes, expected: int = 0) -> bytes:
    out = bytearray()
    ip, n = 0, len(src)
    while ip < n:
        token = src[ip]
        ip += 1
        lit = token >> 4
        if lit == 15:
            while True:
                if ip >= n:
                    raise ValueError("truncated LZ4 literal length")
                extra = src[ip]
                ip += 1
                lit += extra
                if extra != 255:
                    break
        if ip + lit > n:
            raise ValueError("truncated LZ4 literals")
        out += src[ip:ip + lit]
        ip += lit
        if ip == n:
            break
        if ip + 2 > n:
            raise ValueError("truncated LZ4 match offset")
        off = src[ip] | (src[ip + 1] << 8)
        ip += 2
        if off == 0 or off > len(out):
            raise ValueError(f"invalid LZ4 match offset {off}")
        match = (token & 15) + 4
        if (token & 15) == 15:
            while True:
                if ip >= n:
                    raise ValueError("truncated LZ4 match length")
                extra = src[ip]
                ip += 1
                match += extra
                if extra != 255:
                    break
        start = len(out) - off
        # byte-by-byte copy is required: matches may overlap the output tail
        for k in range(match):
            out.append(out[start + k])
    if expected and len(out) != expected:
        raise ValueError(f"LZ4 size mismatch: {len(out)} != {expected}")
    return bytes(out)


# ---------------------------------------------------------------------------
# PNG writer
# ---------------------------------------------------------------------------


def png_chunk(tag: bytes, payload: bytes) -> bytes:
    return (struct.pack(">I", len(payload)) + tag + payload +
            struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF))


def encode_png(width: int, height: int, rgba: bytes) -> bytes:
    stride = width * 4
    if len(rgba) < stride * height:
        raise ValueError("short RGBA buffer")
    raw = bytearray((stride + 1) * height)
    for y in range(height):
        s = y * stride
        d = y * (stride + 1)
        raw[d] = 0  # filter: None
        raw[d + 1:d + 1 + stride] = rgba[s:s + stride]
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr) +
            png_chunk(b"IDAT", zlib.compress(bytes(raw), 6)) +
            png_chunk(b"IEND", b""))


# ---------------------------------------------------------------------------
# bitmap decoding
# ---------------------------------------------------------------------------


def _align(v: int, a: int) -> int:
    return v if v % a == 0 else v + (a - v % a)


def _gather_rows(data: bytes, height: int, row_bytes: int,
                 stride: int) -> bytes:
    need = (height - 1) * stride + row_bytes
    if need > len(data):
        raise ValueError("bitmap truncated")
    if stride == row_bytes:
        return data[:height * row_bytes]
    return b"".join(data[y * stride:y * stride + row_bytes]
                    for y in range(height))


def _pick_stride(data_len: int, height: int, row_bytes: int,
                 align: int = 2) -> int:
    candidates = list(dict.fromkeys(
        [_align(row_bytes, align), _align(row_bytes, 4), row_bytes]))
    for s in candidates:
        if s * height == data_len:
            return s
    for s in candidates:
        if (height - 1) * s + row_bytes <= data_len:
            return s
    return candidates[0]


def _rle_decompress(data: bytes, unit: int, max_bytes: int) -> Tuple[bytes, int]:
    out = bytearray()
    pos, n = 0, len(data)
    while pos < n:
        cmd = data[pos]
        pos += 1
        if cmd == 0:
            break
        if cmd > 128:
            count = cmd - 128
            need = count * unit
            if pos + need > n:
                avail = (n - pos) // unit
                out += data[pos:pos + avail * unit]
                pos = n
                break
            out += data[pos:pos + need]
            pos += need
        else:
            if pos + unit > n:
                break
            out += data[pos:pos + unit] * cmd
            pos += unit
        if max_bytes and len(out) >= max_bytes:
            if pos < n and data[pos] == 0:
                pos += 1
            break
    return bytes(out), pos


def _and_bytes(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "little") &
            int.from_bytes(b, "little")).to_bytes(len(a), "little")


def _read_alpha(data: bytes, width: int, height: int, pos: int) -> Optional[bytes]:
    buf = data[pos:] if pos else data
    if not buf:
        return None
    for align in (4, 2, 1):
        stride = _align(width, align)
        if stride * height == len(buf):
            return _gather_rows(buf, height, width, stride)
    for align in (4, 2, 1):
        stride = _align(width, align)
        if (height - 1) * stride + width <= len(buf):
            return _gather_rows(buf, height, width, stride)
    return None


def decode_bitmap(width: int, height: int, mode: int, flags: int,
                  body: bytes, transparent: Optional[bytes]) -> Optional[bytes]:
    """Turn a Fusion pixel payload into RGBA bytes for encode_png()."""
    if width <= 0 or height <= 0 or not body or (flags & 0x08):
        return None
    mode &= 0xFF
    bpp_map = {0: 4, 3: 1, 4: 3, 6: 2, 7: 2, 8: 4, 16: 4}
    bpp = bpp_map.get(mode)
    if bpp is None:
        return None

    alpha_plane = None
    color_data = body
    used = 0
    if flags & 0x07:
        unit = 3 if (flags & 0x04) else (2 if (flags & 0x02) else 1)
        color_data, used = _rle_decompress(
            body, unit, _align(width * bpp, 4) * height)
        if len(color_data) < width * height * bpp:
            return None
        if flags & 0x10:
            alpha_plane, _ = _rle_decompress(
                body[used:], 1, _align(width, 4) * height)

    n = width * height
    if mode in (8, 16, 0):
        row_bytes = width * 4
        stride = _pick_stride(len(color_data), height, row_bytes, 4)
        # gather_rows gives B,G,R,A; swap to R,G,B,A
        pixels = bytearray(_gather_rows(color_data, height, row_bytes, stride))
        pixels[0::4], pixels[2::4] = pixels[2::4], pixels[0::4]
        rgba = bytes(pixels)
        used = stride * height
    elif mode == 4:
        row_bytes = width * 3
        stride = _pick_stride(len(color_data), height, row_bytes, 2)
        rows = _gather_rows(color_data, height, row_bytes, stride)
        rgba = bytearray(n * 4)
        rgba[0::4] = rows[2::3]
        rgba[1::4] = rows[1::3]
        rgba[2::4] = rows[0::3]
        rgba[3::4] = b"\xff" * n
        rgba = bytes(rgba)
        used = stride * height
    elif mode in (6, 7):
        row_bytes = width * 2
        stride = _pick_stride(len(color_data), height, row_bytes, 2)
        rows = _gather_rows(color_data, height, row_bytes, stride)
        lo, hi = rows[0::2], rows[1::2]
        rgba = bytearray(n * 4)
        if mode == 6:  # 5-5-5
            rgba[0::4] = bytes((v << 1) & 0xF8 for v in hi)
            rgba[1::4] = bytes(((v & 0xE0) >> 2) | ((w & 0x03) << 6)
                               for v, w in zip(lo, hi))
        else:  # 5-6-5
            rgba[0::4] = bytes(v & 0xF8 for v in hi)
            rgba[1::4] = bytes(((v & 0xE0) >> 3) | ((w & 0x07) << 5)
                               for v, w in zip(lo, hi))
        rgba[2::4] = bytes((v & 0x1F) << 3 for v in lo)
        rgba[3::4] = b"\xff" * n
        rgba = bytes(rgba)
        used = stride * height
    else:  # mode 3, 8-bit palette not provided -> grayscale fallback
        stride = _pick_stride(len(color_data), height, width, 2)
        rows = _gather_rows(color_data, height, width, stride)
        rgba = bytearray(n * 4)
        rgba[0::4] = rows
        rgba[1::4] = rows
        rgba[2::4] = rows
        rgba[3::4] = b"\xff" * n
        rgba = bytes(rgba)
        used = stride * height

    arr = bytearray(rgba)
    if flags & 0x10:  # separate alpha plane
        alpha = alpha_plane if alpha_plane is not None else _read_alpha(
            color_data, width, height, used)
        if alpha is not None and len(alpha) >= n:
            arr[3::4] = alpha[:n]
    elif flags & 0x80:  # stored alpha channel is authoritative
        pass
    elif transparent is not None and len(transparent) >= 3:
        tr, tg, tb = transparent[0], transparent[1], transparent[2]
        eq = bytes(0xFF if v == 0 else 0 for v in range(256))
        mask = _and_bytes(_and_bytes(
            arr[0::4].translate(bytes(0xFF if v == tr else 0 for v in range(256))),
            arr[1::4].translate(bytes(0xFF if v == tg else 0 for v in range(256)))),
            arr[2::4].translate(bytes(0xFF if v == tb else 0 for v in range(256))))
        arr[3::4] = bytes(0 if m else 255 for m in mask)
    return bytes(arr)


# ---------------------------------------------------------------------------
# container parsing
# ---------------------------------------------------------------------------


def find_overlay(data: bytes) -> int:
    """Return the file offset where the PE sections end (Fusion overlay)."""
    if len(data) < 64 or data[:2] != b"MZ":
        raise ExtractError("not a PE executable (no MZ header)")
    lfa = u32(data, 0x3C)
    if lfa + 24 > len(data) or data[lfa:lfa + 4] != b"PE\x00\x00":
        raise ExtractError("no PE header found")
    count = u16(data, lfa + 6)
    opt_size = u16(data, lfa + 20)
    pos = lfa + 24 + opt_size
    extra = None
    overlay = 0
    for _ in range(count):
        if pos + 40 > len(data):
            raise ExtractError("truncated PE section table")
        section = data[pos:pos + 8].split(b"\0", 1)[0].decode("latin-1", "replace")
        raw_size, raw_ptr = u32(data, pos + 16), u32(data, pos + 20)
        overlay = max(overlay, raw_ptr + raw_size)
        if section == ".extra":
            extra = raw_ptr
        pos += 40
    start = extra if extra is not None else overlay
    if not 0 < start < len(data):
        raise ExtractError("pack/overlay offset outside file")
    return start


@dataclass
class PackFile:
    name: str
    data: bytes
    compressed: bool = False


@dataclass
class GameData:
    offset: int
    magic: str
    unicode: bool
    runtime: int
    subversion: int
    product: int
    build: int
    chunks: list = field(default_factory=list)


def _game_header_ok(data: bytes, off: int) -> bool:
    if off < 0 or off + 16 > len(data) or data[off:off + 4] not in GAME_HEADERS:
        return False
    runtime = u16(data, off + 4)
    build = i32(data, off + 12)
    return 0x200 <= runtime <= 0x500 and 0 < build <= 9999


def read_pack(data: bytes, start: int) -> Tuple[List[PackFile], Optional[GameData]]:
    """Parse a Fusion pack; returns (files, game_data)."""
    if start + 36 > len(data):
        return [], None
    if u32(data, start) != PACK_HEADER or u32(data, start + 4) != PACK_MAGIC:
        return [], None
    header_size = u32(data, start + 8)
    data_size = u32(data, start + 12)
    if header_size != 32 or data_size < 64 or start + data_size > len(data):
        return [], None
    magic_off = start + data_size - 32
    if data[magic_off:magic_off + 4] not in GAME_HEADERS:
        return [], None
    unicode = data[magic_off:magic_off + 4] == b"PAMU"
    count = u32(data, start + 28)
    if count > 4096:
        return [], None

    files: List[PackFile] = []
    pos = start + 32
    end = magic_off
    for _ in range(count):
        if pos + 2 > end:
            break
        name_len = u16(data, pos)
        pos += 2
        width = 2 if unicode else 1
        if pos + name_len * width + 8 > end:
            break
        raw_name = data[pos:pos + name_len * width]
        name = (raw_name.decode("utf-16-le", "replace") if unicode
                else raw_name.decode("utf-8", "replace"))
        pos += name_len * width
        size = i32(data, pos + 4)
        pos += 8
        if size < 0 or pos + size > end:
            break
        marker = data[pos:pos + 2]
        if marker == b"\xf8\xd9":  # 0xD9F8 sentinel: zlib payload follows
            comp = data[pos + 2:pos + 2 + size]
            try:
                payload = zlib_inflate(comp)
                files.append(PackFile(name, payload, True))
            except zlib.error:
                files.append(PackFile(name, data[pos:pos + 2 + size]))
            pos += 2 + size
        elif marker in (b"\x78\xda", b"\x78\x9c", b"\x78\x01", b"\x78\x5e"):
            try:
                files.append(PackFile(name, zlib_inflate(data[pos:pos + size]), True))
            except zlib.error:
                files.append(PackFile(name, data[pos:pos + size]))
            pos += size
        else:
            files.append(PackFile(name, data[pos:pos + size]))
            pos += size

    gd = None
    if _game_header_ok(data, magic_off):
        gd = _parse_game_header(data, magic_off)
    return files, gd


def _parse_game_header(data: bytes, off: int) -> GameData:
    magic = data[off:off + 4].decode("ascii")
    return GameData(
        offset=off,
        magic=magic,
        unicode=magic == "PAMU",
        runtime=u16(data, off + 4),
        subversion=u16(data, off + 6),
        product=i32(data, off + 8),
        build=i32(data, off + 12),
    )


def find_game_data(data: bytes, overlay: int,
                   pack_game: Optional[GameData]) -> GameData:
    if pack_game is not None:
        return pack_game
    candidates = []
    if overlay < len(data):
        candidates.append(overlay)
        # some packs put the magic at start+dataSize instead of -32
        if u32(data, overlay) == PACK_HEADER:
            ds = u32(data, overlay + 12)
            candidates.append(overlay + ds)
    for magic in GAME_HEADERS:
        pos = data.find(magic)
        while pos >= 0:
            candidates.append(pos)
            pos = data.find(magic, pos + 1)
    for off in candidates:
        if _game_header_ok(data, off):
            return _parse_game_header(data, off)
    raise ExtractError("no PAME/PAMU Fusion game data found")


@dataclass
class Chunk:
    id: int
    flags: int
    size: int
    raw: bytes
    offset: int


def read_chunks(data: bytes, gd: GameData) -> List[Chunk]:
    pos = gd.offset + 16
    chunks: List[Chunk] = []
    while pos + 8 <= len(data):
        cid, flags = i16(data, pos), i16(data, pos + 2)
        size = i32(data, pos + 4)
        if cid == CHUNK_LAST:
            break
        if size < 0 or size > len(data) - pos - 8:
            raise ExtractError(f"chunk {cid} at {pos:#x} has bad size {size}")
        chunks.append(Chunk(cid, flags, size, data[pos + 8:pos + 8 + size], pos))
        pos += 8 + size
    gd.chunks = chunks
    return chunks


# ---------------------------------------------------------------------------
# chunk decryption (modified RC4)
# ---------------------------------------------------------------------------


def _rot8(v: int) -> int:
    return ((v << 7) | (v >> 1)) & 0xFF


def _key_string(text: str) -> bytes:
    out = bytearray()
    for ch in text:
        c = ord(ch)
        if c & 0xFF:
            out.append(c & 0xFF)
        if (c >> 8) & 0xFF:
            out.append((c >> 8) & 0xFF)
    return bytes(out)


def make_key(s1: str, s2: str, s3: str) -> bytes:
    data = bytearray((_key_string(s1) + _key_string(s2) + _key_string(s3))[:254])
    n = len(data)
    data.extend(b"\0" * (256 - n))
    last, v = MAGIC_CHAR, MAGIC_CHAR
    for i in range(n + 1):
        v = _rot8(v)
        data[i] ^= v
        last = (last + data[i] * ((v & 1) + 2)) & 0xFF
    data[n + 1] = last
    return bytes(data)


def init_table(key: bytes) -> bytes:
    buf = bytearray(range(256))
    accum = h = MAGIC_CHAR
    never_reset = True
    j = k = 0
    for i in range(256):
        h = _rot8(h)
        if never_reset:
            accum = (accum + (2 if (h & 1) == 0 else 3)) & 0xFF
            accum = (accum * key[k]) & 0xFF
        if h == key[k]:
            h = _rot8(MAGIC_CHAR)
            k = 0
            never_reset = False
        j = (j + ((h ^ key[k]) + buf[i])) & 0xFF
        buf[i], buf[j] = buf[j], buf[i]
        k = (k + 1) & 0xFF
    return bytes(buf)


class Keystream:
    def __init__(self, table: bytes):
        self.table = list(table)
        self.i = self.j = 0
        self.buf = bytearray()

    def grow(self, n: int) -> bytearray:
        s = self.table
        while len(self.buf) < n:
            self.i = (self.i + 1) & 0xFF
            si = s[self.i]
            self.j = (self.j + si) & 0xFF
            sj = s[self.j]
            s[self.i], s[self.j] = sj, si
            self.buf.append(s[(si + sj) & 0xFF])
        return self.buf


def _xor(data: bytes, stream: bytearray, offset: int = 0) -> bytes:
    if not data:
        return b""
    key = stream[offset:offset + len(data)]
    return (int.from_bytes(data, "little") ^
            int.from_bytes(key, "little")).to_bytes(len(data), "little")


class Decryptor:
    def __init__(self, build: int, unicode: bool):
        self.build = build
        self.unicode = unicode
        self._stream: Optional[Keystream] = None
        self._material: Optional[Tuple[str, str, str]] = None

    def configure(self, name: str, copyright_: str, editor: str) -> None:
        material = (name or "", copyright_ or "", editor or "")
        if material == self._material:
            return
        self._material = material
        if self.build > 284:
            key = make_key(material[0], material[1], material[2])
        else:
            key = make_key(material[2], material[0], material[1])
        self._stream = Keystream(init_table(key))

    def decode(self, chunk: Chunk) -> Optional[bytes]:
        if self._stream is None:
            return None
        try:
            if chunk.flags == 2:
                return _xor(chunk.raw, self._stream.grow(len(chunk.raw)))
            if chunk.flags == 3:
                if len(chunk.raw) < 8:
                    return None
                data = bytearray(chunk.raw[4:])  # skip decompSize
                if (chunk.id & 1) == 1 and self.build > 284:
                    data[0] ^= (chunk.id & 0xFF) ^ (chunk.id >> 8)
                stream = self._stream.grow(len(data))
                data = bytearray(_xor(bytes(data), stream))
                if len(data) < 4:
                    return None
                comp = u32(data, 0)
                if comp > len(data) - 4:
                    return None
                return zlib_inflate(bytes(data[4:4 + comp]))
        except Exception:
            return None
        return None


def decode_chunk(chunk: Chunk, dec: Decryptor) -> Optional[bytes]:
    try:
        if chunk.flags == 0:
            return chunk.raw
        if chunk.flags == 1:
            if len(chunk.raw) < 8:
                return None
            comp = u32(chunk.raw, 4)
            if comp > len(chunk.raw) - 8:
                return None
            return zlib_inflate(chunk.raw[8:8 + comp])
        if chunk.flags in (2, 3):
            return dec.decode(chunk)
    except Exception:
        return None
    return None


# ---------------------------------------------------------------------------
# asset banks
# ---------------------------------------------------------------------------


def extract_images(payload: bytes, build: int, two_five_plus: bool,
                   outdir: str, manifest: dict) -> Tuple[int, int]:
    """Return (image_count, failures)."""
    os.makedirs(outdir, exist_ok=True)
    count = i32(payload, 0)
    if count < 0 or count > 100000:
        raise ValueError(f"implausible image count {count}")
    entries: List[dict] = []
    pos = 4
    failures = 0

    for idx in range(count):
        try:
            if two_five_plus:
                h = i32(payload, pos) - 1
                checksum, refs, _unknown, data_size = struct.unpack_from(
                    "<4i", payload, pos + 4)
                o = pos + 20
                w, hgt = struct.unpack_from("<hh", payload, o); o += 4
                mode, flags = payload[o], payload[o + 1]; o += 4
                hx, hy, ax, ay = struct.unpack_from("<4h", payload, o); o += 8
                trans = payload[o:o + 4]; o += 4
                decomp = i32(payload, o); o += 4
                raw = payload[o:o + max(data_size - 4, 0)]
                if not (0 < w <= 32767 and 0 < hgt <= 32767):
                    raise ValueError("implausible dimensions")
                pixels = lz4_block_decompress(raw, decomp)
                body = pixels
                flags &= ~0x08
            else:
                h = i32(payload, pos)
                if build >= 284 and h > 0:
                    h -= 1
                decomp, comp = i32(payload, pos + 4), i32(payload, pos + 8)
                inner = zlib_inflate(payload[pos + 12:pos + 12 + comp])
                o = 0
                checksum, refs, data_size = struct.unpack_from("<3i", inner, o); o += 12
                w, hgt = struct.unpack_from("<hh", inner, o); o += 4
                mode, flags = inner[o], inner[o + 1]; o += 4
                hx, hy, ax, ay = struct.unpack_from("<4h", inner, o); o += 8
                trans = inner[o:o + 4]; o += 4
                body = inner[o:o + max(data_size, 0)]
                flags &= ~0x08
                o += max(data_size, 0)
                pos += 12 + comp
            rgba = decode_bitmap(w, hgt, mode, flags, body, trans)
            base = f"{max(h, 0):04d}"
            path = f"images/{base}.png"
            if rgba is not None:
                with open(os.path.join(outdir, base + ".png"), "wb") as fh:
                    fh.write(encode_png(w, hgt, rgba))
                ok = True
            else:
                # keep unrecognised graphic modes as raw pixel data
                path = f"images/{base}.raw"
                with open(os.path.join(outdir, base + ".raw"), "wb") as fh:
                    fh.write(body)
                ok = False
            entries.append({
                "handle": h, "width": w, "height": hgt, "mode": mode,
                "flags": flags, "checksum": checksum, "references": refs,
                "hotspot": [hx, hy], "action": [ax, ay],
                "file": path, "decoded": ok,
            })
            if two_five_plus:
                pos = o + max(data_size - 4, 0)  # skip the LZ4 payload
        except Exception as exc:
            failures += 1
            entries.append({"index": idx, "error": str(exc)})
            # try to recover alignment for the next item when possible
            if two_five_plus:
                try:
                    ds = i32(payload, pos + 16)
                    pos = pos + 20 + max(ds - 4, 0)
                except Exception:
                    break
            else:
                break
    manifest["images"] = entries
    return count, failures


def sniff_audio(data: bytes, name: str) -> str:
    if data[:3] == b"ID3" or (len(data) > 10 and
                             data[0] == 0xFF and (data[1] & 0xE0) == 0xE0):
        return ".mp3"
    if data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return ".wav"
    if data[:4] == b"OggS":
        return ".ogg"
    if data[:4] == b"fLaC":
        return ".flac"
    if data[:4] == b"FORM":
        return ".aiff"
    if len(data) > 12 and data[4:8] == b"ftyp":
        return ".m4a"
    if data[:4] == b"IMPM":
        return ".it"
    if data[:17] == b"Extended Module: ":
        return ".xm"
    if len(data) > 0x2C and data[0x2A:0x2C] == b"SCRM":
        return ".s3m"
    if len(data) > 0x438 and data[0x438:0x43A] in (b"M.K.", b"M!K!"):
        return ".mod"
    if data[:4] == b"RIFF" and data[8:12] == b"AVI ":
        return ".avi"
    return ".bin"


def _zlib_block(data: bytes, pos: int) -> Tuple[bytes, int]:
    """[decompSize][compSize][zlib] block (returns decompressed, new pos)."""
    decomp, comp = i32(data, pos), i32(data, pos + 4)
    if comp < 0 or pos + 8 + comp > len(data):
        raise ValueError("bad compressed block size")
    out = zlib_inflate(data[pos + 8:pos + 8 + comp])
    if decomp and len(out) != decomp:
        pass  # tolerate size mismatches
    return out, pos + 8 + comp


def extract_sounds(payload: bytes, outdir: str, manifest: dict) -> Tuple[int, int]:
    os.makedirs(outdir, exist_ok=True)
    count = i32(payload, 0)
    if count < 0 or count > 100000:
        raise ValueError(f"implausible sound count {count}")
    pos = 4
    entries = []
    failures = 0
    for idx in range(count):
        try:
            h = u32(payload, pos) - 1
            checksum, refs, decomp = struct.unpack_from("<ii i", payload, pos + 4)
            flags = payload[pos + 16]              # + 3 skipped bytes
            reserved = i32(payload, pos + 20)      # noqa: F841 (unused)
            name_len = i32(payload, pos + 24)
            pos += 28
            if flags != 33:
                comp = i32(payload, pos)
                pos += 4
                if comp < 0 or pos + comp > len(payload):
                    raise ValueError("bad sound compressed size")
                unpacked = zlib_inflate(payload[pos:pos + comp])
                pos += comp
            else:
                unpacked = payload[pos:pos + max(decomp, 0)]
                pos += max(decomp, 0)
            name = (unpacked[:name_len * 2].decode("utf-16-le", "replace")
                    .strip("\x00") if name_len > 0 else "")
            audio = unpacked[name_len * 2:] if flags != 33 else unpacked
            ext = sniff_audio(audio, name)
            fname = f"{max(h, 0):02d}_{safe_name(name, f'sound{max(h, 0)}')}{ext}"
            with open(os.path.join(outdir, fname), "wb") as fh:
                fh.write(audio)
            entries.append({"handle": h, "name": name, "flags": flags,
                            "size": len(audio), "extension": ext, "file": fname})
        except Exception as exc:
            failures += 1
            entries.append({"index": idx, "error": str(exc)})
            break
    manifest["sounds"] = entries
    return count, failures


def extract_fonts(payload: bytes, outdir: str, manifest: dict) -> int:
    os.makedirs(outdir, exist_ok=True)
    count = i32(payload, 0)
    pos = 4
    entries = []
    for _ in range(max(count, 0)):
        try:
            h = u32(payload, pos)
            body, pos = _zlib_block(payload, pos + 4)
            fname = f"font_{h}.bin"
            with open(os.path.join(outdir, fname), "wb") as fh:
                fh.write(body)
            entries.append({"handle": h, "size": len(body), "file": fname})
        except Exception as exc:
            entries.append({"error": str(exc)})
            break
    manifest["fonts"] = entries
    return len(entries)


def extract_music(payload: bytes, outdir: str, manifest: dict) -> int:
    os.makedirs(outdir, exist_ok=True)
    count = i32(payload, 0)
    pos = 4
    entries = []
    for _ in range(max(count, 0)):
        try:
            h = i32(payload, pos)
            body, pos = _zlib_block(payload, pos + 4)
            ext = sniff_audio(body, "")
            fname = f"music_{max(h, 0)}{ext}"
            with open(os.path.join(outdir, fname), "wb") as fh:
                fh.write(body)
            entries.append({"handle": h, "size": len(body), "file": fname})
        except Exception as exc:
            entries.append({"error": str(exc)})
            break
    manifest["music"] = entries
    return len(entries)


def extract_ttf(payload: bytes, outdir: str, manifest: dict) -> int:
    os.makedirs(outdir, exist_ok=True)
    entries = []
    pos = 0
    i = 0
    while pos + 8 <= len(payload):
        try:
            body, pos = _zlib_block(payload, pos)
            fname = f"font_{i}.ttf"
            with open(os.path.join(outdir, fname), "wb") as fh:
                fh.write(body)
            entries.append({"file": fname, "size": len(body)})
            i += 1
        except Exception:
            break
    manifest["ttf"] = entries
    return len(entries)


def extract_binary_files(payload: bytes, outdir: str, manifest: dict,
                         unicode: bool) -> int:
    os.makedirs(outdir, exist_ok=True)
    count = i32(payload, 0)
    pos = 4
    entries = []
    for _ in range(max(count, 0)):
        try:
            name_len = u16(payload, pos)
            pos += 2
            if unicode:
                name = payload[pos:pos + name_len * 2].decode(
                    "utf-16-le", "replace").strip("\x00")
                pos += name_len * 2
            else:
                name = payload[pos:pos + name_len].decode(
                    "utf-8", "replace").strip("\x00")
                pos += name_len
            data_len = i32(payload, pos)
            pos += 4
            if data_len < 0 or pos + data_len > len(payload):
                raise ValueError("bad binary file size")
            fname = safe_name(name, "binary.bin")
            with open(os.path.join(outdir, fname), "wb") as fh:
                fh.write(payload[pos:pos + data_len])
            pos += data_len
            entries.append({"name": name, "size": data_len, "file": fname})
        except Exception as exc:
            entries.append({"error": str(exc)})
            break
    manifest["binary_files"] = entries
    return len(entries)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------


def extract(exe_path: str, out_dir: str, dump_chunks: bool = False,
            verbose: bool = False) -> dict:
    with open(exe_path, "rb") as fh:
        data = fh.read()

    is_exe = data[:2] == b"MZ"
    overlay = find_overlay(data) if is_exe else 0
    pack, pack_game = read_pack(data, overlay) if is_exe else ([], None)
    gd = find_game_data(data, overlay, pack_game)
    chunks = read_chunks(data, gd)
    two_five_plus = any(c.id == CHUNK_25_HEADERS for c in chunks)

    dec = Decryptor(gd.build, gd.unicode)
    decoded: Dict[int, bytes] = {}
    # Decode string chunks first so the decryption key can be derived.
    strings = {}
    for c in chunks:
        if c.id in (CHUNK_NAME, CHUNK_AUTHOR, CHUNK_COPYRIGHT,
                    CHUNK_EDITOR, CHUNK_TARGET) and c.flags in (0, 1):
            raw = decode_chunk(c, dec)
            if raw is not None:
                s, _ = read_yuniversal(raw, 0, gd.unicode)
                strings[c.id] = s
    dec.configure(strings.get(CHUNK_NAME, ""),
                  strings.get(CHUNK_COPYRIGHT, ""),
                  strings.get(CHUNK_EDITOR, ""))

    decoded_list = [decode_chunk(c, dec) for c in chunks]
    decoded = {c.id: raw for c, raw in zip(chunks, decoded_list)
               if raw is not None}

    os.makedirs(out_dir, exist_ok=True)
    pack_dir = os.path.join(out_dir, "pack")
    if pack:
        os.makedirs(pack_dir, exist_ok=True)
        for f in pack:
            with open(os.path.join(pack_dir, safe_name(f.name)), "wb") as fh:
                fh.write(f.data)

    chunk_dir = os.path.join(out_dir, "chunks")
    if dump_chunks:
        os.makedirs(chunk_dir, exist_ok=True)
        for index, (c, raw) in enumerate(zip(chunks, decoded_list)):
            if c.id in (CHUNK_IMAGE_BANK, CHUNK_SOUND_BANK, CHUNK_FONT_BANK,
                        CHUNK_MUSIC_BANK):
                continue  # banks are extracted below, no need to duplicate
            if raw is None:
                continue
            label = CHUNK_NAMES.get(c.id, "unknown").replace(" ", "_")
            name = f"{index:03d}_{c.id:05d}_{label}.bin"
            with open(os.path.join(chunk_dir, name), "wb") as fh:
                fh.write(raw)

    manifest: dict = {
        "source": os.path.abspath(exe_path),
        "md5": hashlib.md5(data).hexdigest(),
        "size": len(data),
        "engine": "Clickteam Fusion 2.5 / MMF2",
        "format": gd.magic,
        "unicode": gd.unicode,
        "runtime_version": gd.runtime,
        "runtime_subversion": gd.subversion,
        "product_version": gd.product,
        "build": gd.build,
        "game_name": strings.get(CHUNK_NAME, ""),
        "author": strings.get(CHUNK_AUTHOR, ""),
        "copyright": strings.get(CHUNK_COPYRIGHT, ""),
        "editor_filename": strings.get(CHUNK_EDITOR, ""),
        "target_filename": strings.get(CHUNK_TARGET, ""),
        "two_five_plus_objects": two_five_plus,
        "pack_files": [
            {"name": f.name, "size": len(f.data), "compressed": f.compressed}
            for f in pack
        ],
        "chunks": [
            {"id": c.id, "name": CHUNK_NAMES.get(c.id, "unknown"),
             "flags": c.flags, "size": c.size, "offset": hex(c.offset)}
            for c in chunks
        ],
        "frames": sum(1 for c in chunks if c.id == 13107),
    }

    def bank(cid):
        c = next((c for c in chunks if c.id == cid), None)
        return decoded.get(cid) if c is not None else None

    failures = 0
    ib = bank(CHUNK_IMAGE_BANK)
    if ib:
        n, f = extract_images(ib, gd.build, two_five_plus,
                              os.path.join(out_dir, "images"), manifest)
        failures += f
        if verbose:
            print(f"  images:   {n - f}/{n} decoded")
    sb = bank(CHUNK_SOUND_BANK)
    if sb:
        n, f = extract_sounds(sb, os.path.join(out_dir, "sounds"), manifest)
        failures += f
        if verbose:
            print(f"  sounds:   {n - f}/{n} extracted")
    fb = bank(CHUNK_FONT_BANK)
    if fb:
        n = extract_fonts(fb, os.path.join(out_dir, "fonts"), manifest)
        if verbose:
            print(f"  fonts:    {n} extracted")
    mb = bank(CHUNK_MUSIC_BANK)
    if mb:
        n = extract_music(mb, os.path.join(out_dir, "music"), manifest)
        if verbose:
            print(f"  music:    {n} extracted")
    tb = decoded.get(CHUNK_TTF)
    if tb:
        n = extract_ttf(tb, os.path.join(out_dir, "fonts"), manifest)
        if verbose:
            print(f"  TTF:      {n} extracted")
    bb = bank(CHUNK_BINARY_FILES)
    if bb:
        n = extract_binary_files(bb, os.path.join(out_dir, "binary"),
                                 manifest, gd.unicode)
        if verbose:
            print(f"  binary:   {n} extracted")

    manifest["failures"] = failures
    with open(os.path.join(out_dir, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, ensure_ascii=False)
    return manifest


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Extract assets from Clickteam Fusion / MMF2 executables.")
    ap.add_argument("exe", nargs="?", default=None,
                    help="path to the game .exe (or raw PAME/PAMU data)")
    ap.add_argument("-o", "--out", default=None,
                    help="output directory (default: <exe>_extracted)")
    ap.add_argument("--list", action="store_true",
                    help="only print a summary, write nothing")
    ap.add_argument("--chunks", action="store_true",
                    help="also dump decoded top-level chunks")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)

    exe = args.exe
    if exe is None:
        candidates = [f for f in os.listdir(".") if f.lower().endswith(".exe")]
        if len(candidates) != 1:
            ap.error("give the path to the game .exe")
        exe = candidates[0]
    if not os.path.isfile(exe):
        ap.error(f"no such file: {exe}")

    out = args.out or os.path.splitext(exe)[0] + "_extracted"
    if args.list:
        with open(exe, "rb") as fh:
            data = fh.read()
        overlay = find_overlay(data) if data[:2] == b"MZ" else 0
        pack, pg = read_pack(data, overlay) if data[:2] == b"MZ" else ([], None)
        gd = find_game_data(data, overlay, pg)
        chunks = read_chunks(data, gd)
        print(f"Engine:  {gd.magic} Fusion build {gd.build} "
              f"(runtime {gd.runtime:#x}), {'UTF-16' if gd.unicode else 'ANSI'}")
        print(f"Overlay: {overlay:#x}, game data: {gd.offset:#x}")
        if pack:
            print(f"Pack:    {len(pack)} embedded files "
                  f"({sum(len(f.data) for f in pack):,} bytes)")
        print(f"Chunks:  {len(chunks)}")
        for c in chunks:
            if c.id in (CHUNK_IMAGE_BANK, CHUNK_SOUND_BANK, CHUNK_FONT_BANK,
                        CHUNK_MUSIC_BANK, 13107, CHUNK_NAME, CHUNK_AUTHOR,
                        CHUNK_COPYRIGHT, CHUNK_EDITOR):
                print(f"  {c.id:5d} {CHUNK_NAMES.get(c.id, '?'):22s} "
                      f"flags={c.flags} size={human(c.size)}")
        return 0

    print(f"Extracting {exe} -> {out}")
    m = extract(exe, out, dump_chunks=args.chunks, verbose=args.verbose)
    print(f"Engine: Fusion build {m['build']} ({m['format']}), "
          f"{m['game_name']!r}")
    print(f"Wrote pack/{len(m['pack_files'])}, images/"
          f"{sum(1 for i in m.get('images', []) if i.get('decoded'))}, "
          f"sounds/{len(m.get('sounds', []))}")
    if m["failures"]:
        print(f"Warning: {m['failures']} asset(s) could not be decoded")
    print(f"Manifest: {os.path.join(out, 'manifest.json')}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ExtractError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
