#!/usr/bin/env python3
"""
NX-OS NAND (.bin) Parser, Inspector & Modifier
----------------------------------------------
Standard-library-only Python 3 tool for parsing and modifying full `NXND`
raw NAND dumps exported from the NX-OS Console & Bootloader Simulator.

Usage examples:
  python3 scripts/nx_nand_tool.py info rawnand.bin
  python3 scripts/nx_nand_tool.py inspect rawnand.bin
  python3 scripts/nx_nand_tool.py list rawnand.bin SYSTEM
  python3 scripts/nx_nand_tool.py extract rawnand.bin ./unpacked_nand
  python3 scripts/nx_nand_tool.py set-prodinfo rawnand.bin mod.bin --serial XAW90012345678 --region JPN
  python3 scripts/nx_nand_tool.py set-theme rawnand.bin mod.bin dark --bg-canvas "#101828" --focus-cyan "#38BDF8"
  python3 scripts/nx_nand_tool.py set-settings rawnand.bin mod.bin --theme dark --nickname "DevSwitch"
  python3 scripts/nx_nand_tool.py set-os rawnand.bin mod.bin --version 19.0.0 --codename "Horizon-Mod"
  python3 scripts/nx_nand_tool.py replace-file rawnand.bin mod.bin SYSTEM /sys/applets/qlaunch.bin ./custom_qlaunch.bin
  python3 scripts/nx_nand_tool.py corrupt rawnand.bin bricked.bin BOOT1 --offset 64 --bytes 16
"""

from __future__ import annotations

import argparse
import os
import struct
import sys
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


# ============================================================================
# Binary Helpers
# ============================================================================

def calc_crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def verify_trailing_crc32(data: bytes, label: str) -> bytes:
    if len(data) < 8:
        raise ValueError(f"{label} truncated (< 8 bytes)")
    payload, stored = data[:-4], struct.unpack_from("<I", data, len(data) - 4)[0]
    actual = calc_crc32(payload)
    if stored != actual:
        raise ValueError(
            f"{label} CRC32 mismatch: expected 0x{stored:08X}, got 0x{actual:08X}"
        )
    return payload


def with_trailing_crc32(payload: bytes) -> bytes:
    return payload + struct.pack("<I", calc_crc32(payload))


def pack_fixed_str(s: str, width: int) -> bytes:
    raw = s.encode("utf-8")[:width]
    return raw.ljust(width, b"\x00")


def unpack_fixed_str(raw: bytes) -> str:
    zero = raw.find(b"\x00")
    return (raw[:zero] if zero >= 0 else raw).decode("utf-8", errors="replace")


def pack_var_str(s: str) -> bytes:
    raw = s.encode("utf-8")
    return struct.pack("<I", len(raw)) + raw


def unpack_var_str(buf: bytes, pos: int) -> Tuple[str, int]:
    length = struct.unpack_from("<I", buf, pos)[0]
    pos += 4
    s = buf[pos : pos + length].decode("utf-8", errors="replace")
    return s, pos + length


def pack_rgb_hex(hex_str: str) -> bytes:
    clean = hex_str.lstrip("#").ljust(6, "0")
    return bytes(
        [
            int(clean[0:2], 16),
            int(clean[2:4], 16),
            int(clean[4:6], 16),
        ]
    )


def unpack_rgb_hex(raw: bytes) -> str:
    return f"#{raw[0]:02X}{raw[1]:02X}{raw[2]:02X}"


# ============================================================================
# Outer NXND Container & NXFS v2 Filesystem
# ============================================================================

REQUIRED_BY_MAP = {0: "STAGE1", 1: "STAGE2", 2: "OS_HOME"}
REQUIRED_BY_REV = {v: k for k, v in REQUIRED_BY_MAP.items()}


@dataclass
class PartitionRecord:
    id: str
    gpt_index: int
    encrypted: bool
    required_by: int
    virtual_capacity_bytes: float
    start_lba: int
    end_lba: int
    label: str
    description: str
    raw_image: bytes


@dataclass
class NandDump:
    version: int
    timestamp: float
    partitions: List[PartitionRecord]

    def get_partition(self, pid: str) -> PartitionRecord:
        for p in self.partitions:
            if p.id == pid:
                return p
        raise KeyError(f"Partition '{pid}' not found in NAND dump")


def parse_nxnd(raw: bytes) -> NandDump:
    body = verify_trailing_crc32(raw, "NXND container")
    if body[:4] != b"NXND":
        raise ValueError(f"Invalid magic {body[:4]!r} (expected b'NXND')")
    version, timestamp, count = struct.unpack_from("<IdI", body, 4)
    if version != 1:
        raise ValueError(f"Unsupported NXND version {version}")

    pos = 20
    partitions: List[PartitionRecord] = []
    for _ in range(count):
        pid = unpack_fixed_str(body[pos : pos + 16])
        pos += 16
        gpt_idx, enc, req_by = struct.unpack_from("<BBB", body, pos)
        pos += 3
        virt_cap, start_lba, end_lba = struct.unpack_from("<dII", body, pos)
        pos += 16
        label, pos = unpack_var_str(body, pos)
        desc, pos = unpack_var_str(body, pos)
        raw_len = struct.unpack_from("<I", body, pos)[0]
        pos += 4
        raw_img = body[pos : pos + raw_len]
        pos += raw_len
        partitions.append(
            PartitionRecord(
                id=pid,
                gpt_index=gpt_idx,
                encrypted=bool(enc),
                required_by=req_by,
                virtual_capacity_bytes=virt_cap,
                start_lba=start_lba,
                end_lba=end_lba,
                label=label,
                description=desc,
                raw_image=raw_img,
            )
        )
    return NandDump(version=version, timestamp=timestamp, partitions=partitions)


def pack_nxnd(dump: NandDump) -> bytes:
    out = bytearray()
    out += b"NXND"
    out += struct.pack("<IdI", dump.version, dump.timestamp, len(dump.partitions))
    for p in dump.partitions:
        out += pack_fixed_str(p.id, 16)
        out += struct.pack("<BBB", p.gpt_index, 1 if p.encrypted else 0, p.required_by)
        out += struct.pack("<dII", p.virtual_capacity_bytes, p.start_lba, p.end_lba)
        out += pack_var_str(p.label)
        out += pack_var_str(p.description)
        out += struct.pack("<I", len(p.raw_image))
        out += p.raw_image
    return with_trailing_crc32(bytes(out))


def unpack_nxfs(image: bytes) -> Dict[str, bytes]:
    if len(image) < 16:
        raise ValueError("NXFS image truncated (< 16 bytes)")
    if image[:4] != b"NXFS":
        raise ValueError(f"Invalid NXFS magic {image[:4]!r}")
    version, entry_count, expected_payload_crc = struct.unpack_from("<III", image, 4)
    if version != 2:
        raise ValueError(f"Unsupported NXFS version {version} (expected 2)")

    pos = 16
    entries: List[Tuple[str, int, int, int]] = []
    for _ in range(entry_count):
        path_len = struct.unpack_from("<H", image, pos)[0]
        pos += 2
        path = image[pos : pos + path_len].decode("utf-8")
        pos += path_len
        offset, length, file_crc = struct.unpack_from("<III", image, pos)
        pos += 12
        entries.append((path, offset, length, file_crc))

    payload = image[pos:]
    actual_payload_crc = calc_crc32(payload)
    if actual_payload_crc != expected_payload_crc:
        raise ValueError(
            f"NXFS payload CRC32 mismatch: expected 0x{expected_payload_crc:08X}, "
            f"got 0x{actual_payload_crc:08X}"
        )

    files: Dict[str, bytes] = {}
    for path, offset, length, file_crc in entries:
        chunk = payload[offset : offset + length]
        if len(chunk) != length:
            raise ValueError(f"NXFS file '{path}' truncated")
        if calc_crc32(chunk) != file_crc:
            raise ValueError(f"NXFS file '{path}' failed CRC32 verification")
        files[path] = chunk
    return files


def pack_nxfs(files: Dict[str, bytes]) -> bytes:
    sorted_paths = sorted(files.keys())
    table = bytearray()
    payload = bytearray()
    offset = 0
    for path in sorted_paths:
        data = files[path]
        p_bytes = path.encode("utf-8")
        table += struct.pack("<H", len(p_bytes)) + p_bytes
        table += struct.pack("<III", offset, len(data), calc_crc32(data))
        payload += data
        offset += len(data)

    header = b"NXFS" + struct.pack(
        "<III", 2, len(sorted_paths), calc_crc32(bytes(payload))
    )
    return header + bytes(table) + bytes(payload)


# ============================================================================
# Binary Struct Parsers / Serializers
# ============================================================================

REGIONS = ["USA", "JPN", "EUR"]
SKUS = ["HAC-001", "HAC-001(-01)", "HEG-001"]
WAVE_TYPES = ["sine", "triangle", "square"]
SFX_KEYS = ["tick", "select", "back", "launch", "click", "modal", "error", "sleep"]
GLYPHS = ["star", "gamepad", "flame", "leaf"]


def decode_cal0(data: bytes) -> dict:
    body = verify_trailing_crc32(data, "PRODINFO CAL0")
    if body[:4] != b"CAL0":
        raise ValueError("Invalid CAL0 magic")
    ver, fuses, reg_idx, sku_idx = struct.unpack_from("<HBBB", body, 4)
    mac = ":".join(f"{b:02X}" for b in body[9:15])
    serial = unpack_fixed_str(body[15:39])
    board = unpack_fixed_str(body[39:59])
    mkey = unpack_fixed_str(body[59:91])
    lcd = unpack_fixed_str(body[91:123])
    return {
        "version": ver,
        "fuseCount": fuses,
        "region": REGIONS[reg_idx] if reg_idx < len(REGIONS) else "USA",
        "sku": SKUS[sku_idx] if sku_idx < len(SKUS) else "HAC-001(-01)",
        "macAddress": mac,
        "serial": serial,
        "boardRevision": board,
        "masterKeyHash": mkey,
        "lcdProfile": lcd,
    }


def encode_cal0(p: dict) -> bytes:
    mac_bytes = bytes(int(h, 16) for h in p["macAddress"].split(":"))
    out = bytearray()
    out += b"CAL0"
    out += struct.pack(
        "<HBBB",
        p.get("version", 1),
        int(p["fuseCount"]),
        REGIONS.index(p["region"]),
        SKUS.index(p["sku"]),
    )
    out += mac_bytes[:6].ljust(6, b"\x00")
    out += pack_fixed_str(p["serial"], 24)
    out += pack_fixed_str(p["boardRevision"], 20)
    out += pack_fixed_str(p["masterKeyHash"], 32)
    out += pack_fixed_str(p["lcdProfile"], 32)
    return with_trailing_crc32(bytes(out))


def decode_hosm(data: bytes) -> dict:
    body = verify_trailing_crc32(data, "SYSTEM HOSM")
    if body[:4] != b"HOSM":
        raise ValueError("Invalid HOSM magic")
    maj, min_v, pat, kip_count = struct.unpack_from("<BBBB", body, 4)
    codename = unpack_fixed_str(body[8:32])
    build_hash = unpack_fixed_str(body[32:56])
    kernel_entry = struct.unpack_from("<I", body, 56)[0]
    home_id = unpack_fixed_str(body[60:80])
    splash_color = unpack_rgb_hex(body[80:83])
    splash_accent = unpack_rgb_hex(body[83:86])
    kips = []
    pos = 86
    for _ in range(kip_count):
        kips.append(unpack_fixed_str(body[pos : pos + 16]))
        pos += 16
    return {
        "osVersion": f"{maj}.{min_v}.{pat}",
        "codename": codename,
        "buildHash": build_hash,
        "kernelEntry": f"0x{kernel_entry:08X}",
        "homeAppletId": home_id,
        "splashColor": splash_color,
        "splashAccent": splash_accent,
        "requiredKips": kips,
    }


def encode_hosm(m: dict) -> bytes:
    maj, min_v, pat = [int(x) for x in m["osVersion"].split(".")[:3]]
    kips = m["requiredKips"]
    out = bytearray()
    out += b"HOSM"
    out += struct.pack("<BBBB", maj, min_v, pat, len(kips))
    out += pack_fixed_str(m["codename"], 24)
    out += pack_fixed_str(m["buildHash"], 24)
    out += struct.pack("<I", int(m["kernelEntry"], 16))
    out += pack_fixed_str(m["homeAppletId"], 20)
    out += pack_rgb_hex(m["splashColor"])
    out += pack_rgb_hex(m["splashAccent"])
    for k in kips:
        out += pack_fixed_str(k, 16)
    return with_trailing_crc32(bytes(out))


THEME_COLOR_FIELDS = [
    "bgCanvas",
    "bgHeader",
    "bgTile",
    "bgTileEmpty",
    "bgAppletBtn",
    "bgModal",
    "textPrimary",
    "textSecondary",
    "borderHairline",
    "focusCyan",
]


def decode_thm0(data: bytes) -> dict:
    body = verify_trailing_crc32(data, "SYSTEM THM0")
    if body[:4] != b"THM0":
        raise ValueError("Invalid THM0 magic")
    tid = "dark" if body[4] == 1 else "light"
    name = unpack_fixed_str(body[5:29])
    res = {"id": tid, "name": name}
    pos = 29
    for field in THEME_COLOR_FIELDS:
        res[field] = unpack_rgb_hex(body[pos : pos + 3])
        pos += 3
    return res


def encode_thm0(t: dict) -> bytes:
    out = bytearray()
    out += b"THM0"
    out += struct.pack("<B", 1 if t["id"] == "dark" else 0)
    out += pack_fixed_str(t["name"], 24)
    for field in THEME_COLOR_FIELDS:
        out += pack_rgb_hex(t[field])
    return with_trailing_crc32(bytes(out))


def decode_set0(data: bytes) -> dict:
    body = verify_trailing_crc32(data, "USER SET0")
    if body[:4] != b"SET0":
        raise ValueError("Invalid SET0 magic")
    theme, c24, air, bright, vol, muted, sleep_m, docked = struct.unpack_from(
        "<8B", body, 4
    )
    return {
        "theme": "dark" if theme == 1 else "light",
        "clock24h": bool(c24),
        "airplaneMode": bool(air),
        "brightness": bright,
        "volume": vol,
        "muted": bool(muted),
        "autoSleepMinutes": sleep_m,
        "dockedMode": bool(docked),
        "nickname": unpack_fixed_str(body[12:44]),
        "wifiSsid": unpack_fixed_str(body[44:76]),
        "activeUserId": unpack_fixed_str(body[76:92]),
    }


def encode_set0(s: dict) -> bytes:
    out = bytearray()
    out += b"SET0"
    out += struct.pack(
        "<8B",
        1 if s["theme"] == "dark" else 0,
        1 if s["clock24h"] else 0,
        1 if s["airplaneMode"] else 0,
        int(s["brightness"]),
        int(s["volume"]),
        1 if s["muted"] else 0,
        int(s["autoSleepMinutes"]),
        1 if s["dockedMode"] else 0,
    )
    out += pack_fixed_str(s["nickname"], 32)
    out += pack_fixed_str(s["wifiSsid"], 32)
    out += pack_fixed_str(s["activeUserId"], 16)
    return with_trailing_crc32(bytes(out))


def decode_prf0(data: bytes) -> List[dict]:
    body = verify_trailing_crc32(data, "USER PRF0")
    if body[:4] != b"PRF0":
        raise ValueError("Invalid PRF0 magic")
    count = struct.unpack_from("<H", body, 4)[0]
    pos = 6
    out = []
    for _ in range(count):
        uid = unpack_fixed_str(body[pos : pos + 16])
        pos += 16
        name = unpack_fixed_str(body[pos : pos + 24])
        pos += 24
        bg = unpack_rgb_hex(body[pos : pos + 3])
        pos += 3
        glyph_idx = body[pos]
        pos += 1
        hours = struct.unpack_from("<I", body, pos)[0]
        pos += 4
        fc = unpack_fixed_str(body[pos : pos + 20])
        pos += 20
        out.append(
            {
                "id": uid,
                "name": name,
                "avatarBg": bg,
                "avatarGlyph": GLYPHS[glyph_idx] if glyph_idx < len(GLYPHS) else "gamepad",
                "playHoursTotal": hours,
                "friendCode": fc,
            }
        )
    return out


# ============================================================================
# CLI Commands
# ============================================================================

def cmd_info(args: argparse.Namespace) -> None:
    dump = parse_nxnd(Path(args.input).read_bytes())
    print(f"NXND v{dump.version} · {len(dump.partitions)} partitions · CRC32 OK")
    print(
        f"{'ID':<12} {'ReqBy':<8} {'Enc':<4} {'Size(B)':>9} {'CRC32':>12}  {'NXFS Status'}"
    )
    print("-" * 72)
    for p in dump.partitions:
        try:
            files = unpack_nxfs(p.raw_image)
            nxfs_status = f"NXFS v2 OK ({len(files)} files)"
        except Exception as exc:
            nxfs_status = f"FAULT: {exc}"
        print(
            f"{p.id:<12} {REQUIRED_BY_MAP.get(p.required_by, '?'):<8} "
            f"{'YES' if p.encrypted else 'NO':<4} {len(p.raw_image):>9} "
            f"0x{calc_crc32(p.raw_image):08X}  {nxfs_status}"
        )


def cmd_list(args: argparse.Namespace) -> None:
    dump = parse_nxnd(Path(args.input).read_bytes())
    targets = (
        [dump.get_partition(args.partition)] if args.partition else dump.partitions
    )
    for p in targets:
        print(f"\n[{p.id}] {p.label} ({len(p.raw_image)} bytes)")
        files = unpack_nxfs(p.raw_image)
        for path, data in files.items():
            print(f"  {path:<34} {len(data):>8} B   CRC32 0x{calc_crc32(data):08X}")


def cmd_inspect(args: argparse.Namespace) -> None:
    dump = parse_nxnd(Path(args.input).read_bytes())

    prod_files = unpack_nxfs(dump.get_partition("PRODINFO").raw_image)
    cal = decode_cal0(prod_files["/cal/prodinfo.bin"])
    print("=== PRODINFO (CAL0) ===")
    for k, v in cal.items():
        print(f"  {k}: {v}")

    sys_files = unpack_nxfs(dump.get_partition("SYSTEM").raw_image)
    hosm = decode_hosm(sys_files["/sys/os_manifest.bin"])
    print("\n=== SYSTEM OS Manifest (HOSM) ===")
    for k, v in hosm.items():
        print(f"  {k}: {v}")

    for theme_file in ("/sys/themes/basic_white.bin", "/sys/themes/basic_black.bin"):
        t = decode_thm0(sys_files[theme_file])
        print(f"\n=== SYSTEM Theme ({theme_file}) ===")
        for k, v in t.items():
            print(f"  {k}: {v}")

    usr_files = unpack_nxfs(dump.get_partition("USER").raw_image)
    settings = decode_set0(usr_files["/user/save/settings.bin"])
    print("\n=== USER Settings (SET0) ===")
    for k, v in settings.items():
        print(f"  {k}: {v}")

    profiles = decode_prf0(usr_files["/user/save/profiles.bin"])
    print("\n=== USER Profiles (PRF0) ===")
    for prof in profiles:
        print(f"  - {prof['id']}: {prof['name']} ({prof['avatarBg']}, {prof['friendCode']})")


def cmd_extract(args: argparse.Namespace) -> None:
    dump = parse_nxnd(Path(args.input).read_bytes())
    out_dir = Path(args.out_dir)
    for p in dump.partitions:
        part_dir = out_dir / p.id
        part_dir.mkdir(parents=True, exist_ok=True)
        (part_dir / "_raw_partition.bin").write_bytes(p.raw_image)
        try:
            files = unpack_nxfs(p.raw_image)
            for vpath, content in files.items():
                target = part_dir / vpath.lstrip("/")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
            print(f"Extracted {p.id}: {len(files)} NXFS files")
        except Exception as exc:
            print(f"Extracted {p.id} raw only (NXFS error: {exc})")


def cmd_replace_file(args: argparse.Namespace) -> None:
    dump = parse_nxnd(Path(args.input).read_bytes())
    part = dump.get_partition(args.partition)
    files = unpack_nxfs(part.raw_image)
    files[args.nxfs_path] = Path(args.local_file).read_bytes()
    part.raw_image = pack_nxfs(files)
    Path(args.output).write_bytes(pack_nxnd(dump))
    print(f"Replaced {args.partition}:{args.nxfs_path} -> wrote {args.output}")


def cmd_set_prodinfo(args: argparse.Namespace) -> None:
    dump = parse_nxnd(Path(args.input).read_bytes())
    part = dump.get_partition("PRODINFO")
    files = unpack_nxfs(part.raw_image)
    cal = decode_cal0(files["/cal/prodinfo.bin"])
    if args.serial:
        cal["serial"] = args.serial
    if args.region:
        cal["region"] = args.region
    if args.sku:
        cal["sku"] = args.sku
    if args.fuses is not None:
        cal["fuseCount"] = args.fuses
    if args.mac:
        cal["macAddress"] = args.mac
    files["/cal/prodinfo.bin"] = encode_cal0(cal)
    part.raw_image = pack_nxfs(files)
    Path(args.output).write_bytes(pack_nxnd(dump))
    print(f"Updated PRODINFO CAL0 -> wrote {args.output}")


def cmd_set_os(args: argparse.Namespace) -> None:
    dump = parse_nxnd(Path(args.input).read_bytes())
    part = dump.get_partition("SYSTEM")
    files = unpack_nxfs(part.raw_image)
    hosm = decode_hosm(files["/sys/os_manifest.bin"])
    if args.version:
        hosm["osVersion"] = args.version
    if args.codename:
        hosm["codename"] = args.codename
    if args.build_hash:
        hosm["buildHash"] = args.build_hash
    if args.splash_color:
        hosm["splashColor"] = args.splash_color
    files["/sys/os_manifest.bin"] = encode_hosm(hosm)
    part.raw_image = pack_nxfs(files)
    Path(args.output).write_bytes(pack_nxnd(dump))
    print(f"Updated SYSTEM HOSM -> wrote {args.output}")


def cmd_set_theme(args: argparse.Namespace) -> None:
    dump = parse_nxnd(Path(args.input).read_bytes())
    part = dump.get_partition("SYSTEM")
    files = unpack_nxfs(part.raw_image)
    vpath = (
        "/sys/themes/basic_black.bin"
        if args.theme_id == "dark"
        else "/sys/themes/basic_white.bin"
    )
    thm = decode_thm0(files[vpath])
    if args.bg_canvas:
        thm["bgCanvas"] = args.bg_canvas
        thm["bgHeader"] = args.bg_canvas
    if args.bg_tile:
        thm["bgTile"] = args.bg_tile
    if args.text_primary:
        thm["textPrimary"] = args.text_primary
    if args.focus_cyan:
        thm["focusCyan"] = args.focus_cyan
    files[vpath] = encode_thm0(thm)
    part.raw_image = pack_nxfs(files)
    Path(args.output).write_bytes(pack_nxnd(dump))
    print(f"Updated {vpath} -> wrote {args.output}")


def cmd_set_settings(args: argparse.Namespace) -> None:
    dump = parse_nxnd(Path(args.input).read_bytes())
    part = dump.get_partition("USER")
    files = unpack_nxfs(part.raw_image)
    s = decode_set0(files["/user/save/settings.bin"])
    if args.theme:
        s["theme"] = args.theme
    if args.nickname:
        s["nickname"] = args.nickname
    if args.brightness is not None:
        s["brightness"] = max(30, min(100, args.brightness))
    if args.volume is not None:
        s["volume"] = max(0, min(100, args.volume))
    if args.clock_24h is not None:
        s["clock24h"] = args.clock_24h == "true"
    files["/user/save/settings.bin"] = encode_set0(s)
    part.raw_image = pack_nxfs(files)
    Path(args.output).write_bytes(pack_nxnd(dump))
    print(f"Updated USER SET0 -> wrote {args.output}")


def cmd_corrupt(args: argparse.Namespace) -> None:
    dump = parse_nxnd(Path(args.input).read_bytes())
    part = dump.get_partition(args.partition)
    buf = bytearray(part.raw_image)
    end = min(len(buf), args.offset + args.bytes)
    for i in range(args.offset, end):
        buf[i] ^= 0xFF
    part.raw_image = bytes(buf)
    Path(args.output).write_bytes(pack_nxnd(dump))
    print(
        f"Flipped {end - args.offset} bytes in {args.partition} @ offset {args.offset} -> wrote {args.output}"
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Parse, inspect, and modify NX-OS NAND .bin dumps."
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    s_info = sub.add_parser("info", help="Verify NXND & inspect all 8 GPT partitions")
    s_info.add_argument("input")
    s_info.set_defaults(func=cmd_info)

    s_list = sub.add_parser("list", help="List files inside partition NXFS images")
    s_list.add_argument("input")
    s_list.add_argument("partition", nargs="?")
    s_list.set_defaults(func=cmd_list)

    s_insp = sub.add_parser("inspect", help="Decode PRODINFO, SYSTEM & USER structs")
    s_insp.add_argument("input")
    s_insp.set_defaults(func=cmd_inspect)

    s_ext = sub.add_parser("extract", help="Extract all partition files to a folder")
    s_ext.add_argument("input")
    s_ext.add_argument("out_dir")
    s_ext.set_defaults(func=cmd_extract)

    s_rep = sub.add_parser("replace-file", help="Replace a file inside a partition")
    s_rep.add_argument("input")
    s_rep.add_argument("output")
    s_rep.add_argument("partition")
    s_rep.add_argument("nxfs_path")
    s_rep.add_argument("local_file")
    s_rep.set_defaults(func=cmd_replace_file)

    s_cal = sub.add_parser("set-prodinfo", help="Modify PRODINFO CAL0 fields")
    s_cal.add_argument("input")
    s_cal.add_argument("output")
    s_cal.add_argument("--serial")
    s_cal.add_argument("--region", choices=REGIONS)
    s_cal.add_argument("--sku", choices=SKUS)
    s_cal.add_argument("--fuses", type=int)
    s_cal.add_argument("--mac")
    s_cal.set_defaults(func=cmd_set_prodinfo)

    s_os = sub.add_parser("set-os", help="Modify SYSTEM HOSM OS manifest")
    s_os.add_argument("input")
    s_os.add_argument("output")
    s_os.add_argument("--version")
    s_os.add_argument("--codename")
    s_os.add_argument("--build-hash")
    s_os.add_argument("--splash-color")
    s_os.set_defaults(func=cmd_set_os)

    s_thm = sub.add_parser("set-theme", help="Modify SYSTEM THM0 palette colors")
    s_thm.add_argument("input")
    s_thm.add_argument("output")
    s_thm.add_argument("theme_id", choices=["light", "dark"])
    s_thm.add_argument("--bg-canvas")
    s_thm.add_argument("--bg-tile")
    s_thm.add_argument("--text-primary")
    s_thm.add_argument("--focus-cyan")
    s_thm.set_defaults(func=cmd_set_theme)

    s_set = sub.add_parser("set-settings", help="Modify USER SET0 console settings")
    s_set.add_argument("input")
    s_set.add_argument("output")
    s_set.add_argument("--theme", choices=["light", "dark"])
    s_set.add_argument("--nickname")
    s_set.add_argument("--brightness", type=int)
    s_set.add_argument("--volume", type=int)
    s_set.add_argument("--clock-24h", choices=["true", "false"])
    s_set.set_defaults(func=cmd_set_settings)

    s_cor = sub.add_parser("corrupt", help="Flip bytes in a partition to test bricks")
    s_cor.add_argument("input")
    s_cor.add_argument("output")
    s_cor.add_argument("partition")
    s_cor.add_argument("--offset", type=int, default=64)
    s_cor.add_argument("--bytes", type=int, default=16)
    s_cor.set_defaults(func=cmd_corrupt)

    return p


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    try:
        main()
    except Exception as err:
        print(f"Error: {err}", file=sys.stderr)
        sys.exit(1)
