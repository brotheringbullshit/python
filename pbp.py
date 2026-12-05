#!/usr/bin/env python3
"""
pbp.py - Inspect, extract, and create Sony PSP .PBP files.

A PBP file is a flat container: a small header followed by the embedded
files concatenated one after another. The header holds absolute offsets
(little-endian u32) to each section:

    0x00  4 bytes   magic: 0x00 'P' 'B' 'P'
    0x04  u32       PBP version (usually 0x00000100)
    0x08  u32       offset of PARAM.SFO
    0x0C  u32       offset of ICON0.PNG
    0x10  u32       offset of ICON1.PMF
    0x14  u32       offset of PIC0.PNG
    0x18  u32       offset of PIC1.PNG
    0x1C  u32       offset of SND0.AT3
    0x20  u32       offset of DATA.PSP  (EBOOT / executable)
    0x24  u32       offset of DATA.PSAR (encrypted game/update data)

Sections absent from the file have offset 0 (or are empty, i.e. their
offset equals the next section's offset). Each section runs until the
nearest following non-zero offset, or end-of-file.

Note: DATA.PSAR in commercial games and official firmware updates is
encrypted; this tool extracts/creates container sections as-is and does not
decrypt or forge signatures. For a PBP to boot on stock firmware it must
contain properly encrypted/signed data from Sony's official toolchain;
on CFW/homebrew, unsigned DATA.PSP works.
"""

import argparse
import os
import struct
import sys

MAGIC = b"\x00PBP"
HEADER_SIZE = 0x28

SECTION_NAMES = [
    "PARAM.SFO",
    "ICON0.PNG",
    "ICON1.PMF",
    "PIC0.PNG",
    "PIC1.PNG",
    "SND0.AT3",
    "DATA.PSP",
    "DATA.PSAR",
]


class PBPError(Exception):
    pass


def parse_header(path):
    size = os.path.getsize(path)
    if size < HEADER_SIZE:
        raise PBPError(f"file too small ({size} bytes) to be a PBP")

    with open(path, "rb") as f:
        header = f.read(HEADER_SIZE)

    magic, version = struct.unpack_from("<4sI", header, 0)
    if magic != MAGIC:
        raise PBPError(f"bad magic {magic!r} - not a PBP file?")

    offsets = list(struct.unpack_from("<8I", header, 8))

    # Each section ends where the next non-zero offset in table order
    # begins (or at EOF). Missing sections are stored as a zero size,
    # i.e. their offset equals the following section's offset.
    sections = []
    for i, (name, off) in enumerate(zip(SECTION_NAMES, offsets)):
        if off == 0:
            continue
        if off < HEADER_SIZE or off > size:
            raise PBPError(f"{name}: offset 0x{off:x} is out of bounds")
        following = [o for o in offsets[i + 1:] if o != 0]
        end = min(following) if following else size
        if end < off:
            raise PBPError(f"{name}: offset 0x{off:x} is out of order")
        if end == off:
            continue  # empty section
        sections.append((name, off, end - off))

    return version, sections, size


def cmd_list(args):
    version, sections, size = parse_header(args.pbp)
    print(f"File:    {args.pbp} ({size} bytes)")
    print(f"Version: 0x{version:08x}")
    print(f"Sections: {len(sections)}")
    for name, off, length in sections:
        print(f"  {name:10s} offset=0x{off:08x}  size={length:>12} bytes")
    if any(n == "DATA.PSAR" for n, _, _ in sections):
        print("note: DATA.PSAR is typically encrypted; extracted as-is.")


def cmd_extract(args):
    version, sections, _ = parse_header(args.pbp)
    outdir = args.output or (os.path.splitext(args.pbp)[0] + "_extracted")
    os.makedirs(outdir, exist_ok=True)

    with open(args.pbp, "rb") as f:
        for name, off, length in sections:
            f.seek(off)
            data = f.read(length)
            dest = os.path.join(outdir, name)
            with open(dest, "wb") as out:
                out.write(data)
            print(f"extracted {name} -> {dest} ({length} bytes)")
    print(f"done. files in: {outdir}")


# ---- PBP creation ----

def cmd_create(args):
    paths = {
        "PARAM.SFO": args.param_sfo,
        "ICON0.PNG": args.icon0,
        "ICON1.PMF": args.icon1,
        "PIC0.PNG": args.pic0,
        "PIC1.PNG": args.pic1,
        "SND0.AT3": args.snd0,
        "DATA.PSP": args.data_psp,
        "DATA.PSAR": args.data_psar,
    }
    if not paths["PARAM.SFO"]:
        raise PBPError("--param-sfo is required (a PBP without metadata won't boot)")
    if not paths["DATA.PSP"] and not paths["DATA.PSAR"]:
        print("warning: no --data-psp or --data-psar given; the PBP will be a metadata-only stub", file=sys.stderr)

    for name, p in paths.items():
        if p and not os.path.isfile(p):
            raise PBPError(f"{name}: {p} does not exist")

    # Lay sections out back to back, in table order.
    offsets, pos = {}, HEADER_SIZE
    for name in SECTION_NAMES:
        p = paths[name]
        if p:
            offsets[name] = pos
            pos += os.path.getsize(p)
    total = pos

    # Absent sections point at the next present section's offset (zero size),
    # trailing absent sections point at EOF. This matches how real PBPs do it.
    out_offsets = []
    for i, name in enumerate(SECTION_NAMES):
        if name in offsets:
            out_offsets.append(offsets[name])
            continue
        nxt = next((offsets[n] for n in SECTION_NAMES[i + 1:] if n in offsets), total)
        out_offsets.append(nxt)

    version = int(args.version, 0)
    if version < 0 or version > 0xFFFFFFFF:
        raise PBPError("--version must fit in u32")

    with open(args.output, "wb") as out:
        out.write(struct.pack("<4sI", MAGIC, version))
        out.write(struct.pack("<8I", *out_offsets))
        for name in SECTION_NAMES:
            p = paths[name]
            if p:
                with open(p, "rb") as f:
                    while True:
                        chunk = f.read(1024 * 1024)
                        if not chunk:
                            break
                        out.write(chunk)
    print(f"wrote {args.output} ({os.path.getsize(args.output)} bytes)")


# ---- PARAM.SFO creation ----

FMT_UINT32_SPECIAL = 0x0404  # what official SFOs use for 4-byte numeric fields


def _align4(n):
    return (n + 3) & ~3


def _sfo_entry(key, fmt, data, d_max):
    return {"key": key, "fmt": fmt, "data": data, "d_max": d_max}


def _sfo_string(key, text, d_max=None):
    data = text.encode("utf-8") + b"\x00"
    if d_max is None:
        d_max = 128 if key.upper().startswith("TITLE") else max(4, _align4(len(data)))
    return _sfo_entry(key, FMT_UTF8, data, d_max)


def _sfo_u32(key, value):
    return _sfo_entry(key, FMT_UINT32_SPECIAL, struct.pack("<I", value), 4)


def build_sfo(entries):
    entries = sorted(entries, key=lambda e: e["key"])
    key_off = 20 + 16 * len(entries)
    key_table = b""
    key_offsets = []
    for e in entries:
        key_offsets.append(len(key_table))
        key_table += e["key"].encode("utf-8") + b"\x00"
    data_off = _align4(key_off + len(key_table))
    data_table = b""
    data_offsets = []
    for e in entries:
        pad = _align4(len(data_table)) - len(data_table)
        data_table += b"\x00" * pad
        data_offsets.append(len(data_table))
        data_table += e["data"]

    header = struct.pack("<4sIIII", SFO_MAGIC, 0x00000101, key_off, data_off, len(entries))
    table = b""
    for e, koff, doff in zip(entries, key_offsets, data_offsets):
        table += struct.pack("<HHIII", koff, e["fmt"], len(e["data"]), e["d_max"], doff)
    gap = b"\x00" * (data_off - (key_off + len(key_table)))
    return header + table + key_table + gap + data_table


def cmd_make_sfo(args):
    entries = [
        _sfo_u32("BOOTABLE", args.bootable),
        _sfo_string("CATEGORY", args.category),
        _sfo_string("DISC_ID", args.disc_id),
        _sfo_string("DISC_VERSION", args.disc_version),
        _sfo_u32("PARENTAL_LEVEL", args.parental_level),
        _sfo_u32("REGION", args.region),
        _sfo_string("TITLE", args.title),
    ]
    if args.psp_system_ver is not None:
        entries.append(_sfo_string("PSP_SYSTEM_VER", args.psp_system_ver))
    if args.language is not None:
        entries.append(_sfo_string("LANGUAGE", args.language))
    if args.updater_ver is not None:
        entries.append(_sfo_string("UPDATER_VER", args.updater_ver))

    blob = build_sfo(entries)
    with open(args.output, "wb") as f:
        f.write(blob)
    print(f"wrote {args.output} ({len(blob)} bytes)")


# ---- PARAM.SFO parsing (bonus: `sfo` command) ----

SFO_MAGIC = b"\x00PSF"
FMT_UINT32 = 0x0004
FMT_UTF8 = 0x0204
FMT_UTF8_SPECIAL = 0x0404


def cmd_sfo(args):
    version, sections, _ = parse_header(args.pbp)
    sfo = next((s for s in sections if s[0] == "PARAM.SFO"), None)
    if not sfo:
        raise PBPError("no PARAM.SFO section in this file")
    _, off, length = sfo
    with open(args.pbp, "rb") as f:
        f.seek(off)
        buf = f.read(length)
    _dump_sfo(buf)


def _dump_sfo(buf):
    if len(buf) < 20 or buf[:4] != SFO_MAGIC:
        raise PBPError("not a PARAM.SFO (bad magic)")
    _magic, sfo_ver, key_table, data_table, count = struct.unpack_from("<4sIIII", buf, 0)
    print(f"PARAM.SFO version: 0x{sfo_ver:08x}, entries: {count}")
    for i in range(count):
        e = 20 + i * 16
        k_rel, fmt, d_len, d_max, d_rel = struct.unpack_from("<HHIII", buf, e)
        ks = key_table + k_rel
        key = buf[ks:buf.index(b"\x00", ks)].decode("utf-8", "replace")
        ds = data_table + d_rel
        raw = buf[ds:ds + d_len]
        if fmt == FMT_UINT32 or fmt == 0x0404:
            value = str(struct.unpack_from("<I", raw, 0)[0])
        elif fmt in (FMT_UTF8, FMT_UTF8_SPECIAL):
            value = raw.rstrip(b"\x00").decode("utf-8", "replace")
        else:
            value = raw.hex()
        print(f"  {key}: {value}")


def main():
    parser = argparse.ArgumentParser(description="Inspect, extract, and create PSP .PBP files.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("list", help="show header and section table")
    p.add_argument("pbp")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("extract", help="extract all sections to a directory")
    p.add_argument("pbp")
    p.add_argument("-o", "--output", help="output directory (default: <name>_extracted)")
    p.set_defaults(func=cmd_extract)

    p = sub.add_parser("sfo", help="dump PARAM.SFO metadata as text")
    p.add_argument("pbp")
    p.set_defaults(func=cmd_sfo)

    p = sub.add_parser("create", help="pack section files into a .PBP")
    p.add_argument("-o", "--output", required=True, help="output .PBP path")
    p.add_argument("--param-sfo", help="PARAM.SFO (required)")
    p.add_argument("--icon0", help="ICON0.PNG")
    p.add_argument("--icon1", help="ICON1.PMF")
    p.add_argument("--pic0", help="PIC0.PNG")
    p.add_argument("--pic1", help="PIC1.PNG")
    p.add_argument("--snd0", help="SND0.AT3")
    p.add_argument("--data-psp", help="DATA.PSP (EBOOT/updater ELF)")
    p.add_argument("--data-psar", help="DATA.PSAR (usually encrypted game/update data)")
    p.add_argument("--version", default="0x00000100", help="PBP version field, e.g. 0x00000100 (default) or 0x00010000")
    p.set_defaults(func=cmd_create)

    p = sub.add_parser("make-sfo", help="generate a minimal PARAM.SFO")
    p.add_argument("-o", "--output", required=True, help="output PARAM.SFO path")
    p.add_argument("--title", required=True, help="TITLE value")
    p.add_argument("--disc-id", default="ABCD-00000", help="DISC_ID (default: ABCD-00000)")
    p.add_argument("--disc-version", default="1.00")
    p.add_argument("--category", default="MG")
    p.add_argument("--bootable", type=lambda x: int(x, 0), default=1)
    p.add_argument("--parental-level", type=lambda x: int(x, 0), default=1)
    p.add_argument("--region", type=lambda x: int(x, 0), default=0x8000, help="REGION as integer/hex (default: 0x8000)")
    p.add_argument("--psp-system-ver", default=None)
    p.add_argument("--language", default=None)
    p.add_argument("--updater-ver", default=None)
    p.set_defaults(func=cmd_make_sfo)

    args = parser.parse_args()
    try:
        args.func(args)
    except PBPError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
