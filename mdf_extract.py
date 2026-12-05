#!/usr/bin/env python3
"""Extract files from Alcohol 120% / Daemon Tools .mdf disc images.

The .mdf file holds the raw sector data and the companion .mds file describes
the sessions/tracks (sector size, track starts, etc.).  This tool parses the
MDS, then reads the ISO 9660 (with Joliet / Rock Ridge support) filesystem
inside a data track and extracts its files to disk.

Standard library only.  Works with Python 3.8+.

Examples:
    python3 mdf_extract.py info  "AGB ARCHIVE.mdf"
    python3 mdf_extract.py list  "AGB ARCHIVE.mdf" --recursive
    python3 mdf_extract.py extract "AGB ARCHIVE.mdf" -o ./extracted
    python3 mdf_extract.py extract "AGB ARCHIVE.mdf" --path "/agb folder"
    python3 mdf_extract.py iso "AGB ARCHIVE.mdf" -o disc.iso
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import re
import struct
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Iterator, List, Optional

SECTOR_SIZE = 2048
CHUNK_SECTORS = 512  # ~1 MiB of user data per read


class ImageError(Exception):
    """Raised when the image or its descriptor is not understood."""


# --------------------------------------------------------------------------- #
# Small binary helpers
# --------------------------------------------------------------------------- #

def u8(buf: bytes, off: int) -> int:
    if off < 0 or off >= len(buf):
        raise ImageError(f"read past end of buffer at 0x{off:x}")
    return buf[off]


def u16(buf: bytes, off: int) -> int:
    return struct.unpack_from("<H", buf, off)[0]


def u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def u64(buf: bytes, off: int) -> int:
    return struct.unpack_from("<Q", buf, off)[0]


def both_endian(buf: bytes, off: int) -> int:
    """ISO 9660 'both-endian' 32 bit value: little endian, else big endian."""
    le = u32(buf, off)
    if le:
        return le
    return struct.unpack_from(">I", buf, off + 4)[0]


def clean_text(raw: bytes, utf16: bool = False) -> str:
    if utf16:
        text = raw.decode("utf-16-be", errors="replace")
    else:
        text = raw.decode("ascii", errors="replace")
    return text.rstrip(" \x00").strip() or ""


# --------------------------------------------------------------------------- #
# MDS (descriptor) parsing
# --------------------------------------------------------------------------- #

@dataclass
class Track:
    index: int
    number: int
    mode: int
    subchannels: int
    frame_size: int
    user_offset: int
    user_size: int
    mdf_offset: int
    sectors: int
    msf: bytes
    filename: Optional[str] = None

    @property
    def mode_name(self) -> str:
        return {
            0xA9: "AUDIO",
            0xAA: "MODE1/2048",
            0xAB: "MODE2/2336",
            0xAC: "MODE2/FORM1",
            0xAD: "MODE2/FORM2",
        }.get(self.mode, f"0x{self.mode:02x}")


class MDS:
    """Parsed .mds descriptor file."""

    def __init__(self, path: Path, mdf_size: int):
        self.path = path
        size = path.stat().st_size
        with path.open("rb") as fp:
            self.buf = fp.read()
        if self.buf[:16] != b"MEDIA DESCRIPTOR":
            raise ImageError(f"{path}: not an MDS file (bad magic)")
        self.version = (u8(self.buf, 0x10), u8(self.buf, 0x11))
        self.media_type = u16(self.buf, 0x12)
        self.session_count = u16(self.buf, 0x14)
        self.tracks: List[Track] = []
        self.sessions: List[dict] = []

        sessions_off = u32(self.buf, 0x50)
        if not 0 < sessions_off < size:
            raise ImageError(f"{path}: bad session offset 0x{sessions_off:x}")

        for s in range(self.session_count):
            so = sessions_off + s * 0x18
            if so + 0x18 > size:
                break
            start, end = struct.unpack_from("<ii", self.buf, so)
            info = {
                "start": start,
                "end": end,
                "number": u16(self.buf, so + 8),
                "data_blocks": u8(self.buf, so + 0x0A),
                "leadin_blocks": u8(self.buf, so + 0x0B),
                "first_track": u16(self.buf, so + 0x0C),
                "last_track": u16(self.buf, so + 0x0E),
                "data_offset": u32(self.buf, so + 0x14),
            }
            self.sessions.append(info)
            self._parse_data_blocks(info, mdf_size, len(self.tracks))

        if not self.tracks:
            raise ImageError(f"{path}: no data tracks found in descriptor")

    def _parse_data_blocks(self, session: dict, mdf_size: int, track_base: int) -> None:
        buf = self.buf
        base = session["data_offset"]
        for i in range(session["data_blocks"]):
            off = base + i * 0x50
            if off + 0x50 > len(buf):
                break
            mode = u8(buf, off)
            subchannels = u8(buf, off + 1)
            point = u8(buf, off + 4)
            if point >= 0xA0:  # A0/A1/A2 lead-in information, not a track
                continue
            msf = bytes(buf[off + 9:off + 12])
            index_off = u32(buf, off + 0x0C)
            sector_size = u16(buf, off + 0x10)
            mdf_offset = u64(buf, off + 0x28)

            if not 2048 <= sector_size <= 2448:
                raise ImageError(f"unsupported sector size {sector_size} (0x{sector_size:x})")

            # Sector size in the MDS includes 96 bytes of subchannel data when
            # the "number of subchannels" field is 8.
            payload_size = sector_size - 96 if subchannels else sector_size
            if mode == 0xA9:  # audio: all user bytes are audible samples
                user_offset, user_size = 0, payload_size
            elif mode == 0xAA:  # MODE1
                if payload_size >= 2352:
                    user_offset, user_size = 16, 2048
                else:
                    user_offset, user_size = 0, min(payload_size, 2048)
            elif mode == 0xAB:  # MODE2 (2336 bytes of user data)
                user_offset, user_size = 16, min(payload_size - 16, 2336)
            else:  # MODE2 form 1 / form 2
                user_offset, user_size = 24, min(payload_size - 24, 2048)

            sectors = 0
            if 0 < index_off + 8 <= len(buf):
                sectors = u32(buf, index_off + 4)  # index-1 sector count
            if sectors <= 0:
                sectors = max(0, (mdf_size - mdf_offset) // sector_size)

            filename = self._find_filename(off)
            self.tracks.append(
                Track(
                    index=track_base + len(self.tracks),
                    number=point,
                    mode=mode,
                    subchannels=subchannels,
                    frame_size=sector_size,
                    user_offset=user_offset,
                    user_size=user_size,
                    mdf_offset=mdf_offset,
                    sectors=sectors,
                    msf=msf,
                    filename=filename,
                )
            )

    def _find_filename(self, block_off: int) -> Optional[str]:
        """Locate the filename block; its offset differs slightly between MDS versions."""
        buf = self.buf
        for n_off, b_off in ((0x2C, 0x30), (0x30, 0x34)):
            if block_off + b_off + 4 > len(buf):
                continue
            if block_off + max(n_off, b_off) + 4 > len(buf):
                continue
            count = u32(buf, block_off + n_off)
            fb = u32(buf, block_off + b_off)
            if not (0 < count <= 16 and 0 < fb + 16 <= len(buf)):
                continue
            fmt = u8(buf, fb + 4)
            if fmt not in (0, 1) or any(buf[fb + 5:fb + 16]):
                continue
            string_off = u32(buf, fb)
            if not 0 < string_off < len(buf):
                continue
            names = []
            pos = string_off
            for _ in range(count):
                if fmt == 1:
                    end = -1
                    for p in range(pos, len(buf) - 1, 2):  # UTF-16 code units
                        if buf[p] == 0 and buf[p + 1] == 0:
                            end = p
                            break
                    if end < 0:
                        break
                    names.append(buf[pos:end].decode("utf-16-le", errors="replace"))
                    pos = end + 2
                else:
                    end = buf.find(b"\x00", pos)
                    if end < 0:
                        break
                    names.append(buf[pos:end].decode("ascii", errors="replace"))
                    pos = end + 1
            if names:
                return names[0]
        return None


# --------------------------------------------------------------------------- #
# Image access (raw sector reader)
# --------------------------------------------------------------------------- #

class DiscImage:
    def __init__(self, mdf_path: Path, mds_path: Optional[Path] = None):
        self.path = mdf_path
        self.size = mdf_path.stat().st_size
        self.fp: BinaryIO = mdf_path.open("rb")
        if mds_path is None:
            mds_path = mdf_path.with_suffix(".mds")
        self.mds: Optional[MDS] = None
        if mds_path.is_file():
            self.mds = MDS(mds_path, self.size)
            self.tracks = self.mds.tracks
        else:
            self.tracks = [self._guess_track()]

    def close(self) -> None:
        self.fp.close()

    def __enter__(self) -> "DiscImage":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _guess_track(self) -> Track:
        """Fallback for a bare .mdf with no .mds: find a plausible frame size."""
        for frame, uoff in ((2448, 16), (2352, 16), (2048, 0)):
            self.fp.seek(16 * frame + uoff)
            head = self.fp.read(6)
            if head[1:6] == b"CD001":
                return Track(
                    index=0,
                    number=1,
                    mode=0xAA,
                    subchannels=8 if frame == 2448 else 0,
                    frame_size=frame,
                    user_offset=uoff,
                    user_size=SECTOR_SIZE,
                    mdf_offset=0,
                    sectors=self.size // frame,
                    msf=b"\x00\x02\x00",
                )
        raise ImageError("no .mds file found and no ISO volume descriptor detected")

    def read_user(self, track: Track, lba: int, count: int = 1) -> bytes:
        """Read `count` sectors of user data starting at logical block `lba`."""
        if lba < 0 or count < 0:
            raise ImageError("negative sector address")
        pos = track.mdf_offset + lba * track.frame_size + track.user_offset
        if pos + count * track.frame_size > self.size + track.frame_size:
            raise ImageError(
                f"sector {lba}+{count} lies outside the image "
                f"({self.size} bytes, {track.sectors} sectors)"
            )
        # After reading one frame's user data we must land on the next frame's
        # user data (which is user_offset bytes into that frame), not on the
        # start of its raw sync header.
        skip = track.frame_size - track.user_size
        self.fp.seek(pos)
        out = bytearray()
        for _ in range(count):
            out += self.fp.read(track.user_size)
            if skip:
                self.fp.seek(skip, os.SEEK_CUR)
        return bytes(out)

    def data_tracks(self) -> List[Track]:
        return [t for t in self.tracks if t.mode != 0xA9]


# --------------------------------------------------------------------------- #
# ISO 9660 filesystem
# --------------------------------------------------------------------------- #

@dataclass
class Node:
    name: str
    path: str
    is_dir: bool
    extent: int
    size: int
    flags: int
    hidden: bool = False
    symlink: Optional[str] = None
    children: List["Node"] = field(default_factory=list)

    @property
    def is_file(self) -> bool:
        return not self.is_dir and self.symlink is None


def parse_rock_ridge(su: bytes) -> dict:
    """Extract the useful Rock Ridge fields from a System Use Area."""
    result: dict = {"name": "", "symlink": ""}
    pos = 0
    while pos + 3 <= len(su):
        sig = su[pos:pos + 2]
        length = su[pos + 2]
        if length < 3 or pos + length > len(su):
            break
        data = su[pos + 3:pos + length]
        if sig == b"NM" and len(data) >= 1:
            result["name"] += data[1:].decode("utf-8", errors="replace")
        elif sig == b"SL" and len(data) >= 1:
            for i in range(0, len(data) - 1, 4):
                flags = data[i]
                if flags & 1:
                    continue
                result["symlink"] += data[i + 2:i + 4].decode("ascii", errors="replace")
        pos += length
    return result


class ISO9660:
    def __init__(self, disc: DiscImage, track: Track, use_joliet: bool = True):
        self.disc = disc
        self.track = track
        self.use_joliet = False
        self.rr = False

        pvd = disc.read_user(track, 16, 1)
        if pvd[1:6] != b"CD001":
            raise ImageError("primary volume descriptor not found (no ISO 9660 filesystem)")
        self.pvd = pvd

        svd = disc.read_user(track, 17, 1)
        if svd[1:6] == b"CD001" and svd[0] == 2 and use_joliet:
            escape = svd[88:120]
            if b"%/" in escape:  # Joliet escape sequence
                self.use_joliet = True
                self.svd = svd

        self.descriptor = self.svd if self.use_joliet else pvd
        root_rec = self.descriptor[156:190]
        root_extent = both_endian(root_rec, 2)
        root_size = both_endian(root_rec, 10)
        self.root = Node("", "/", True, root_extent, root_size, u8(root_rec, 25))
        self._visited = {root_extent}
        self.build_tree()

    # ---- volume description ------------------------------------------------ #

    def volume_info(self) -> dict:
        d = self.descriptor
        utf16 = self.use_joliet
        def text(a: int, b: int) -> str:
            return clean_text(d[a:b], utf16)
        return {
            "volume": text(40, 72),
            "system": text(8, 40),
            "volume_set": text(190, 318),
            "publisher": text(318, 446),
            "preparer": text(446, 574),
            "application": text(574, 702),
            "sectors": both_endian(d, 80),
            "created": d[813:830].decode("ascii", errors="replace").strip("\x00 "),
        }

    # ---- directory tree --------------------------------------------------- #

    def _decode_name(self, ident: bytes, rr: dict) -> str:
        if self.use_joliet:
            name = ident.decode("utf-16-be", errors="replace")
        else:
            name = ident.decode("ascii", errors="replace")
        name = re.sub(r";\d+$", "", name)  # ISO file version, e.g. ";1"
        name = rr.get("name") or name
        return name

    def build_tree(self) -> None:
        self.root.children = self._read_dir(self.root)

    def _read_dir(self, parent: Node) -> List[Node]:
        count = (parent.size + self.track.user_size - 1) // self.track.user_size
        data = self.disc.read_user(self.track, parent.extent, count)[:parent.size]
        nodes: List[Node] = []
        pos = 0
        while pos + 34 <= len(data):
            length = data[pos]
            if length == 0:  # boundary padding
                pos = (pos // self.track.user_size + 1) * self.track.user_size
                continue
            if pos + length > len(data):
                break
            rec = data[pos:pos + length]
            id_len = rec[32]
            ident = rec[33:33 + id_len]
            if ident in (b"\x00", b"\x01"):  # "." and ".."
                pos += length
                continue

            flags = u8(rec, 25)
            su_start = 33 + id_len + (1 if id_len % 2 == 0 else 0)
            rr = parse_rock_ridge(rec[su_start:length]) if length > su_start else {}
            if rr.get("name") or rr.get("symlink"):
                self.rr = True
            name = self._decode_name(ident, rr)
            if not name:
                pos += length
                continue

            path = f"{parent.path.rstrip('/')}/{name}"
            node = Node(
                name=name,
                path=path,
                is_dir=bool(flags & 2),
                extent=both_endian(rec, 2),
                size=both_endian(rec, 10),
                flags=flags,
                hidden=bool(flags & 1),
                symlink=rr.get("symlink") or None,
            )
            if node.is_dir and node.extent not in self._visited and node.size:
                self._visited.add(node.extent)
                node.children = self._read_dir(node)
            nodes.append(node)
            pos += length
        return nodes

    # ---- file data -------------------------------------------------------- #

    def iter_file(self, node: Node, on_partial=None) -> Iterator[bytes]:
        """Stream a file's data.  If the image is truncated, yield what exists
        and report the shortfall through `on_partial(node, recovered_bytes)`."""
        remaining = node.size
        lba = node.extent
        chunk = max(1, CHUNK_SECTORS)
        last_sector = min(
            self.track.sectors,
            (self.disc.size - self.track.mdf_offset) // self.track.frame_size,
        )
        while remaining > 0:
            available = max(0, last_sector - lba)
            if available == 0:
                if on_partial:
                    on_partial(node, node.size - remaining)
                return
            count = min(chunk, available,
                        (remaining + self.track.user_size - 1) // self.track.user_size)
            data = self.disc.read_user(self.track, lba, count)
            data = data[:remaining]
            if not data:
                if on_partial:
                    on_partial(node, node.size - remaining)
                return
            yield data
            remaining -= len(data)
            lba += count

    # ---- navigation ------------------------------------------------------- #

    def lookup(self, path: str) -> Node:
        if not path or path in ("/", "."):
            return self.root
        parts = [p for p in path.replace("\\", "/").split("/") if p]
        node = self.root
        for part in parts:
            match = next((c for c in node.children if c.name == part), None)
            if match is None:
                match = next((c for c in node.children if c.name.lower() == part.lower()), None)
            if match is None:
                raise ImageError(f"path not found in image: {path}")
            node = match
        return node

    def walk(self, node: Optional[Node] = None) -> Iterator[Node]:
        node = node or self.root
        for child in node.children:
            yield child
            if child.is_dir:
                yield from self.walk(child)


# --------------------------------------------------------------------------- #
# Extraction helpers
# --------------------------------------------------------------------------- #

RESERVED = {
    "CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def safe_name(name: str) -> str:
    name = name.replace("/", "_").replace("\\", "_")
    name = re.sub(r'[\x00-\x1f<>:"|?*]', "_", name)
    name = name.rstrip(" .")
    if name.split(".")[0].upper() in RESERVED:
        name = "_" + name
    return name or "_"


def unique_path(folder: Path, name: str, used: set) -> Path:
    """Avoid two source files mapping to the same sanitized name in one run."""
    if name not in used:
        used.add(name)
        return folder / name
    stem, ext = os.path.splitext(name)
    n = 2
    while f"{stem}_{n}{ext}" in used:
        n += 1
    used.add(f"{stem}_{n}{ext}")
    return folder / f"{stem}_{n}{ext}"


def human(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024
    return f"{n:.1f} TiB"


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #

def open_image(args) -> DiscImage:
    mdf = Path(args.mdf).expanduser()
    if not mdf.is_file():
        raise ImageError(f"no such file: {mdf}")
    mds = Path(args.mds).expanduser() if args.mds else None
    return DiscImage(mdf, mds)


def choose_track(disc: DiscImage, number: Optional[int]) -> Track:
    tracks = disc.data_tracks()
    if not tracks:
        raise ImageError("the image contains no data tracks")
    if number is None:
        return tracks[0]
    for t in tracks:
        if t.number == number:
            return t
    raise ImageError(f"track {number} not found (available: {[t.number for t in tracks]})")


def cmd_info(args) -> int:
    with open_image(args) as disc:
        print(f"Image : {disc.path}")
        print(f"Size  : {human(disc.size)} ({disc.size} bytes)")
        if disc.mds:
            print(f"MDS   : {disc.mds.path}  version {disc.mds.version[0]}.{disc.mds.version[1]}")
            media = {0: "CD-ROM", 1: "CD-R", 2: "CD-RW", 0x10: "DVD-ROM", 0x12: "DVD-R"}.get(
                disc.mds.media_type, f"0x{disc.mds.media_type:x}"
            )
            print(f"Media : {media}, {disc.mds.session_count} session(s)")
            for s in disc.mds.sessions:
                print(f"  Session {s['number']}: LBA {s['start']}..{s['end']}, "
                      f"tracks {s['first_track']}-{s['last_track']}")
        else:
            print("MDS   : <none> (auto-detected from MDF)")
        print("Tracks:")
        for t in disc.tracks:
            fname = t.filename
            if fname and ("*" in fname or "?" in fname):
                fname = disc.path.name
            print(f"  {t.number:>2}: {t.mode_name:<14} "
                  f"start={human(t.mdf_offset):>10} ({t.mdf_offset} bytes) "
                  f"sectors={t.sectors:>7} frame={t.frame_size} "
                  f"user=+{t.user_offset}/{t.user_size}"
                  + (f" file={fname}" if fname else ""))

        track = choose_track(disc, args.track)
        try:
            iso = ISO9660(disc, track, use_joliet=not args.no_joliet)
        except ImageError as exc:
            print(f"\nFilesystem: {exc}")
            return 0
        info = iso.volume_info()
        print(f"\nFilesystem: ISO 9660{' + Joliet' if iso.use_joliet else ''}"
              f"{' + Rock Ridge' if iso.rr else ''}")
        for label, key in (("Volume", "volume"), ("Volume set", "volume_set"),
                           ("Publisher", "publisher"), ("Preparer", "preparer"),
                           ("Application", "application"), ("Created", "created")):
            if info[key]:
                print(f"  {label:<12}: {info[key]}")
        print(f"  {'Volume size':<12}: {info['sectors']} sectors "
              f"({human(info['sectors'] * SECTOR_SIZE)})")
        nfiles = sum(1 for n in iso.walk() if n.is_file)
        ndirs = sum(1 for n in iso.walk() if n.is_dir)
        print(f"  {'Contents':<12}: {nfiles} files, {ndirs} directories")
    return 0


def cmd_list(args) -> int:
    with open_image(args) as disc:
        iso = ISO9660(disc, choose_track(disc, args.track), use_joliet=not args.no_joliet)
        try:
            start = iso.lookup(args.path)
        except ImageError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        nodes = ([start] if start.is_file else
                 list(iso.walk(start)) if args.recursive else list(start.children))
        if args.dirs_only:
            nodes = [n for n in nodes if n.is_dir]
        if args.files_only:
            nodes = [n for n in nodes if n.is_file]
        if args.pattern:
            nodes = [n for n in nodes if fnmatch.fnmatch(n.name, args.pattern)]
        for n in nodes:
            kind = "d" if n.is_dir else ("l" if n.symlink else "-")
            if args.long:
                print(f"{kind} {n.size:>12}  {n.path}")
            else:
                print(f"{n.path}{'/' if n.is_dir else ''}")
        if not nodes:
            print("(empty)")
    return 0


def cmd_extract(args) -> int:
    with open_image(args) as disc:
        iso = ISO9660(disc, choose_track(disc, args.track), use_joliet=not args.no_joliet)
        try:
            start = iso.lookup(args.path)
        except ImageError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        start_parts = start.path.strip("/").split("/") if start.path.strip("/") else []
        if start.is_file:
            nodes = [start]
            base_depth = max(0, len(start_parts) - 1)
        else:
            nodes = list(iso.walk(start))
            base_depth = len(start_parts)
        files = [n for n in nodes if n.is_file]
        if args.pattern:
            files = [n for n in files if fnmatch.fnmatch(n.path, args.pattern)]
            needed = set()
            for f in files:
                parts = f.path.strip("/").split("/")[:-1]
                for i in range(1, len(parts) + 1):
                    needed.add("/" + "/".join(parts[:i]))
        else:
            needed = None
        dirs = [n for n in nodes if n.is_dir and (needed is None or n.path in needed)]

        out = Path(args.output).expanduser() if args.output else Path(disc.path.stem + "_extracted")
        out = out.resolve()
        if args.dry_run:
            print(f"Would extract {len(files)} file(s) and create "
                  f"{len(dirs)} director{'y' if len(dirs) == 1 else 'ies'} into {out}")
            for n in files[:50]:
                print(f"  {n.path}  ({human(n.size)})")
            if len(files) > 50:
                print(f"  ... and {len(files) - 50} more")
            return 0

        out.mkdir(parents=True, exist_ok=True)
        dirs_done: set = set()
        files_done = 0
        bytes_done = 0
        skipped = []
        partials = []
        used_names: dict = {}

        def on_partial(node, recovered):
            partials.append((node.path, recovered))

        t0 = time.time()

        for d in sorted(dirs, key=lambda n: len(n.path.split("/"))):
            parts = d.path.strip("/").split("/") if d.path.strip("/") else []
            rel = Path(*map(safe_name, parts[base_depth:])) if len(parts) > base_depth else Path()
            target = out / rel
            if not target.exists():
                target.mkdir(parents=True, exist_ok=True)
            dirs_done.add(str(target))

        for n in files:
            parts = n.path.strip("/").split("/")
            rel_parts = list(map(safe_name, parts[base_depth:]))
            folder = out.joinpath(*rel_parts[:-1])
            folder.mkdir(parents=True, exist_ok=True)
            target = unique_path(folder, rel_parts[-1], used_names.setdefault(folder, set()))
            if target.exists() and not args.overwrite:
                skipped.append(str(target))
                continue
            written = 0
            try:
                with target.open("wb") as fp:
                    for chunk in iso.iter_file(n, on_partial=on_partial):
                        fp.write(chunk)
                        written += len(chunk)
            except ImageError as exc:
                target.unlink(missing_ok=True)
                print(f"error: {n.path}: {exc}", file=sys.stderr)
                skipped.append(n.path)
                continue
            files_done += 1
            bytes_done += written
            if not args.quiet:
                print(f"  {n.path} -> {target.relative_to(out)} ({human(n.size)})")

        elapsed = time.time() - t0
        print(f"\nExtracted {files_done} file(s), {human(bytes_done)} into {out} "
              f"in {elapsed:.1f}s")
        if partials:
            print(f"Warning: {len(partials)} file(s) are incomplete because the "
                  f"image ends before their data:")
            for path, recovered in partials:
                print(f"  {path}: recovered {human(recovered)}")
        if skipped:
            print(f"Skipped {len(skipped)} item(s) (use --overwrite to replace)")
    return 0


def cmd_iso(args) -> int:
    with open_image(args) as disc:
        track = choose_track(disc, args.track)
        out = Path(args.output).expanduser()
        if out.resolve() == disc.path.resolve():
            print("error: output must not be the source .mdf", file=sys.stderr)
            return 2
        t0 = time.time()
        with out.open("wb") as fp:
            for lba in range(track.sectors):
                fp.write(disc.read_user(track, lba, 1))
                if lba % 50000 == 0 and not args.quiet:
                    print(f"\r  sector {lba}/{track.sectors}", end="", flush=True)
        if not args.quiet:
            print()
        print(f"Wrote {out} ({human(out.stat().st_size)}) in {time.time() - t0:.1f}s")
    return 0


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Extract files from Alcohol 120% / Daemon Tools .mdf images",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version="mdf_extract 1.0")
    sub = p.add_subparsers(dest="command", required=True)

    def add_common(sp):
        sp.add_argument("mdf", help="the .mdf image file")
        sp.add_argument("-m", "--mds", help="descriptor file (default: same name as .mdf)")
        sp.add_argument("-t", "--track", type=int, help="track number (default: first data track)")
        sp.add_argument("--no-joliet", action="store_true",
                        help="ignore Joliet names and use plain ISO 9660 names")

    sp = sub.add_parser("info", help="show image, track and volume details")
    add_common(sp)
    sp.set_defaults(func=cmd_info)

    sp = sub.add_parser("list", help="list files inside the image")
    add_common(sp)
    sp.add_argument("--path", default="/", help="directory inside the image (default: /)")
    sp.add_argument("-r", "--recursive", action="store_true", help="list recursively")
    sp.add_argument("-l", "--long", action="store_true", help="show sizes and full paths")
    sp.add_argument("--dirs-only", action="store_true")
    sp.add_argument("--files-only", action="store_true")
    sp.add_argument("--pattern", help="filter names with a glob pattern")
    sp.set_defaults(func=cmd_list)

    sp = sub.add_parser("extract", help="extract files to a directory")
    add_common(sp)
    sp.add_argument("-o", "--output", help="output directory (default: <name>_extracted)")
    sp.add_argument("--path", default="/", help="directory or file inside the image")
    sp.add_argument("--pattern", help="only extract files whose path matches this glob")
    sp.add_argument("--overwrite", action="store_true", help="replace existing files")
    sp.add_argument("--dry-run", action="store_true", help="show what would be extracted")
    sp.add_argument("-q", "--quiet", action="store_true", help="do not print every file")
    sp.set_defaults(func=cmd_extract)

    sp = sub.add_parser("iso", help="write a plain .iso (2048-byte sectors) from a track")
    add_common(sp)
    sp.add_argument("-o", "--output", required=True, help="output .iso path")
    sp.add_argument("-q", "--quiet", action="store_true")
    sp.set_defaults(func=cmd_iso)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except ImageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
