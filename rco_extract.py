#!/usr/bin/env python3
"""
rco_extract.py - extractor for PSP/PS3 RCO resource containers.

An .rco file is Sony's "PRF" (Playstation Resource File) container.  It holds
the XMB (cross-media bar) resources the system software uses to draw the
PSP's UI: textures, models, sounds, localisation strings and the object /
animation script trees that describe every widget on screen.

Layout of the container:

    0x00  PRF header (0xA4 bytes)
    ...   TOC tree, a nest of variable-length entries rooted at pMainTable
    ...   label string blob, event string blob
    ...   raw resource blobs: text / image / sound / model

The TOC is the index.  Each entry is a 0x28 byte header optionally followed by
type-specific data and then by its child entries.  `nextEntryOffset` gives the
total length of the entry *including* its whole subtree, which is what makes
sequential walking possible.  Two things bite when parsing it: an entry's own
body length is only stated for some types (so the sibling list's end is needed
to size the last child), and object/animation references are two words - a type
tag plus a pointer - not one.

This tool targets PSP RCO version 0x70 (firmware 1.00/1.03) but also reads the
later revisions: per-entry zlib compression (0x90+), PS3 big-endian files, and
the extra per-image field PS3 adds.

Examples:
    rco_extract.py info    flash0/vsh/resource/topmenu_plugin.rco
    rco_extract.py list    topmenu_plugin.rco --depth 2
    rco_extract.py extract topmenu_plugin.rco -o out/
    rco_extract.py extract topmenu_plugin.rco -o out/ --gim --no-text

`extract` writes, per resource kind, into image/ model/ sound/ text/<language>/
font/ subfolders, plus an RCOXML dump of the whole tree.  Textures are converted
from Sony's GIM to PNG unless --gim is given; sounds are decoded from VAG to WAV
unless --no-wav is given.

The XML uses Rcomage's RCOXML dialect and its `src` attributes are relative to
the output folder, so `rcomage compile` will read a dump if you run it from
inside that folder.  Note that Rcomage writes extracted text as UTF-8 but reads
it back as UTF-16, so recompiling mangles the strings - that is its bug, not a
problem with the dump.
"""

from __future__ import annotations

import argparse
import os
import struct
import sys
import zlib

sys.setrecursionlimit(20000)

NULL = 0xFFFFFFFF
# The magic is the ASCII "PRF" stored reversed, i.e. the bytes 00 52 50 46.
RCO_SIGNATURE = 0x46525000
RCO_SIGNATURE_SWAPPED = 0x00005246  # same four bytes, big endian (PS3)

COMP_NONE, COMP_ZLIB, COMP_RLZ = 0, 1, 2

# --- TOC entry ids (high byte of the entry type word) ----------------------
T_MAIN, T_VSMX, T_TEXT, T_IMAGE, T_MODEL, T_SOUND, T_FONT, T_OBJECT, T_ANIM = range(1, 10)

TREE_NAMES = {
    T_MAIN: "MainTree", T_VSMX: "VSMXFile", T_TEXT: "TextTree",
    T_IMAGE: "ImageTree", T_MODEL: "ModelTree", T_SOUND: "SoundTree",
    T_FONT: "FontTree", T_OBJECT: "ObjectTree", T_ANIM: "AnimTree",
}

# What a type 1 entry inside each resource tree is called.
TREE_CHILD_NAMES = {
    T_VSMX: "VSMX", T_TEXT: "TextLang", T_IMAGE: "Image", T_MODEL: "Model",
    T_SOUND: "Sound", T_FONT: "FontStyle", T_ANIM: "Animation",
}

# Header slot order.  Index -> attribute name.
HEADER_FIELDS = [
    "signature", "version", "null", "compression",
    "pMainTable", "pVSMXTable", "pTextTable", "pSoundTable", "pModelTable",
    "pImgTable", "pUnknown", "pFontTable", "pObjTable", "pAnimTable",
    "pTextData", "lTextData", "pLabelData", "lLabelData",
    "pEventData", "lEventData",
    "pTextPtrs", "lTextPtrs", "pImgPtrs", "lImgPtrs",
    "pModelPtrs", "lModelPtrs", "pSoundPtrs", "lSoundPtrs",
    "pObjPtrs", "lObjPtrs", "pAnimPtrs", "lAnimPtrs",
    "pImgData", "lImgData", "pSoundData", "lSoundData", "pModelData", "lModelData",
]

LANGUAGES = [
    "Japanese", "English", "French", "Spanish", "German", "Italian", "Dutch",
    "Portuguese", "Russian", "Korean", "ChineseTraditional", "ChineseSimplified",
    "Finnish", "Swedish", "Danish", "Norwegian", "Polish",
]
TEXT_FORMATS = ["utf8", "utf16", "utf32"]
IMAGE_FORMATS = ["png", "jpg", "tif", "gif", "bmp", "gim"]
MODEL_FORMATS = ["gmo"]
SOUND_FORMATS = ["unknown", "vag"]

# Where each resource kind lands underneath the output directory.
DIR_IMAGE, DIR_MODEL, DIR_SOUND, DIR_TEXT, DIR_FONT, DIR_VSMX = (
    "image", "model", "sound", "text", "font", "vsmx")

REF_NAMES = {
    0x0400: "event", 0x0401: "text", 0x0402: "image", 0x0403: "model",
    0x0405: "font", 0x0407: "object2", 0x0408: "anim", 0x0409: "object",
    0xFFFF: "none",
}

# --- object tree node names, indexed by the entry type byte -----------------
OBJECT_NODE_NAMES = [
    "ObjectTree", "Page", "Plane", "Button", "XMenu", "XMList", "XList",
    "Progress", "Scroll", "MList", "MItem", "ObjUnknown0xB", "XItem", "Text",
    "ModelObject", "Spin", "Action", "ItemSpin", "Group", "LList", "LItem",
    "Edit", "Clock", "IList", "IItem", "Icon", "UButton",
]

# --- animation node names, indexed by the entry type byte -------------------
ANIM_NODE_NAMES = [
    "AnimTree", "Animation", "MoveTo", "Recolour", "Rotate", "Resize", "Fade",
    "Delay", "FireEvent", "Lock", "Unlock", "SlideOut",
]

# Field type shorthands: f=float, i=signed int, u=unknown (raw hex),
# r=reference, e=event ref, I=image ref, T=text ref, M=model ref, O=object ref.
_STD_POS = [
    ("posX", "f"), ("posY", "f"), ("posZ", "f"),
    ("redScale", "f"), ("greenScale", "f"), ("blueScale", "f"), ("alphaScale", "f"),
    ("width", "f"), ("height", "f"), ("depth", "f"),
    ("scaleWidth", "f"), ("scaleHeight", "f"), ("scaleDepth", "f"),
    ("iconOffset", "i"), ("onInit", "e"),
]

OBJECT_FIELDS = {
    1: [("unknownInt0", "i"), ("onInit", "e"), ("onCancel", "e"),
        ("onContextMenu", "e"), ("onActivate", "e")],
    2: _STD_POS + [("image", "I"), ("unknownInt18", "i")],
    3: _STD_POS + [("image", "I"), ("shadow", "I"), ("focus", "I"), ("text", "T"),
                   ("onPush", "e"), ("onFocusIn", "e"), ("onFocusOut", "e"),
                   ("onFocusLeft", "e"), ("onFocusRight", "e"), ("onFocusUp", "e"),
                   ("onFocusDown", "e"), ("onContextMenu", "e"), ("unknownInt40", "i")],
    4: _STD_POS + [("itemsCount", "i"), ("onPush", "e"), ("onContextMenu", "e"),
                   ("onCursorMove", "e"), ("onScrollIn", "e"), ("onScrollOut", "e")],
    5: [("unknown0", "u"), ("image", "I"), ("unknownRef3", "r")],
    6: _STD_POS + [("unknownInt16", "i"), ("onCursorMove", "e"), ("onScrollIn", "e"),
                   ("onScrollOut", "e"), ("onPush", "e"), ("onContextMenu", "e"),
                   ("onFocusLeft", "e"), ("onFocusRight", "e")],
    7: _STD_POS + [("unknownFloat16", "f"), ("unknown17", "u"),
                   ("unknownRef18", "r"), ("unknownRef20", "r"), ("unknownRef22", "r")],
    8: _STD_POS + [("unknownFloat16", "f"), ("unknownFloat17", "f"), ("unknown18", "u"),
                   ("unknownRef19", "r"), ("unknownRef21", "r"), ("unknownRef23", "r"),
                   ("unknownRef25", "r"), ("unknownRef27", "r")],
    9: _STD_POS + [("numVisibleElements", "i"), ("unknown17", "u"),
                   ("initTopPadding", "i"), ("unknownFloat19", "f"), ("itemSpacing", "f"),
                   ("unknownRef21", "r"), ("onPush", "e"), ("onCursorMove", "e"),
                   ("onFocusIn", "e"), ("onFocusOut", "e"), ("onFocusLeft", "e"),
                   ("onFocusRight", "e"), ("onFocusUp", "e"), ("onFocusDown", "e"),
                   ("onScrollIn", "e"), ("onScrollOut", "e")],
    10: [("text", "T"), ("altText", "T"), ("unknownRef4", "r")],
    11: [],
    12: [("image", "I"), ("text", "T"), ("unknownRef4", "r")],
    13: _STD_POS + [
        ("text", "T"), ("unknownRef18", "r"), ("unknownInt20", "i"), ("unknownInt21", "i"),
        ("size", "f"), ("topRed", "f"), ("topGreen", "f"), ("topBlue", "f"),
        ("bottomRed", "f"), ("bottomGreen", "f"), ("bottomBlue", "f"),
        ("spacingHorizontal", "f"), ("unknown30", "u"), ("unknown31", "u"), ("unknown32", "u"),
        ("spacingVertical", "f"), ("shadowX", "f"), ("shadowY", "f"),
        ("shadowPerspective", "f"), ("shadowRed", "f"), ("shadowGreen", "f"),
        ("shadowBlue", "f"), ("shadowAlpha", "f"),
        ("unknown41", "u"), ("unknown42", "u"), ("unknown43", "u"),
        ("unknownFloat44", "f"), ("unknownFloat45", "f"),
        ("unknownFloat46", "f"), ("unknownFloat47", "f"), ("unknown48", "u")],
    14: _STD_POS + [("model", "M")],
    15: _STD_POS + [("unknown16", "u"), ("unknownInt17", "i"), ("unknownRef18", "r"),
                    ("unknownRef20", "r"), ("unknownEvent22", "e"), ("unknownEvent24", "e"),
                    ("unknownEvent26", "e"), ("unknownRef28", "r"), ("unknownRef30", "r"),
                    ("unknownRef32", "r"), ("unknownRef34", "r"), ("unknownRef36", "r")],
    16: [("unknownRef0", "r")],
    17: _STD_POS + [("unknownInt16", "i"), ("unknownInt17", "i"), ("unknownInt18", "i"),
                    ("unknownInt19", "i"), ("unknownInt20", "i"), ("unknownFloat21", "f"),
                    ("unknownRef22", "r"), ("unknownRef24", "r"), ("unknownEvent26", "e"),
                    ("unknownEvent28", "e"), ("unknownRef30", "r"), ("unknownRef32", "r"),
                    ("unknownRef34", "r"), ("unknownRef36", "r"),
                    ("objPrev", "O"), ("objNext", "O")],
    18: list(_STD_POS),
    19: _STD_POS + [("unknownInt16", "i"), ("unknown17", "u"), ("unknownFloat18", "f"),
                    ("unknownRef19", "r"), ("unknownRef21", "r"), ("unknownRef23", "r"),
                    ("unknownRef25", "r"), ("unknownRef27", "r"), ("unknownRef29", "r"),
                    ("unknownEvent31", "e"), ("unknownRef33", "r")],
    20: [("text", "T"), ("unknownRef2", "r"), ("unknownRef4", "r")],
    21: _STD_POS + [("unknown16", "u"), ("unknown17", "u"), ("unknown18", "u"), ("unknown19", "u"),
                    ("unknownRef20", "r"), ("unknownRef22", "r"), ("unknownEvent24", "e"),
                    ("unknownRef26", "r"), ("unknownRef28", "r"), ("unknownRef30", "r"),
                    ("unknownEvent32", "e"), ("unknownEvent34", "e"),
                    ("unknownObject36", "O"), ("unknownObject38", "O"), ("unknownRef40", "r")],
    22: _STD_POS + [("unknownInt16", "i"), ("unknownFloat17", "f"),
                    ("unknownText18", "T"), ("unknownText20", "T"),
                    ("unknownRef22", "r"), ("unknownRef24", "r"),
                    ("onDecide", "e"), ("onCancel", "e"), ("onFocusIn", "e"),
                    ("onFocusOut", "e"), ("onFocusLeft", "e"), ("onFocusRight", "e"),
                    ("onFocusUp", "e"), ("onFocusDown", "e"), ("onDigitSwitch", "e")],
    23: _STD_POS + [("unknownFloat16", "f"), ("onFocusIn", "e"), ("onFocusOut", "e"),
                    ("onFocusLeft", "e"), ("onFocusRight", "e")],
    24: [("textDefault", "T"), ("textError", "T")],
    25: _STD_POS + [("unknownImage16", "I"), ("unknownImage18", "I"), ("unknownImage20", "I")],
    26: _STD_POS + [("image", "I"), ("onPush", "e"), ("onFocusIn", "e"), ("onFocusOut", "e"),
                    ("onLeft", "r"), ("onRight", "r"), ("onUp", "r"), ("onDown", "r"),
                    ("unknownInt32", "i")],
}

ANIM_FIELDS = {
    2: [("object", "r"), ("duration", "f"), ("accelMode", "i"),
        ("x", "f"), ("y", "f"), ("z", "f")],
    3: [("object", "r"), ("duration", "f"), ("accelMode", "i"),
        ("red", "f"), ("green", "f"), ("blue", "f"), ("alpha", "f")],
    4: [("object", "r"), ("duration", "f"), ("accelMode", "i"),
        ("x", "i"), ("y", "i"), ("z", "i")],
    5: [("object", "r"), ("duration", "f"), ("accelMode", "i"),
        ("width", "f"), ("height", "f"), ("depth", "f")],
    6: [("object", "r"), ("duration", "f"), ("accelMode", "i"), ("transparency", "f")],
    7: [("time", "f")],
    8: [("event", "r")],
    9: [("unknownInt0", "i")],
    10: [("unknownInt0", "i")],
    11: [("object", "r"), ("duration", "f"), ("accelMode", "i"),
         ("xspeed", "f"), ("yspeed", "f"), ("xcompress", "f"), ("ycompress", "f")],
}

MAX_SUBENTRIES = 1 << 16
MAX_TREE_DATA = 1 << 25

class RcoError(Exception):
    """Raised for a file that is not a usable RCO container."""


def align4(n: int) -> int:
    return (n + 3) & ~3


# A reference occupies two words: a type tag and a pointer.
REF_KINDS = frozenset("reITMO")


def field_bytes(fields) -> int:
    """Size in bytes of an object/anim field list, refs counting as 8 bytes."""
    return sum(8 if kind in REF_KINDS else 4 for _name, kind in fields)


def peek_u32(rco, off: int) -> int:
    """Read a word of TOC data ahead of the walk, without bounds noise."""
    try:
        return struct.unpack_from(rco.eo + "I", rco._tree_read(off, 4), 0)[0]
    except (RcoError, struct.error):
        return 0


def peek_u16(rco, off: int) -> int:
    try:
        return struct.unpack_from(rco.eo + "H", rco._tree_read(off, 2), 0)[0]
    except (RcoError, struct.error):
        return 0


class Entry:
    """One node of the TOC."""

    __slots__ = ("offset", "type", "id", "label", "label_off", "header_size", "entry_size",
                 "num_sub", "next_off", "prev_off", "parent_tbl",
                 "extra", "children", "parent", "extra_expect")

    def __init__(self):
        self.offset = 0
        self.type = 0
        self.id = 0
        self.label = None
        self.header_size = 0
        self.entry_size = 0
        self.num_sub = 0
        self.next_off = 0
        self.prev_off = 0
        self.parent_tbl = 0
        self.extra = b""
        self.extra_expect = 0
        self.children: list[Entry] = []
        self.parent: Entry | None = None

    @property
    def node_name(self) -> str:
        if self.id == T_OBJECT:
            return (OBJECT_NODE_NAMES[self.type] if self.type < len(OBJECT_NODE_NAMES)
                    else f"Object_0x{self.type:02X}")
        if self.id == T_ANIM:
            return (ANIM_NODE_NAMES[self.type] if self.type < len(ANIM_NODE_NAMES)
                    else f"Anim_0x{self.type:02X}")
        if self.id in TREE_NAMES:
            if self.type == 0:
                return TREE_NAMES[self.id]
            return TREE_CHILD_NAMES.get(self.id, TREE_NAMES[self.id] + "_child")
        return f"Entry_0x{self.id:02X}_0x{self.type:02X}"


class Rco:
    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as fp:
            self.raw = fp.read()
        self.warnings: list[str] = []
        self.eswap = False
        self.tree_base = 0        # base address the TOC is addressed from
        self.tree_bytes = b""     # TOC bytes (possibly decompressed)
        self.by_offset: dict[int, Entry] = {}
        self.text_sources: dict[int, tuple[int, int, int, int]] = {}
        self._parse_header()
        self._load_tree()
        self._parse_toc()

    # -- diagnostics --------------------------------------------------------
    def warn(self, msg: str):
        if len(self.warnings) < 200:
            self.warnings.append(msg)
        elif len(self.warnings) == 200:
            self.warnings.append("... (further warnings suppressed)")

    # -- header ------------------------------------------------------------
    def _parse_header(self):
        if len(self.raw) < 0xA4:
            raise RcoError("file is too small to hold a PRF header")
        self.hdr = dict(zip(HEADER_FIELDS, struct.unpack_from("<41I", self.raw, 0)))
        sig = self.hdr["signature"]
        if sig == RCO_SIGNATURE_SWAPPED:
            self.eswap = True
            vals = struct.unpack_from(">41I", self.raw, 0)
            self.hdr = dict(zip(HEADER_FIELDS, vals))
            if self.hdr["signature"] != RCO_SIGNATURE:
                raise RcoError(f"invalid signature 0x{sig:08X}")
        elif sig != RCO_SIGNATURE:
            raise RcoError(
                f"invalid signature 0x{sig:08X} - not an RCO file "
                f"(expected 46 52 50 00 / 'PRF')")

        self.version = self.hdr["version"]
        self.compression = (self.hdr["compression"] >> 4) & 0xF
        self.umd_flag = self.hdr["compression"] & 0xF
        self.ps3 = self.eswap

        if self.hdr["null"] != 0:
            self.warn(f"header: unexpected value at 0x08: 0x{self.hdr['null']:X}")
        for i in range(3):
            v = struct.unpack_from("<I" if not self.eswap else ">I", self.raw, 0x98 + i * 4)[0]
            if v != NULL:
                self.warn(f"header: unexpected value at 0x{0x98 + i * 4:02X}: 0x{v:X}")
        if self.hdr["pUnknown"] != NULL:
            self.warn(f"header: unknown section pointer at 0x28 = 0x{self.hdr['pUnknown']:X}")
        if self.compression not in (COMP_NONE, COMP_ZLIB):
            raise RcoError(
                f"unsupported TOC compression 0x{self.compression:X}"
                + (" (RLZ; needs Z33's Resurssiklunssi)" if self.compression == COMP_RLZ else ""))

    # -- TOC blob ----------------------------------------------------------
    def _load_tree(self):
        """TOC bytes live either directly in the file or zlib-compressed."""
        if self.compression == COMP_NONE:
            self.tree_base = 0
            self.tree_bytes = self.raw
            return

        off = 0xA4
        len_packed, len_unpacked, _longest_text = struct.unpack_from("<III", self.raw, off)
        if len_unpacked > MAX_TREE_DATA or len_packed > MAX_TREE_DATA:
            raise RcoError("TOC size exceeds sane limits")
        off += 12
        blob = self.raw[off:off + len_packed]
        try:
            self.tree_bytes = zlib.decompress(blob)
        except zlib.error as exc:
            raise RcoError(f"failed to decompress TOC: {exc}") from exc
        if len(self.tree_bytes) != len_unpacked:
            self.warn(f"TOC decompressed to 0x{len(self.tree_bytes):X} bytes, "
                      f"header claimed 0x{len_unpacked:X}")
        # The TOC is addressed by absolute file offsets, so keep an offset
        # correction instead of rewriting every pointer.
        self.tree_base = (len_unpacked - len_packed) - 0xA4

        # Per-language compressed text blobs are appended after the TOC.
        if self.hdr["pTextData"] != NULL and self.hdr["lTextData"]:
            self._scan_compressed_text(off + align4(len_packed))

    def _scan_compressed_text(self, off: int):
        """Record where each language's text blob lives inside the file."""
        self.tree_base = 0
        idx = 0
        while off + 16 <= len(self.raw):
            lang, unknown, next_off, packed, unpacked = struct.unpack_from("<HHIII", self.raw, off)
            if unknown != 1:
                self.warn(f"text compression info at 0x{off:X}: unexpected value {unknown:#x}")
            self.text_sources[idx] = (off + 16, packed, unpacked, COMP_ZLIB)
            idx += 1
            if not next_off:
                break
            off += next_off

    # -- TOC walking -------------------------------------------------------
    def _tree_read(self, off: int, size: int) -> bytes:
        """Read `size` bytes of TOC data addressed by file offset `off`."""
        pos = off - self.tree_base
        if pos < 0 or pos + size > len(self.tree_bytes):
            raise RcoError(f"TOC read out of bounds at 0x{off:X} ({size} bytes)")
        return self.tree_bytes[pos:pos + size]

    def _img_model_extra_len(self) -> int:
        # PSP: 0x10 (no PS3-only field).  PS3: 0x14.
        return 0x14 if self.ps3 else 0x10

    def _own_extra_len(self, e: Entry, bound: int | None) -> int:
        """Bytes this entry's own body occupies, before its first child entry.

        `bound` is the absolute end of the sibling list this entry belongs to
        (when known).  For leaves the entry states its own total length, which is
        the most reliable source available - and is needed because uncompressed
        image/model entries drop the trailing "unpacked size" field, so their
        bodies really are 12 bytes rather than 16.
        """
        eid, etype = e.id, e.type

        # Object entries carry an explicit body length in `entry_size`.
        if eid == T_OBJECT:
            if e.entry_size:
                return max(0, min(e.entry_size - 0x28, 0x10000))
            fields = OBJECT_FIELDS.get(etype)
            return field_bytes(fields) if fields else 0

        # Tree containers (type 0) and anim `Animation` wrappers (type 1) are
        # pure containers: their children start right after the 0x28 header.
        # Their nextEntryOffset spans the entire subtree, so it says nothing
        # about their own body.
        if etype == 0 or (eid == T_ANIM and etype == 1):
            return 0

        if e.next_off >= 0x28:
            return e.next_off - 0x28
        if bound is not None and bound > e.offset + 0x28:
            return min(bound - e.offset - 0x28, 0x10000)

        if eid == T_VSMX:
            return 8
        if eid == T_TEXT:
            return 8 + 12 * peek_u32(self, e.offset + 0x28 + 8)
        if eid in (T_IMAGE, T_MODEL):
            comp = peek_u16(self, e.offset + 0x28 + 2) & 0xFF
            full = self._img_model_extra_len()
            return full if comp else full - 4
        if eid == T_SOUND:
            return 12 + 8 * max(peek_u16(self, e.offset + 0x28 + 2), 2)
        if eid == T_FONT:
            return 16
        if eid == T_ANIM:
            fields = ANIM_FIELDS.get(etype)
            return field_bytes(fields) if fields else 0
        return 0

    def _parse_toc(self):
        self.main = self._read_entry(self.hdr["pMainTable"])
        self.trees = {}
        for child in self.main.children:
            if child.id in TREE_NAMES:
                self.trees[child.id] = child
        # Cross-check the header's tree pointers against what we actually found.
        for eid, key in ((T_VSMX, "pVSMXTable"), (T_TEXT, "pTextTable"),
                         (T_IMAGE, "pImgTable"), (T_MODEL, "pModelTable"),
                         (T_SOUND, "pSoundTable"), (T_FONT, "pFontTable"),
                         (T_OBJECT, "pObjTable"), (T_ANIM, "pAnimTable")):
            want, got = self.hdr[key], self.trees.get(eid)
            if want != NULL and got is None:
                self.warn(f"header {key}=0x{want:X} points at a tree that is not in the TOC")
            elif want == NULL and got is not None:
                self.warn(f"header {key} is null but the TOC contains a "
                          f"{TREE_NAMES[eid]}")

    def _read_entry(self, off: int, bound: int | None = None) -> Entry:
        e = Entry()
        e.offset = off
        if off in self.by_offset:
            return self.by_offset[off]
        self.by_offset[off] = e

        raw = self._tree_read(off, 0x28)

        type_id, _blank, label_off, head_size, entry_size, num_sub, \
            next_off, prev_off, parent_tbl = struct.unpack_from("<HHIIIIIII", raw, 0)
        e.type = type_id & 0xFF
        e.id = (type_id >> 8) & 0xFF
        e.label_off = label_off
        e.header_size = head_size
        e.entry_size = entry_size
        e.num_sub = min(num_sub, MAX_SUBENTRIES)
        e.next_off = next_off
        e.prev_off = prev_off
        e.parent_tbl = parent_tbl
        e.label = self.label_at(label_off)

        if num_sub > MAX_SUBENTRIES:
            self.warn(f"entry 0x{off:X}: {num_sub} subentries exceeds the safety limit")

        try:
            own = self._own_extra_len(e, bound)
        except (struct.error, IndexError):
            own = 0
        own = max(0, min(own, 0x10000))
        e.extra_expect = own
        try:
            e.extra = self._tree_read(off + 0x28, own) if own else b""
        except RcoError:
            e.extra = b""
            self.warn(f"entry 0x{off:X}: truncated extra data ({own} bytes expected)")

        if e.num_sub:
            try:
                self._read_children(e, off + 0x28 + own)
            except RcoError as exc:
                # A damaged or truncated child should not cost us the parts of
                # the tree that did parse.
                self.warn(f"entry 0x{e.offset:X}: stopped after {len(e.children)} of "
                          f"{e.num_sub} subentries ({exc})")
        return e

    def _read_children(self, parent: Entry, start: int):
        # When the parent knows its own total size we know where this sibling
        # list ends, which pins down the final child's length.
        list_end = parent.offset + parent.next_off if parent.next_off >= 0x28 else None
        pos = start
        for i in range(parent.num_sub):
            child = self._read_entry(pos, list_end)
            child.parent = parent
            parent.children.append(child)
            # Advance by the child's declared total size.
            step = child.next_off or (0x28 + child.extra_expect)
            nxt = child.offset + step
            if list_end is not None and i + 1 == parent.num_sub:
                nxt = list_end
            if nxt <= pos:
                self.warn(f"entry 0x{child.offset:X}: zero-length entry, stopping walk")
                break
            pos = nxt

    # -- strings -----------------------------------------------------------
    def label_at(self, off: int) -> str | None:
        if off == NULL:
            return None
        blob = self.raw[self.hdr["pLabelData"]:self.hdr["pLabelData"] + self.hdr["lLabelData"]] \
            if self.hdr["pLabelData"] != NULL else b""
        if off >= len(blob):
            return None
        end = blob.find(b"\0", off)
        if end < 0:
            end = len(blob)
        return blob[off:end].decode("latin-1")

    def event_at(self, off: int) -> str | None:
        if off >= self.hdr["lEventData"]:
            return None
        blob = self.raw[self.hdr["pEventData"]:self.hdr["pEventData"] + self.hdr["lEventData"]]
        end = blob.find(b"\0", off)
        if end < 0:
            end = len(blob)
        return blob[off:end].decode("latin-1")

    def text_index_label(self, index: int) -> str | None:
        """Name of string `index` in the text tree, for `text:#N` style references."""
        tree = self.trees.get(T_TEXT)
        if tree is None:
            return None
        for lang_entry in tree.children:
            if len(lang_entry.extra) < 8:
                continue
            _lang, _fmt, nidx = struct.unpack_from(self.eo + "HHI", lang_entry.extra, 0)
            if index >= nidx:
                continue
            off = 8 + index * 12
            if off + 12 > len(lang_entry.extra):
                continue
            label_off = struct.unpack_from(self.eo + "I", lang_entry.extra, off)[0]
            return self.label_at(label_off)
        return None

    # -- resource blobs ----------------------------------------------------
    @property
    def eo(self) -> str:
        return ">" if self.eswap else "<"

    def img_model_info(self, e: Entry):
        """(format, compression, packed size, offset, unpacked size) of an image/model.

        Uncompressed entries are 12 bytes long (PSP) / 16 (PS3) because they omit
        the trailing "unpacked size" field, so it is only read when present.
        """
        if len(e.extra) < 12:
            raise RcoError(f"entry 0x{e.offset:X}: image/model entry is truncated")
        fmt, comp, size_packed, off = struct.unpack_from(self.eo + "HHII", e.extra, 0)
        comp &= 0xFF
        size_unpacked = size_packed
        if comp:
            if self.ps3:
                at = 16 if len(e.extra) >= 20 else 12
            else:
                at = 12 if len(e.extra) >= 16 else None
            if at is not None:
                size_unpacked = struct.unpack_from(self.eo + "I", e.extra, at)[0]
        return fmt, comp, size_packed, off, size_unpacked

    def _decompress(self, blob: bytes, expect: int, comp: int) -> bytes:
        if comp == COMP_NONE:
            return blob
        if comp == COMP_ZLIB:
            try:
                out = zlib.decompress(blob)
            except zlib.error as exc:
                self.warn(f"zlib decompression failed: {exc}")
                return b""
            if expect and len(out) != expect:
                self.warn(f"decompressed to 0x{len(out):X} bytes, expected 0x{expect:X}")
            return out
        self.warn("RLZ-compressed resources are not supported")
        return b""

    def resource(self, e: Entry) -> bytes:
        """Fetch (and decompress) the payload attached to an entry."""
        if e.id in (T_IMAGE, T_MODEL):
            _fmt, comp, size_packed, off, size_unpacked = self.img_model_info(e)
            base = self.hdr["pImgData"] if e.id == T_IMAGE else self.hdr["pModelData"]
            if base == NULL:
                return b""
            blob = self.raw[base + off:base + off + size_packed]
            return self._decompress(blob, size_unpacked, comp)
        if e.id == T_SOUND:
            _fmt, _ch, total, off = struct.unpack_from(self.eo + "HHII", e.extra, 0)
            if self.hdr["pSoundData"] == NULL:
                return b""
            blob = self.raw[self.hdr["pSoundData"] + off:self.hdr["pSoundData"] + off + total]
            return blob
        if e.id == T_VSMX:
            off, length = struct.unpack_from(self.eo + "II", e.extra, 0)
            blob = self.raw[off:off + length]
            return self._decompress(blob, length, COMP_ZLIB if self.compression else COMP_NONE)
        return b""

    def sound_channels(self, e: Entry):
        """(offset, length) of each VAG channel, relative to the entry's own data."""
        _fmt, ch, _total, base = struct.unpack_from(self.eo + "HHII", e.extra, 0)
        out = []
        for i in range(min(ch, 2)):
            size, off = struct.unpack_from(self.eo + "II", e.extra, 12 + i * 8)
            # The stored offsets are absolute within the sound blob.
            out.append((off - base, size))
        return out


# =========================================================================
# GIM texture decoding
# =========================================================================

GIM_FORMATS = {
    0x00: ("rgba5650", 16), 0x01: ("rgba5551", 16), 0x02: ("rgba4444", 16),
    0x03: ("rgba8888", 32),
    0x04: ("index4", 4), 0x05: ("index8", 8),
    0x06: ("rgba5551", 16), 0x07: ("rgba8888", 32),
    0x08: ("dxt1", None), 0x09: ("dxt3", None), 0x0A: ("dxt5", None),
    0x108: ("dxt1", None), 0x109: ("dxt3", None), 0x10A: ("dxt5", None),
}


class GimError(Exception):
    pass


def _unswizzle(data: bytes, stride: int, rows: int) -> bytes:
    """Undo the PSP texture swizzle.

    PSP textures are stored as a grid of 16-byte-wide by 8-row blocks, row-major
    inside each block, with `stride // 16` blocks per block row.  There is no
    Morton interleave - that is a common misconception.
    """
    row_blocks = stride // 16
    out = bytearray(stride * rows)
    block = 0
    for by in range(rows // 8):
        for bx in range(row_blocks):
            src = block * 128
            dst = by * stride * 8 + bx * 16
            for r in range(8):
                out[dst + r * stride:dst + r * stride + 16] = data[src + r * 16:src + r * 16 + 16]
            block += 1
    return bytes(out)


def _decode_dxt(data: bytes, width: int, height: int, kind: str) -> bytes:
    """BC1/BC2/BC3 -> RGBA8.  PSP stores DXT blocks with 16-bit words swapped."""
    out = bytearray(width * height * 4)
    bw, bh = (width + 3) // 4, (height + 3) // 4
    pos = 0
    for by in range(bh):
        for bx in range(bw):
            if pos + 8 > len(data):
                return bytes(out)
            w0, w1, idx0, idx1, idx2, idx3 = struct.unpack_from("<6I", data, pos)
            pos += 8
            c0, c1 = _le565(w0), _le565(w1)
            if kind == "dxt1" and w0 <= w1:
                pal = [c0, c1, _mix565(c0, c1, 1), (0, 0, 0, 0)]
            else:
                pal = [c0, c1, _mix565(c0, c1, 1), _mix565(c0, c1, 2)]
            bits = idx0 | (idx1 << 16) | (idx2 << 32) | (idx3 << 48)
            for py in range(4):
                for px in range(4):
                    x, y = bx * 4 + px, by * 4 + py
                    if x >= width or y >= height:
                        continue
                    ci = (bits >> (2 * (py * 4 + px))) & 3
                    out[(y * width + x) * 4:(y * width + x) * 4 + 4] = bytes(pal[ci])
    if kind in ("dxt3", "dxt5"):
        _apply_dxt_alpha(out, data, width, height, kind, bw, bh)
    return bytes(out)


def _apply_dxt_alpha(out: bytearray, data: bytes, width, height, kind, bw, bh):
    """DXT3/5 keep alpha in 16 extra bytes per block, following the colour blocks."""
    block = 16 if kind == "dxt5" else 8
    alpha_base = bw * bh * 8
    for by in range(bh):
        for bx in range(bw):
            o = alpha_base + (by * bw + bx) * block
            if o + block > len(data):
                return
            chunk = data[o:o + block]
            for py in range(4):
                for px in range(4):
                    x, y = bx * 4 + px, by * 4 + py
                    if x >= width or y >= height:
                        continue
                    if kind == "dxt3":
                        nib = (chunk[py * 2 + px // 2] >> (4 * (px % 2))) & 0xF
                        a = nib * 17
                    else:
                        a0, a1 = chunk[0], chunk[1]
                        if a0 > a1:
                            pal_a = [a0, a1] + [_lerp8(a0, a1, i // 4, i % 4 + 1) for i in range(6)]
                        else:
                            pal_a = [a0, a1] + [_lerp8(a0, a1, i // 4, i % 4 + 1) for i in range(4)] + [0, 255]
                        bit = py * 8 + px
                        sel = chunk[2 + bit // 8]
                        a = pal_a[(sel >> (bit % 8)) & 7]
                    out[(y * width + x) * 4 + 3] = a


def _lerp8(a, b, num, den):
    return (a * (den - num) + b * num + den // 2) // den


def _le565(v: int):
    return (((v >> 11) & 0x1F) << 3), (((v >> 5) & 0x3F) << 2), ((v & 0x1F) << 3)


def _mix565(c0, c1, t):
    return tuple(_lerp8(c0[i], c1[i], t, 2) for i in range(3)) + (255,)


def _to_rgba(pixels: bytes, width: int, height: int, fmt: str, bits: int,
             palette=None) -> bytes:
    out = bytearray(width * height * 4)

    if fmt == "rgba8888":
        return bytes(pixels[:width * height * 4])

    if fmt in ("index4", "index8"):
        per = 8 // bits
        mask = (1 << bits) - 1
        for i in range(width * height):
            byte = pixels[i // per]
            idx = (byte >> (bits * (i % per))) & mask
            px = palette[idx] if palette and idx < len(palette) else (idx, idx, idx, 255)
            out[i * 4:i * 4 + 4] = bytes(px)
        return bytes(out)

    nbytes = bits // 8
    for i in range(width * height):
        v = int.from_bytes(pixels[i * nbytes:(i + 1) * nbytes], "little")
        if fmt == "rgba5650":
            r, g, b = _le565(v)
            px = (r | (r >> 5), g | (g >> 6), b | (b >> 5), 255)
        elif fmt == "rgba5551":
            a = (v >> 15) & 1
            r5, g5, b5 = (v >> 10) & 0x1F, (v >> 5) & 0x1F, v & 0x1F
            r, g, b = r5 << 3, g5 << 3, b5 << 3
            px = (r | (r >> 2), g | (g >> 2), b | (b >> 2), 255 if a else 0)
        elif fmt == "rgba4444":
            px = tuple(((v >> s) & 0xF) * 17
                       for s in (12, 8, 4, 0))
        else:  # index16 / index32: an 8-bit index into the palette
            px = palette[v] if palette and v < len(palette) else (v, v, v, 255)
        out[i * 4:i * 4 + 4] = bytes(px)
    return bytes(out)


def _decode_palette(blob: bytes, block_data: int, e: str):
    """Palette block (0x05) -> list of (r, g, b, a).

    A palette block carries the very same 0x30-byte header as an image block; the
    colour count is its `width`, not some separate field.  It is also swizzled
    when the pixel order says so, so reuse the same plane logic.
    """
    try:
        _hs, _ref, fmt, order, width, height, bpp, _pa, _ha, _dim, _r1, _r2 = \
            struct.unpack_from(e + "12H", blob, block_data)
        idx_start, first_plane, last_plane, _mask = \
            struct.unpack_from(e + "4I", blob, block_data + 0x18)
        hdr_size = _hs
    except struct.error:
        return []
    name, bits = GIM_FORMATS.get(fmt, (None, None))
    if bits is None or bits < 8:
        return []
    nbytes = bits // 8
    arr = block_data + (idx_start or hdr_size or 0x30)
    try:
        offs = list(struct.unpack_from(e + "4I", blob, arr))
    except struct.error:
        return []
    start = block_data + offs[0]
    length = last_plane - first_plane
    if length <= 0:
        length = width * nbytes
    raw = blob[start:start + length]

    if order == 1:
        geom = _buffer_geometry(width, height, bits, True, length)
        if geom:
            raw = _unswizzle(raw, geom[0], geom[1])
    rgba = _to_rgba(raw, width, height, name or "index8", bits)
    return [tuple(rgba[i * 4:i * 4 + 4]) for i in range(width * height)]


def _gim_blocks(blob: bytes, e: str):
    """Yield (block_id, block_data_start) for every block in a GIM."""
    pos = 0x10
    guard = 0
    while pos + 16 <= len(blob) and guard < 64:
        guard += 1
        bid, _unused, _bsize, next_off, data_off = struct.unpack_from(e + "HHIII", blob, pos)
        yield bid, pos + data_off
        if bid == 0xFF or not next_off or pos + next_off <= pos:
            break
        pos += next_off


def _row_bytes(width: int, bits: int) -> int:
    """Bytes one row of `width` pixels at `bits` per pixel occupies, unpadded."""
    return (width * bits + 7) // 8


def _buffer_geometry(width, height, bits, swizzled, plane_len):
    """Work out the storage geometry a GIM plane occupies.

    PSP textures are stored with rows padded out to a multiple of 16 bytes, and
    swizzled ones additionally pad the height out to a whole 8 rows, so the plane
    is usually bigger than the image.  Returns (stride_bytes, padded_rows).
    """
    stride = (_row_bytes(width, bits) + 15) & ~15
    rows = ((height + 7) // 8) * 8 if swizzled else height
    if rows <= 0 or stride <= 0:
        return None
    if plane_len and stride * rows > plane_len:
        return None
    return stride, rows


def gim_to_rgba(blob: bytes):
    """Decode a GIM/MIG texture -> (width, height, rgba_bytes).

    Plane offsets inside an image block are relative to the start of that block's
    data region, not to the file.
    """
    if blob[:4] not in (b"MIG.", b".GIM"):
        raise GimError("not a GIM texture (bad magic)")
    e = ">" if blob[:4] == b".GIM" else "<"

    images, palettes = [], []
    for bid, dstart in _gim_blocks(blob, e):
        if bid == 0x04 and dstart + 0x30 <= len(blob):
            (hdr_size, _ref, ifmt, order, width, height, _bpp,
             _talign, _halign, _dims, _r1, _r2) = struct.unpack_from(e + "12H", blob, dstart)
            idx_start, first_plane, last_plane, _mask = \
                struct.unpack_from(e + "4I", blob, dstart + 0x18)
            lvl_type, lvl_count, _ftype, frames = \
                struct.unpack_from(e + "4H", blob, dstart + 0x28)
            name, bits = GIM_FORMATS.get(ifmt, (None, None))
            if name is None:
                raise GimError(f"unknown GIM image format 0x{ifmt:X}")
            arr = dstart + (idx_start or hdr_size or 0x30)
            offs = list(struct.unpack_from(e + "4I", blob, arr))
            images.append(dict(name=name, bits=bits, swizzled=(order == 1),
                               width=width, height=height, first=first_plane,
                               last=last_plane, frames=frames, levels=lvl_count,
                               lvl_type=lvl_type, offsets=offs, dstart=dstart))
        elif bid == 0x05 and dstart + 16 <= len(blob):
            palettes.append(dstart)

    if not images:
        raise GimError("GIM contains no image block")

    img = images[0]
    name, bits, width, height = img["name"], img["bits"], img["width"], img["height"]
    plane_len = max(img["last"] - img["first"], 0)
    start = img["dstart"] + img["offsets"][0]
    if plane_len == 0:
        plane_len = len(blob) - start

    if name.startswith("dxt"):
        blocks = ((width + 3) // 4) * ((height + 3) // 4)
        return width, height, _decode_dxt(blob[start:start + blocks * 8], width, height, name)

    geom = _buffer_geometry(width, height, bits, img["swizzled"], plane_len)
    if geom is None:
        raise GimError(f"cannot work out the storage geometry for a "
                       f"{width}x{height} {bits}bpp texture "
                       f"({plane_len} bytes of plane data)")
    stride, rows = geom

    pal = None
    if name.startswith("index"):
        if not palettes:
            raise GimError(f"indexed GIM ({name}) has no palette block")
        pal = _decode_palette(blob, palettes[0], e)

    raw = blob[start:start + stride * rows]
    if img["swizzled"]:
        raw = _unswizzle(raw, stride, rows)
    if stride != _row_bytes(width, bits) or rows != height:
        raw = _crop(raw, stride, width, height, bits)

    return width, height, _to_rgba(raw, width, height, name, bits, pal)


def _crop(src: bytes, stride: int, width: int, height: int, bits: int) -> bytes:
    """Trim the padding a GIM buffer carries around the real image."""
    row = _row_bytes(width, bits)
    out = bytearray(row * height)
    for y in range(height):
        s = y * stride
        out[y * row:(y + 1) * row] = src[s:s + row]
    return bytes(out)


def write_png(path: str, width: int, height: int, rgba: bytes):
    rows = bytearray()
    stride = width * 4
    for y in range(height):
        rows.append(0)
        rows += rgba[y * stride:(y + 1) * stride]

    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(bytes(rows), 9))
    png += chunk(b"IEND", b"")
    with open(path, "wb") as fp:
        fp.write(png)


# =========================================================================
# VAG sound decoding
# =========================================================================

_VAG_COEFF = ((0.0, 0.0), (60.0 / 64.0, 0.0), (115.0 / 64.0, -52.0 / 64.0),
              (98.0 / 64.0, -55.0 / 64.0), (122.0 / 64.0, -60.0 / 64.0))

VAG_HEADER_SIZE = 0x40


def _wrap_int16(sample: float) -> int:
    """Round and store into an int16 the way a C cast does - it wraps, it does not clip.

    VAG's predictive coder can overshoot the 16-bit range and the firmware simply
    lets the value wrap, so clamping here would audibly change the result.
    """
    v = int(sample + 0.5) if sample >= 0 else int(sample - 0.5)
    v &= 0xFFFF
    return v - 0x10000 if v >= 0x8000 else v


def vag_to_wav(channels: list[bytes]) -> bytes | None:
    """Decode one or two VAG streams into a 16-bit PCM RIFF/WAVE blob."""
    if not channels:
        return None
    freq = None
    streams = []
    for data in channels:
        if len(data) < VAG_HEADER_SIZE or data[:4] != b"VAGp":
            return None
        # Sony writes the sample rate big-endian in a 16-bit slot.
        rate = int.from_bytes(data[0x10:0x14], "big")
        if not 4000 <= rate <= 192000:
            return None
        if freq is None:
            freq = rate
        elif freq != rate:
            return None
        streams.append(memoryview(data)[VAG_HEADER_SIZE:])
    if not freq:
        return None

    nch = len(streams)
    factors = [[0.0, 0.0] for _ in streams]
    pcm = bytearray()
    pos = [0] * nch
    while True:
        block = bytearray(nch * 28 * 2)
        produced = False
        for i, mv in enumerate(streams):
            if pos[i] + 16 > len(mv):
                continue
            hdr = bytes(mv[pos[i]:pos[i] + 16])
            pos[i] += 16
            predict_shift, flags = hdr[0], hdr[1]
            if flags == 7:            # end-of-stream marker
                continue
            shift = predict_shift & 0xF
            predict = (predict_shift >> 4) & 0xF
            c0, c1 = _VAG_COEFF[predict]
            f0, f1 = factors[i]
            out = []
            for j in range(14):
                b = hdr[2 + j]
                for nib in (b & 0x0F, (b >> 4) & 0x0F):
                    # Each 4-bit nibble is a signed sample shifted up to fill an
                    # int16, then sign extended back down by `shift`.
                    s = nib << 12
                    if s & 0x8000:
                        s -= 0x10000
                    sample = (s >> shift) + f0 * c0 + f1 * c1
                    f1, f0 = f0, sample
                    out.append(_wrap_int16(sample))
            factors[i] = [f0, f1]
            for j, v in enumerate(out):
                off = (j * nch + i) * 2
                block[off:off + 2] = struct.pack("<h", v)
            produced = True
        if not produced:
            break
        pcm += block

    byterate = freq * nch * 2
    header = b"RIFF" + struct.pack("<I", len(pcm) + 36) + b"WAVEfmt " + \
        struct.pack("<IHHIIHH", 16, 1, nch, freq, byterate, nch * 2, 16) + \
        b"data" + struct.pack("<I", len(pcm))
    return header + bytes(pcm)


# =========================================================================
# Text decoding
# =========================================================================

def decode_text(blob: bytes, fmt: int) -> str:
    try:
        if fmt == 0:
            return blob.decode("utf-8", "replace")
        if fmt == 1:
            return blob.decode("utf-16-le", "replace")
        if fmt == 2:
            return blob.decode("utf-32-le", "replace")
    except Exception:
        pass
    return blob.decode("latin-1", "replace")


def text_char_width(fmt: int) -> int:
    return {0: 1, 1: 2, 2: 4}.get(fmt, 1)


# =========================================================================
# XML structure dump
# =========================================================================

def xml_escape(s: str) -> str:
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
             .replace('"', "&quot;"))


def fmt_float(v: float) -> str:
    if v != v or v in (float("inf"), float("-inf")):
        return "0"
    if v == int(v) and abs(v) < 1e15:
        return str(int(v))
    return ("%.6g" % v)


def ref_text(rco: Rco, rtype: int, ptr: int) -> str:
    """Render a (type, pointer) reference pair the way RCOXML spells it."""
    name = REF_NAMES.get(rtype)
    if name is None:
        return "unknown:0x%X" % ptr
    if name == "none":
        return "nothing"
    if name == "event":
        ev = rco.event_at(ptr)
        return "event:%s" % ev if ev is not None else "event:0x%X" % ptr
    if name == "text":
        label = rco.text_index_label(ptr)
        return "text:%s" % label if label else "text:#%d" % ptr
    target = rco.by_offset.get(ptr)
    if target is not None and target.label:
        return "%s:%s" % (name, target.label)
    return "%s:0x%X" % (name, ptr)


def field_values(rco: Rco, e: Entry):
    """Decode an object/anim node body into (name, text) pairs.

    A reference is two words - a type tag then a pointer - so field offsets here
    are not simply the field index times four.
    """
    table = OBJECT_FIELDS if e.id == T_OBJECT else ANIM_FIELDS
    fields = table.get(e.type)
    if not fields:
        return
    eo = rco.eo
    pos = 0
    extra = e.extra
    for name, kind in fields:
        if kind in REF_KINDS:
            if pos + 8 > len(extra):
                break
            rtype, rptr = struct.unpack_from(eo + "II", extra, pos)
            pos += 8
            yield name, ref_text(rco, rtype, rptr)
            continue
        if pos + 4 > len(extra):
            break
        (iv,) = struct.unpack_from(eo + "I", extra, pos)
        pos += 4
        if kind == "f":
            yield name, fmt_float(struct.unpack(eo + "f", struct.pack(eo + "I", iv))[0])
        elif kind == "i":
            yield name, "0x%x" % iv
        else:
            # "unk": Sony uses these as both ints and floats depending on the
            # node, so keep the raw bits.
            yield name, "0x%x" % iv
    while pos + 4 <= len(extra):
        (iv,) = struct.unpack_from(eo + "I", extra, pos)
        yield "unknown%d" % (pos // 4), "0x%x" % iv
        pos += 4


def dump_xml(rco: Rco, out, max_depth: int = 0, resdir: str = "", png: bool = False):
    """Write an RCOXML description of the container.

    The element and attribute names follow Rcomage's RCOXML dialect, so the dump
    can be fed straight back into `rcomage compile`.
    """
    # rcomage resolves `src` relative to the working directory, so emit paths
    # that are relative to the output folder (i.e. cd into it before compiling).
    prefix = (resdir.rstrip("/") + "/") if resdir else ""

    def attrs_of(e: Entry):
        a = []
        if e.label:
            a.append(("name", e.label))
        return a

    def extra_attrs(e: Entry):
        """Type specific attributes for resource-bearing tree entries."""
        a = []
        if e.id in (T_IMAGE, T_MODEL) and e.type == 1:
            try:
                fmt, comp, size_packed, _off, _size_unpacked = rco.img_model_info(e)
            except RcoError:
                return a
            is_image = e.id == T_IMAGE
            fmts = IMAGE_FORMATS if is_image else MODEL_FORMATS
            folder = DIR_IMAGE if is_image else DIR_MODEL
            if e.label:
                ext = fmts[fmt] if fmt < len(fmts) else "dat"
                if is_image and ext == "gim" and png:
                    ext = "png"
                a.append(("src", "%s%s/%s.%s" % (prefix, folder, e.label, ext)))
            a.append(("format", fmts[fmt] if fmt < len(fmts) else str(fmt)))
            if comp == COMP_NONE:
                a.append(("compression", "uncompressed"))
            else:
                a.append(("compression", {COMP_ZLIB: "zlib", COMP_RLZ: "rlz"}.get(comp, str(comp))))
                a.append(("unknownByte", "0x%x" % e.extra[3] if len(e.extra) > 3 else "0x0"))
        elif e.id == T_SOUND and e.type == 1:
            if len(e.extra) >= 12:
                fmt = struct.unpack_from(rco.eo + "H", e.extra, 0)[0]
                if e.label:
                    a.append(("src", "%s%s/%s.wav" % (prefix, DIR_SOUND, e.label)))
                a.append(("format", SOUND_FORMATS[fmt] if fmt < len(SOUND_FORMATS) else str(fmt)))
        elif e.id == T_FONT and e.type == 1:
            if e.label:
                a.append(("src", "%s%s/%s.fnt" % (prefix, DIR_FONT, e.label)))
            a.append(("format", "fnt"))
        return a

    def text_attrs(e: Entry):
        lang, fmt, nidx = struct.unpack_from(rco.eo + "HHI", e.extra, 0)
        lang_name = LANGUAGES[lang] if lang < len(LANGUAGES) else str(lang)
        a = [("src", "%s%s/%s/*.txt" % (prefix, DIR_TEXT, lang_name.lower())),
             ("language", lang_name),
             ("format", TEXT_FORMATS[fmt] if fmt < len(TEXT_FORMATS) else str(fmt)),
             ("entries", "\n" + ",\n".join(
                 "\t\t\t\t\t" + (rco.text_index_label(i) or "#%d" % i)
                 for i in range(nidx)) + "\n\t\t\t")]
        return a

    def write_elem(e: Entry, depth: int):
        if max_depth and depth > max_depth:
            return
        pad = "\t" * depth
        tag = e.node_name
        a = attrs_of(e)
        if e.id == T_TEXT and e.type == 1:
            a += text_attrs(e)
        else:
            a += extra_attrs(e)
            if e.id in (T_OBJECT, T_ANIM):
                a += list(field_values(rco, e))

        head = "%s<%s%s" % (pad, tag,
                            "".join(' %s="%s"' % (k, xml_escape(str(v))) for k, v in a))
        if not e.children:
            # An attribute value can itself span lines (the text entry list), so
            # trim back before closing the tag rather than at end of line.
            out.write(head.rstrip() + " />\n")
            return
        out.write("%s>\n" % head)
        for c in e.children:
            write_elem(c, depth + 1)
        out.write("%s</%s>\n" % (pad, tag))

    out.write('<?xml version="1.0" encoding="utf-8"?>\n')
    out.write("<!-- RCOXML dump of %s -->\n" % rco.path)
    out.write("<!-- RCO version 0x%X, TOC compression %s, endian %s -->\n"
              % (rco.version,
                 {0: "none", 1: "zlib", 2: "rlz"}.get(rco.compression, "?"),
                 "big (PS3)" if rco.eswap else "little (PSP)"))
    out.write('<RcoFile UMDFlag="%d" type="%s">\n'
              % (rco.umd_flag, "ps3" if rco.ps3 else "psp"))
    main_label = rco.main.label or ""
    out.write("\t<MainTree%s>\n" % (' name="%s"' % xml_escape(main_label) if main_label else ""))
    for child in rco.main.children:
        if child.id in TREE_NAMES:
            write_elem(child, 2)
    out.write("\t</MainTree>\n")
    out.write("</RcoFile>\n")


# =========================================================================
# Listing / info
# =========================================================================

def cmd_info(args):
    rco = Rco(args.rco)
    h = rco.hdr
    size = len(rco.raw)
    print("File        : %s" % rco.path)
    print("Size        : %d bytes (0x%X)" % (size, size))
    print("Signature   : PRF" + (" (big endian / PS3)" if rco.eswap else " (little endian / PSP)"))
    print("RCO version : 0x%02X" % rco.version)
    print("TOC compr.  : %s" % {0: "none", 1: "zlib", 2: "rlz"}.get(rco.compression, str(rco.compression)))
    print("UMD flag    : %d" % rco.umd_flag)
    print()
    print("Header fields:")
    length_of = {n[1:]: n for n in HEADER_FIELDS if n.startswith("l")}
    for i, name in enumerate(HEADER_FIELDS):
        v = h[name]
        extra = ""
        if name.startswith("p") and not name.startswith("pr"):
            lname = length_of.get(name[1:])
            ln = h.get(lname, 0) if lname else 0
            if v == NULL:
                extra = "   (null)"
            elif ln:
                end = min(v + ln, size)
                extra = "   [%d bytes: 0x%X..0x%X]" % (end - v, v, end)
        print("  0x%02X  %-14s 0x%08X%s" % (i * 4, name, v, extra))

    print()
    print("Sections:")
    counts = {}
    for eid in sorted(rco.trees):
        t = rco.trees[eid]
        counts[eid] = _count_leaves(t)
    for eid in sorted(rco.trees):
        print("  %-11s @0x%06X  %d entries" % (TREE_NAMES[eid], rco.trees[eid].offset, counts[eid]))
    n_lang = 0
    if T_TEXT in rco.trees:
        n_lang = rco.trees[T_TEXT].num_sub
    print("  languages   : %d (%s)" % (n_lang, ", ".join(
        _lang_of(t) for t in rco.trees[T_TEXT].children)) if T_TEXT in rco.trees else "  languages   : 0")

    if rco.warnings:
        print()
        print("Warnings (%d):" % len(rco.warnings))
        for w in rco.warnings:
            print("  - %s" % w)


def _lang_of(t: Entry):
    if len(t.extra) >= 4:
        lang = struct.unpack_from("<H", t.extra, 0)[0]
        return LANGUAGES[lang] if lang < len(LANGUAGES) else str(lang)
    return "?"


def _count_leaves(e: Entry) -> int:
    if not e.children:
        return 1
    return sum(_count_leaves(c) for c in e.children)


def cmd_list(args):
    rco = Rco(args.rco)
    lines = []

    def walk(e: Entry, depth: int):
        if args.depth and depth > args.depth:
            return
        bits = ["id=0x%02X" % e.id, "type=0x%02X" % e.type]
        if e.num_sub:
            bits.append("subs=%d" % e.num_sub)
        if e.next_off:
            bits.append("size=0x%X" % e.next_off)
        label = e.label or ""
        lines.append("%s%-18s %-28s 0x%06X %s" % ("  " * depth, e.node_name,
                                                 " ".join(bits), e.offset, label))
        for c in e.children:
            walk(c, depth + 1)

    for eid in sorted(rco.trees):
        walk(rco.trees[eid], 0)
    print("\n".join(lines))
    print("\n%d tree lines" % len(lines))
    for w in rco.warnings:
        print("warning: %s" % w, file=sys.stderr)


# =========================================================================
# Extraction
# =========================================================================

def safe_name(label: str | None, fallback: str) -> str:
    if not label:
        return fallback
    out = "".join(c if (c.isalnum() or c in "._-") else "_" for c in label)
    return out.strip("._") or fallback


def ensure_dir(path: str):
    os.makedirs(path, exist_ok=True)


def cmd_extract(args):
    rco = Rco(args.rco)
    base_name = os.path.splitext(os.path.basename(rco.path))[0]
    outdir = args.out or (base_name + "_out")
    ensure_dir(outdir)
    stats = dict(text=0, image=0, sound=0, model=0, font=0, vsmx=0)

    if T_IMAGE in rco.trees and args.image:
        extract_images(rco, rco.trees[T_IMAGE], outdir, args, stats)
    if T_MODEL in rco.trees and args.model:
        extract_models(rco, rco.trees[T_MODEL], outdir, stats)
    if T_SOUND in rco.trees and args.sound:
        extract_sounds(rco, rco.trees[T_SOUND], outdir, args, stats)
    if T_TEXT in rco.trees and args.text:
        extract_text(rco, rco.trees[T_TEXT], outdir, stats)
    if T_FONT in rco.trees and args.font:
        extract_fonts(rco, rco.trees[T_FONT], outdir, stats)
    if T_VSMX in rco.trees and args.vsmx:
        extract_vsmx(rco, rco.trees[T_VSMX], outdir, stats)

    xml_path = os.path.join(outdir, base_name + ".xml")
    with open(xml_path, "w", encoding="utf-8") as fp:
        dump_xml(rco, fp, args.max_depth, "", not args.gim)

    print("%s -> %s/" % (os.path.basename(rco.path), outdir))
    print("  %4d text strings, %4d images, %4d sounds, %4d models, %4d fonts"
          % (stats["text"], stats["image"], stats["sound"], stats["model"], stats["font"]))
    print("  structure written to %s" % xml_path)
    if rco.warnings:
        print("  %d warning(s):" % len(rco.warnings))
        for w in rco.warnings[:20]:
            print("    - %s" % w)
        if len(rco.warnings) > 20:
            print("    ... %d more" % (len(rco.warnings) - 20))


def extract_images(rco: Rco, tree: Entry, outdir: str, args, stats):
    d = os.path.join(outdir, DIR_IMAGE)
    ensure_dir(d)
    for e in tree.children:
        if e.type != 1:
            continue
        try:
            fmt = rco.img_model_info(e)[0]
        except RcoError as exc:
            rco.warn(str(exc))
            continue
        blob = rco.resource(e)
        name = safe_name(e.label, "image_%d" % e.offset)
        ext = IMAGE_FORMATS[fmt] if fmt < len(IMAGE_FORMATS) else "dat"
        if ext != "gim":
            with open(os.path.join(d, name + "." + ext), "wb") as fp:
                fp.write(blob)
            stats["image"] += 1
            continue
        if args.gim:
            with open(os.path.join(d, name + ".gim"), "wb") as fp:
                fp.write(blob)
            stats["image"] += 1
            continue
        try:
            w, h, rgba = gim_to_rgba(blob)
            write_png(os.path.join(d, name + ".png"), w, h, rgba)
            stats["image"] += 1
        except (GimError, struct.error) as exc:
            with open(os.path.join(d, name + ".gim"), "wb") as fp:
                fp.write(blob)
            rco.warn("image '%s': %s (saved raw .gim)" % (name, exc))


def extract_models(rco: Rco, tree: Entry, outdir: str, stats):
    d = os.path.join(outdir, DIR_MODEL)
    ensure_dir(d)
    for e in tree.children:
        if e.type != 1 or len(e.extra) < 4:
            continue
        fmt = struct.unpack_from(rco.eo + "H", e.extra, 0)[0]
        ext = MODEL_FORMATS[fmt] if fmt < len(MODEL_FORMATS) else "dat"
        name = safe_name(e.label, "model_%d" % e.offset)
        with open(os.path.join(d, name + "." + ext), "wb") as fp:
            fp.write(rco.resource(e))
        stats["model"] += 1


def extract_sounds(rco: Rco, tree: Entry, outdir: str, args, stats):
    d = os.path.join(outdir, DIR_SOUND)
    ensure_dir(d)
    for e in tree.children:
        if e.type != 1 or len(e.extra) < 12:
            continue
        fmt, ch = struct.unpack_from(rco.eo + "HH", e.extra, 0)
        name = safe_name(e.label, "sound_%d" % e.offset)
        blob = rco.resource(e)
        chans = rco.sound_channels(e)
        if fmt == 1 and args.wav and ch:
            wav = vag_to_wav([blob[o:o + n] for (o, n) in chans])
            if wav:
                with open(os.path.join(d, name + ".wav"), "wb") as fp:
                    fp.write(wav)
                stats["sound"] += 1
                continue
            rco.warn("sound '%s': VAG decode failed, saved raw" % name)
        # Raw: one file per channel, which is how the container stores it.
        for i, (o, n) in enumerate(chans):
            with open(os.path.join(d, "%s_ch%d.vag" % (name, i)), "wb") as fp:
                fp.write(blob[o:o + n])
        if not ch:
            with open(os.path.join(d, name + ".vag"), "wb") as fp:
                fp.write(blob)
        stats["sound"] += 1


def extract_text(rco: Rco, tree: Entry, outdir: str, stats):
    eo = rco.eo
    for ti, lang_entry in enumerate(tree.children):
        if len(lang_entry.extra) < 8:
            continue
        lang, fmt, nidx = struct.unpack_from(eo + "HHI", lang_entry.extra, 0)
        if rco.compression == COMP_NONE:
            p, n = rco.hdr["pTextData"], rco.hdr["lTextData"]
            blob = rco.raw[p:p + n] if n else b""
        else:
            idx = _lang_order(rco, tree, lang)
            if idx is None or idx not in rco.text_sources:
                continue
            addr, packed, _unpacked, _c = rco.text_sources[idx]
            try:
                blob = zlib.decompress(rco.raw[addr:addr + packed])
            except zlib.error as exc:
                rco.warn("text blob for language %d: %s" % (lang, exc))
                continue

        lang_name = LANGUAGES[lang].lower() if lang < len(LANGUAGES) else "lang%02x" % lang
        d = os.path.join(outdir, DIR_TEXT, lang_name)
        ensure_dir(d)
        cw = text_char_width(fmt)
        for i in range(nidx):
            off = 8 + i * 12          # RCOTextEntry is 8 bytes, then 12-byte indexes
            if off + 12 > len(lang_entry.extra):
                break
            label_off, length, offset = struct.unpack_from(eo + "III", lang_entry.extra, off)
            if offset + length > len(blob):
                rco.warn("text '%s': index %d points outside the text blob" % (lang_name, i))
                continue
            raw = blob[offset:offset + length]
            # Sony pads strings out to a whole character; drop the terminator.
            if length >= cw and not any(raw[length - cw:]):
                raw = raw[:length - cw]
            text = decode_text(raw, fmt).replace("\x00", "")
            name = safe_name(rco.label_at(label_off), "text_%03d" % i)
            with open(os.path.join(d, name + ".txt"), "w", encoding="utf-8") as fp:
                fp.write(text)
            stats["text"] += 1


def _lang_order(rco: Rco, tree: Entry, lang: int):
    for i, c in enumerate(tree.children):
        if len(c.extra) >= 2 and struct.unpack_from(rco.eo + "H", c.extra, 0)[0] == lang:
            return i
    return None


def extract_fonts(rco: Rco, tree: Entry, outdir: str, stats):
    d = os.path.join(outdir, DIR_FONT)
    ensure_dir(d)
    for e in tree.children:
        if e.type != 1 or len(e.extra) < 16:
            continue
        name = safe_name(e.label, "font_%d" % e.offset)
        with open(os.path.join(d, name + ".fnt"), "wb") as fp:
            fp.write(e.extra)
        stats["font"] += 1


def extract_vsmx(rco: Rco, tree: Entry, outdir: str, stats):
    d = os.path.join(outdir, DIR_VSMX)
    ensure_dir(d)
    for e in tree.children:
        if e.type != 1 or len(e.extra) < 8:
            continue
        name = safe_name(e.label, "script_%d" % e.offset)
        with open(os.path.join(d, name + ".vsmx"), "wb") as fp:
            fp.write(rco.resource(e))
        stats["vsmx"] += 1


# =========================================================================
# CLI
# =========================================================================

def main(argv=None):
    ap = argparse.ArgumentParser(
        prog=os.path.basename(sys.argv[0]) or "rco_extract.py",
        description="Extract PSP/PS3 .rco resource containers.",
        epilog="See also: `%(prog)s <command> --help`.\n"
               "`extract` pulls every resource kind by default and converts GIM\n"
               "textures to PNG.")
    sub = ap.add_subparsers(dest="cmd", required=True, metavar="command")

    p = sub.add_parser("info", help="print the PRF header and section summary")
    p.add_argument("rco", help="the .rco file to read")
    p.set_defaults(func=cmd_info)

    p = sub.add_parser("list", help="print the TOC tree")
    p.add_argument("rco", help="the .rco file to read")
    p.add_argument("--depth", type=int, default=0, metavar="N",
                   help="limit tree depth (0 = unlimited)")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("extract", help="write resources and the XML structure to a folder")
    p.add_argument("rco", help="the .rco file to extract")
    p.add_argument("-o", "--out", metavar="DIR",
                   help="output directory (default: <name>_out/)")
    for opt, what in (("text", "localised strings"),
                      ("image", "textures"),
                      ("sound", "sounds"),
                      ("model", "3D models"),
                      ("font", "font styles")):
        p.add_argument("--%s" % opt, action="store_true", default=True,
                       help="extract %s (default)" % what)
        p.add_argument("--no-%s" % opt, dest=opt, action="store_false",
                       help="skip %s" % what)
    p.add_argument("--vsmx", action="store_true",
                   help="extract embedded VSMX scripts (off by default)")
    p.add_argument("--gim", action="store_true",
                   help="keep raw .gim textures instead of converting them to PNG")
    p.add_argument("--no-wav", dest="wav", action="store_false",
                   help="keep raw .vag sounds instead of decoding them to WAV")
    p.add_argument("--max-depth", type=int, default=0, metavar="N",
                   help="limit XML structure depth (0 = unlimited)")
    p.set_defaults(func=cmd_extract)

    args = ap.parse_args(argv)
    try:
        args.func(args)
    except RcoError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    except FileNotFoundError:
        print("error: no such file: %s" % args.rco, file=sys.stderr)
        return 2
    except IsADirectoryError:
        print("error: %s is a directory, not an .rco file" % args.rco, file=sys.stderr)
        return 2
    except PermissionError:
        print("error: permission denied: %s" % args.rco, file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
