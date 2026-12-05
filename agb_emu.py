#!/usr/bin/env python3
"""A minimal AGB (Game Boy Advance) emulator built to run ONE demo: Afire.

Afire (Archives/Afire.zip in the AGB archive) is a 4.5 KB, pure-ARM, mode-4
fire effect from 2000.  It needs no BIOS calls, no interrupts and no Thumb:
just ARM data-processing, loads/stores, branches and a VCOUNT poll.  This
emulator implements exactly that, plus enough of the GBA memory map and mode-4
rendering to produce real PNG frames of the effect.

It deliberately does NOT try to be a general GBA emulator:
  * ARM instructions only (no Thumb, no coprocessor, no SWI beyond a stub)
  * jumps directly to Afire's main() at 0x08000084 after setting up .data/.bss
  * VCOUNT always reads 160, so the demo's vsync loop exits immediately
  * frame output is written as PNG files (no display dependencies)

Usage:
    python3 agb_emu.py                       # run 60 frames, save PNGs
    python3 agb_emu.py --frames 200 --every 25 --out ./afire_frames
    python3 agb_emu.py --rom path/to/other.bin --single 0x08000084
"""

from __future__ import annotations

import argparse
import struct
import sys
import time
import zlib
from pathlib import Path

MASK = 0xFFFFFFFF
ROM_BASE = 0x08000000
MAIN = 0x08000084       # Afire's main(): push {r4-r7,lr}
STACK_TOP = 0x03008000  # top of 32 KB internal WRAM
DATA_SRC = 0x08000FAC   # ROM copy of .data (63 random16 values + 2 seeds)
DATA_DST = 0x03000000
DATA_LEN = 0x190
BSS_LEN = 0x50

WIDTH, HEIGHT = 240, 160

DEFAULT_ROM = Path.home() / "agb_demo/Afire.bin"


class ArmError(Exception):
    pass


def ror32(v: int, n: int) -> int:
    n &= 31
    if n == 0:
        return v & MASK
    return ((v >> n) | (v << (32 - n))) & MASK


def write_png(path: Path, rgb: bytearray, width: int = WIDTH, height: int = HEIGHT) -> None:
    """Write an RGB PNG using only the standard library."""
    def chunk(kind: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + kind + data +
                struct.pack(">I", zlib.crc32(kind + data) & MASK))

    raw = bytearray()
    stride = width * 3
    for y in range(height):
        raw.append(0)  # filter type 0
        raw += rgb[y * stride:(y + 1) * stride]
    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(bytes(raw), 6))
           + chunk(b"IEND", b""))
    path.write_bytes(png)


class GBA:
    def __init__(self, rom_path: Path, entry: int = MAIN):
        self.rom = bytearray(rom_path.read_bytes())
        if len(self.rom) < 0x1000:
            raise ArmError("ROM is too small")
        self.r = [0] * 16
        self.n = self.z = self.c = self.v = False
        self.pc = ROM_BASE + (entry & 0x00FFFFFF) if entry < ROM_BASE else entry
        self.sp = STACK_TOP
        self.r[13] = self.sp
        self.r[14] = ROM_BASE + 0x210  # dummy return address
        self.dispcnt = 0
        self.cycles = 0
        self.frames = 0
        self.vsync_hits = 0
        self.ewram = bytearray(0x40000)
        self.iwram = bytearray(0x8000)
        self.palette = bytearray(0x400)
        self.vram = bytearray(0x18000)
        self.oam = bytearray(0x400)
        self.io = bytearray(0x400)

        # The CRT startup normally copies this.  We skip the CRT and do it here.
        src = DATA_SRC - ROM_BASE
        self.iwram[0:DATA_LEN] = self.rom[src:src + DATA_LEN]
        # .bss is already zero in our fresh iwram.

    # ------------------------------------------------------------------ memory

    def read8(self, a: int) -> int:
        a &= MASK
        region = a >> 24
        if region in (0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D):
            off = (a - ROM_BASE) % len(self.rom)
            return self.rom[off]
        if region == 0x02:
            return self.ewram[a & 0x3FFFF]
        if region == 0x03:
            return self.iwram[a & 0x7FFF]
        if region == 0x04:
            a &= 0x3FF
            if a == 0x006:  # VCOUNT low byte: force vsync to succeed
                return 160
            if a == 0x007:
                return 0
            word = self.io[a & ~1] | (self.io[(a & ~1) + 1] << 8)
            return word & 0xFF if not (a & 1) else word >> 8
        if region == 0x05:
            return self.palette[a & 0x3FF]
        if region == 0x06:
            return self.vram[a & 0x17FFF]
        if region == 0x07:
            return self.oam[a & 0x3FF]
        return 0

    def write8(self, a: int, val: int) -> None:
        a &= MASK
        val &= 0xFF
        region = a >> 24
        if region == 0x02:
            self.ewram[a & 0x3FFFF] = val
        elif region == 0x03:
            self.iwram[a & 0x7FFF] = val
        elif region == 0x04:
            a &= 0x3FF
            self.io[a] = val
            if a <= 1:
                self.dispcnt = self.io[0] | (self.io[1] << 8)
        elif region == 0x05:
            self.palette[a & 0x3FF] = val
        elif region == 0x06:
            self.vram[a & 0x17FFF] = val
        elif region == 0x07:
            self.oam[a & 0x3FF] = val

    def read16(self, a: int) -> int:
        return self.read8(a) | (self.read8(a + 1) << 8)

    def write16(self, a: int, val: int) -> None:
        self.write8(a, val & 0xFF)
        self.write8(a + 1, val >> 8)

    def read32(self, a: int) -> int:
        return self.read16(a) | (self.read16(a + 2) << 16)

    def write32(self, a: int, val: int) -> None:
        self.write16(a, val & 0xFFFF)
        self.write16(a + 2, val >> 16)

    # --------------------------------------------------------------- ARM flags

    def cond(self, code: int) -> bool:
        c, z, n, v = self.c, self.z, self.n, self.v
        return {
            0x0: z, 0x1: not z, 0x2: c, 0x3: not c,
            0x4: n, 0x5: not n, 0x6: v, 0x7: not v,
            0x8: c and not z, 0x9: (not c) or z,
            0xA: n == v, 0xB: n != v, 0xC: (not z) and (n == v),
            0xD: z or (n != v), 0xE: True, 0xF: True,
        }[code]

    def shift(self, value: int, stype: int, amount: int, carry: bool):
        value &= MASK
        if amount == 0:
            return value, carry
        if stype == 0:  # LSL
            if amount >= 32:
                return 0, bool((value >> 31) & 1) if amount == 32 else False
            return (value << amount) & MASK, bool((value >> (32 - amount)) & 1)
        if stype == 1:  # LSR
            if amount >= 32:
                return 0, bool((value >> 31) & 1) if amount == 32 else False
            return value >> amount, bool((value >> (amount - 1)) & 1)
        if stype == 2:  # ASR
            sign = bool(value & 0x80000000)
            if amount >= 32:
                return (MASK if sign else 0), sign
            return ((value >> amount) | (MASK << (32 - amount) if sign else 0)) & MASK, \
                bool((value >> (amount - 1)) & 1)
        # ROR / RRX
        amount &= 31
        if amount == 0:
            return (value >> 1) | (int(carry) << 31), bool(value & 1)
        return ror32(value, amount), bool((value >> (amount - 1)) & 1)

    def alu(self, op: int, a: int, b: int, setflags: bool, carry_in: bool) -> int:
        c_in = int(carry_in)
        if op == 0:   # AND
            res = a & b
        elif op == 1:  # EOR
            res = a ^ b
        elif op == 2:  # SUB
            total = a + (b ^ MASK) + 1
            res = total & MASK
            if setflags:
                self.v = bool((a ^ b) & (a ^ res) & 0x80000000)
        elif op == 3:  # RSB
            total = b + (a ^ MASK) + 1
            res = total & MASK
            if setflags:
                self.v = bool((b ^ a) & (b ^ res) & 0x80000000)
        elif op == 4:  # ADD
            total = a + b
            res = total & MASK
            if setflags:
                self.v = bool((~(a ^ b)) & (a ^ res) & 0x80000000)
        elif op == 5:  # ADC
            total = a + b + c_in
            res = total & MASK
            if setflags:
                self.v = bool((~(a ^ b)) & (a ^ res) & 0x80000000)
        elif op == 6:  # SBC
            total = a + (b ^ MASK) + c_in
            res = total & MASK
            if setflags:
                self.v = bool((a ^ b) & (a ^ res) & 0x80000000)
        elif op == 7:  # RSC
            total = b + (a ^ MASK) + c_in
            res = total & MASK
            if setflags:
                self.v = bool((b ^ a) & (b ^ res) & 0x80000000)
        elif op == 10:  # CMP (like SUB, no result)
            total = a + (b ^ MASK) + 1
            res = total & MASK
            if setflags:
                self.v = bool((a ^ b) & (a ^ res) & 0x80000000)
        elif op == 11:  # CMN (like ADD, no result)
            total = a + b
            res = total & MASK
            if setflags:
                self.v = bool((~(a ^ b)) & (a ^ res) & 0x80000000)
        elif op == 12:  # ORR
            res = a | b
        elif op == 13:  # MOV
            res = b
        elif op == 14:  # BIC
            res = a & (b ^ MASK)
        elif op == 15:  # MVN
            res = b ^ MASK
        else:
            raise ArmError(f"unsupported ALU op {op}")
        if setflags:
            self.n = bool(res & 0x80000000)
            self.z = res == 0
            if op in (0, 1, 8, 9, 12, 13, 14, 15):
                pass  # C set by caller from barrel shifter
            else:
                self.c = total > MASK
        return res & MASK

    # ------------------------------------------------------------------ stepping

    def step(self) -> None:
        pc = self.pc & MASK
        ins = self.read32(pc)
        self.pc = (pc + 4) & MASK
        cond = ins >> 28
        if not self.cond(cond):
            return
        self.cycles += 1

        # Detect the demo's vsync() entry so we know when a frame is done.
        if pc == ROM_BASE + 0x6C:
            self.frames += 1

        bits = (ins >> 25) & 7

        # ---- branch ---------------------------------------------------------
        if bits == 5:
            off = ins & 0xFFFFFF
            if off & 0x800000:
                off -= 0x1000000
            target = (pc + 8 + (off << 2)) & MASK
            if ins & 0x01000000:  # BL
                self.r[14] = (pc + 4) & MASK
            self.pc = target
            return

        # ---- block data transfer (LDM / STM) --------------------------------
        if bits == 4:
            p, u, w, load = bool(ins & 0x01000000), bool(ins & 0x00800000), \
                bool(ins & 0x00200000), bool(ins & 0x00100000)
            rn = (ins >> 16) & 0xF
            rlist = ins & 0xFFFF
            addr = self.r[rn]
            if p:
                addr = (addr + 4) & MASK if u else (addr - 4) & MASK
            for i in range(16):
                if not (rlist & (1 << i)):
                    continue
                if load:
                    self.r[i] = self.read32(addr)
                else:
                    self.write32(addr, self.r[i] if i != rn or not w else self.r[i])
                addr = (addr + 4) & MASK if u else (addr - 4) & MASK
            if w:
                self.r[rn] = addr if not p else (addr - 4) & MASK if u else (addr + 4) & MASK
            if load and (rlist & (1 << 15)):
                self.pc = self.r[15] & MASK
            return

        # ---- halfword / signed-byte transfers -------------------------------
        if bits == 0 and (ins & 0x90) == 0x90 and (ins & 0x60) != 0:
            p, u, immediate, w, load = (bool(ins & 0x01000000), bool(ins & 0x00800000),
                                        bool(ins & 0x00400000), bool(ins & 0x00200000),
                                        bool(ins & 0x00100000))
            rn, rd = (ins >> 16) & 0xF, (ins >> 12) & 0xF
            if immediate:
                offset = (((ins >> 8) & 0xF) << 4) | (ins & 0xF)
                sc = int((ins >> 6) & 3)
            else:
                rm = ins & 0xF
                offset = self.r[rm]
                sc = int((ins >> 5) & 3)
            addr = self.r[rn]
            if p:
                addr = (addr + offset) & MASK if u else (addr - offset) & MASK
            if load:
                if sc & 1:  # halfword
                    val = self.read16(addr)
                else:       # signed byte
                    val = self.read8(addr)
                    if val & 0x80:
                        val |= 0xFFFFFF00
                self.r[rd] = val & MASK
            else:
                self.write16(addr, self.r[rd] & 0xFFFF)
            if (w or not p) and rd != rn:
                self.r[rn] = (self.r[rn] + offset) & MASK if u else (self.r[rn] - offset) & MASK
            elif w or not p:
                self.r[rn] = addr
            return

        # ---- single data transfers (word / byte) ----------------------------
        if bits in (2, 3):
            p, u, byte, w, load = (bool(ins & 0x01000000), bool(ins & 0x00800000),
                                   bool(ins & 0x00400000), bool(ins & 0x00200000),
                                   bool(ins & 0x00100000))
            rn, rd = (ins >> 16) & 0xF, (ins >> 12) & 0xF
            if bits == 2:
                offset = ins & 0xFFF
                carry = self.c
            else:
                rm = ins & 0xF
                stype = (ins >> 5) & 3
                amount = (ins >> 7) & 0x1F
                offset, carry = self.shift(self.r[rm], stype, amount, self.c)
            addr = self.r[rn]
            if p:
                addr = (addr + offset) & MASK if u else (addr - offset) & MASK
            if load:
                val = self.read8(addr) if byte else self.read32(addr)
                self.r[rd] = val
                if rd == 15:
                    self.pc = val & MASK
            else:
                if byte:
                    self.write8(addr, self.r[rd] & 0xFF)
                else:
                    self.write32(addr, self.r[rd])
            if w or not p:
                if rn == rd and load:
                    pass
                else:
                    self.r[rn] = (self.r[rn] + offset) & MASK if u else (self.r[rn] - offset) & MASK
            return

        # ---- data processing -------------------------------------------------
        if bits in (0, 1):
            op = (ins >> 21) & 0xF
            s = bool(ins & 0x00100000)
            rn, rd = (ins >> 16) & 0xF, (ins >> 12) & 0xF
            a = self.r[rn]
            if bits == 1:
                imm = ins & 0xFF
                rot = ((ins >> 8) & 0xF) * 2
                b = ror32(imm, rot)
                carry = bool((b >> 31) & 1) if rot else self.c
            else:
                rm = ins & 0xF
                stype = (ins >> 5) & 3
                amount = (ins >> 7) & 0x1F
                b, carry = self.shift(self.r[rm], stype, amount, self.c)
            # TST/TEQ/CMP/CMN always set flags; S is ignored for them.
            setflags = s or op in (8, 9, 10, 11)
            # For logical ops the shifter carry-out goes into C.
            saved_c = self.c
            if op in (0, 1, 8, 9, 12, 13, 14, 15):
                self.c = carry
            res = self.alu(op, a, b, setflags, saved_c)
            if op not in (8, 9, 10, 11):
                self.r[rd] = res
                if rd == 15:
                    self.pc = res & MASK
            return

        raise ArmError(f"unsupported instruction 0x{ins:08x} at 0x{pc:08x}")

    # ------------------------------------------------------------------ display

    def render(self) -> bytearray:
        out = bytearray(WIDTH * HEIGHT * 3)
        mode = self.dispcnt & 7
        frame_base = 0x0600A000 if (self.dispcnt & 0x10) else 0x06000000
        for y in range(HEIGHT):
            for x in range(WIDTH):
                idx = (y * WIDTH + x) * 3
                if mode == 4:
                    pal_index = self.vram[(frame_base - 0x06000000) + y * WIDTH + x]
                    color = self.palette[pal_index * 2] | (self.palette[pal_index * 2 + 1] << 8)
                elif mode == 3:
                    off = (frame_base - 0x06000000) + (y * WIDTH + x) * 2
                    color = self.vram[off] | (self.vram[off + 1] << 8)
                else:
                    color = 0
                r = ((color & 0x1F) * 255 + 15) // 31
                g = (((color >> 5) & 0x1F) * 255 + 15) // 31
                b = (((color >> 10) & 0x1F) * 255 + 15) // 31
                out[idx] = r
                out[idx + 1] = g
                out[idx + 2] = b
        return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Minimal AGB emulator for the Afire demo")
    ap.add_argument("--rom", type=Path, default=DEFAULT_ROM, help="GBA ROM to run")
    ap.add_argument("--entry", type=lambda s: int(s, 0), default=MAIN,
                    help="entry point (default: Afire main 0x08000084)")
    ap.add_argument("--frames", type=int, default=60, help="number of frames to render")
    ap.add_argument("--every", type=int, default=20, help="save a PNG every N frames")
    ap.add_argument("--out", type=Path, default=Path("afire_frames"), help="PNG output folder")
    ap.add_argument("--max-instructions", type=int, default=0,
                    help="safety limit (0 = no limit)")
    args = ap.parse_args(argv)

    if not args.rom.is_file():
        print(f"error: no such ROM: {args.rom}", file=sys.stderr)
        return 2
    args.out.mkdir(parents=True, exist_ok=True)

    emu = GBA(args.rom, args.entry)
    t0 = time.time()
    last = 0
    saved = set()
    while emu.frames <= args.frames:
        if args.max_instructions and emu.cycles >= args.max_instructions:
            print("instruction limit reached", file=sys.stderr)
            break
        emu.step()
        if emu.frames != last:
            last = emu.frames
            if last == 1 or last % args.every == 0 or last == args.frames + 1:
                png = args.out / f"frame_{last:04d}.png"
                write_png(png, emu.render())
                saved.add(last)
                print(f"frame {last:4d}  cycles={emu.cycles:>10}  -> {png}")
    elapsed = time.time() - t0
    print(f"\nDone: {emu.cycles:,} instructions, {len(saved)} PNG(s), {elapsed:.1f}s "
          f"({emu.cycles / max(elapsed, 0.001) / 1e6:.2f} M instr/s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
