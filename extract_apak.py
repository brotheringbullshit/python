#!/usr/bin/env python3
import struct
import os

with open('/home/goodhader9/assets.pak', 'rb') as f:
    data = f.read()

# PakHead: 32 bytes at offset 0
header = struct.unpack('<4sIIIIIII', data[:32])
magic, version, table_offset, table_size, arena, sound_off, sound_count, reserved = header

print(f"Magic: {magic}")
print(f"Version: {version}")
print(f"Table offset: {table_offset} (0x{table_offset:X})")
print(f"Table size: {table_size} (0x{table_size:X})")
print(f"Arena size: {arena} (0x{arena:X})")
print(f"Sound offset: {sound_off} (0x{sound_off:X})")
print(f"Sound count: {sound_count}")

# Table has 32-byte header at table_offset, then 192 entries of 24 bytes each
entries_start = table_offset + 32
num_entries = 192

# Parse entries: 6 u32s each (24 bytes)
# id, flags(high16=w, low16=type), wh(high16=h, low16=w), off, csize, usize
entries = []
for i in range(num_entries):
    offset = entries_start + i * 24
    entry_data = data[offset:offset+24]
    words = struct.unpack('<6I', entry_data)
    id_ = words[0]
    flags = words[1]
    wh = words[2]
    off = words[3]
    csize = words[4]
    usize = words[5]
    
    w = (flags >> 16) & 0xFFFF
    type_ = flags & 0xFFFF
    h = (wh >> 16) & 0xFFFF
    # For square images, h=0 means h=w
    if h == 0:
        h = w
    
    entries.append({
        'id': id_,
        'type': type_,
        'w': w,
        'h': h,
        'off': off,
        'csize': csize,
        'usize': usize
    })

type_names = {0: 'ALPHA8', 1: 'RGBA', 2: 'FONT'}
print(f"\nParsed {len(entries)} entries (valid: {sum(1 for e in entries if e['id'] < 10000)}):")
for e in entries:
    if e['id'] >= 10000:  # Skip garbage entries at the end
        break
    tname = type_names.get(e['type'], f'UNKNOWN({e["type"]})')
    print(f"  id={e['id']:3d} type={tname:6s} w={e['w']:4d} h={e['h']:4d} off=0x{e['off']:08X} csize={e['csize']:6d} usize={e['usize']:6d}")

# RLE decoder
def decode_rle(encoded):
    out = bytearray()
    i = 0
    while i < len(encoded):
        ctrl = encoded[i]
        i += 1
        if ctrl == 0:
            break
        if ctrl <= 0x7F:
            if i >= len(encoded):
                break
            val = encoded[i]
            i += 1
            out.extend([val] * ctrl)
        else:
            length = ctrl - 0x80
            out.extend(encoded[i:i+length])
            i += length
    return bytes(out)

# Extract valid entries
os.makedirs('/home/goodhader9/extracted', exist_ok=True)

print("\nExtracting valid entries...")
valid_count = 0
for e in entries:
    if e['id'] >= 10000:
        break
    
    payload = data[e['off']:e['off'] + e['csize']]
    decoded = decode_rle(payload)
    
    expected = e['w'] * e['h'] * (4 if e['type'] == 1 else 1)
    if e['type'] == 2:  # Font has different structure
        expected = e['usize']
    
    if len(decoded) != expected:
        print(f"  WARNING: id={e['id']} decoded {len(decoded)} != expected {expected} (usize={e['usize']})")
    
    tname = type_names.get(e['type'], f'type{e["type"]}')
    if e['type'] == 0:  # ALPHA8
        with open(f'/home/goodhader9/extracted/asset_{e["id"]:03d}_alpha8_{e["w"]}x{e["h"]}.raw', 'wb') as f:
            f.write(decoded)
    elif e['type'] == 1:  # RGBA
        with open(f'/home/goodhader9/extracted/asset_{e["id"]:03d}_rgba_{e["w"]}x{e["h"]}.raw', 'wb') as f:
            f.write(decoded)
    elif e['type'] == 2:  # FONT
        with open(f'/home/goodhader9/extracted/asset_{e["id"]:03d}_font.raw', 'wb') as f:
            f.write(decoded)
    else:
        with open(f'/home/goodhader9/extracted/asset_{e["id"]:03d}_unknown.raw', 'wb') as f:
            f.write(decoded)
    
    valid_count += 1

# Extract sounds
print("\nExtracting sounds...")
for i in range(sound_count):
    offset = sound_off + i * 24
    s = struct.unpack('<IIIIII', data[offset:offset+24])
    payload = data[s[4]:s[4] + s[5]]
    with open(f'/home/goodhader9/extracted/sound_{s[0]}.bin', 'wb') as f:
        f.write(payload)
    print(f"  sound {s[0]}: {len(payload)} bytes, rate={s[2]}, samples={s[3]}")

print(f"\nDone! Extracted {valid_count} assets + {sound_count} sounds to /home/goodhader9/extracted/")
