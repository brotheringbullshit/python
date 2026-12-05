#!/usr/bin/env python3
import struct
import wave
import os

def decode_dsp_adpcm(data):
    """Decode DSP-ADPCM (GameCube/3DS format) to 16-bit PCM"""
    # Header: 16 int16 coefficients (8 pairs), then frames
    # Each frame: 1 byte header (pair<<4 | shift), 14 nibbles (7 bytes)
    # Sample formula: s = (n * (2048 << shift) + 1024 + c1*h1 + c2*h2) >> 11, clamped to 16-bit
    # where h1, h2 are previous two decoded samples (0 at start)
    
    coeffs = struct.unpack('<16h', data[:32])  # 8 pairs of int16 (Q11)
    frames_data = data[32:]
    
    samples = []
    h1 = h2 = 0
    
    for i in range(0, len(frames_data), 8):
        if i + 8 > len(frames_data):
            break
        frame = frames_data[i:i+8]
        header = frame[0]
        pair = header >> 4
        shift = header & 0xF
        c1 = coeffs[pair * 2]
        c2 = coeffs[pair * 2 + 1]
        
        # 14 nibbles in 7 bytes
        nibbles = []
        for b in frame[1:8]:
            nibbles.append((b >> 4) & 0xF)
            nibbles.append(b & 0xF)
        
        for n in nibbles[:14]:
            # Sign extend 4-bit to 16-bit
            if n >= 8:
                n = n - 16
            
            # s = (n * (2048 << shift) + 1024 + c1*h1 + c2*h2) >> 11
            s = (n * (2048 << shift) + 1024 + c1 * h1 + c2 * h2) >> 11
            
            # Clamp to 16-bit
            s = max(-32768, min(32767, s))
            
            samples.append(s)
            h2 = h1
            h1 = s
    
    return samples

def convert_sound(input_path, output_path, sample_rate=32728):
    with open(input_path, 'rb') as f:
        data = f.read()
    
    samples = decode_dsp_adpcm(data)
    
    with wave.open(output_path, 'wb') as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(sample_rate)
        wav.writeframes(struct.pack('<' + 'h' * len(samples), *samples))
    
    print(f"  Converted {len(samples)} samples -> {output_path}")
    return len(samples)

# Convert all sounds
os.makedirs('/home/goodhader9/extracted/wav', exist_ok=True)

sound_names = {
    0: 'startup',
    1: 'shop',
    2: 'dl_complete',
    3: 'select',
    4: 'back',
    5: 'move',
    6: 'home'
}

print("Converting DSP-ADPCM to WAV...")
for i in range(7):
    in_path = f'/home/goodhader9/extracted/sound_{i}.bin'
    out_path = f'/home/goodhader9/extracted/wav/sound_{i}_{sound_names[i]}.wav'
    if os.path.exists(in_path):
        convert_sound(in_path, out_path)

print("Done!")
