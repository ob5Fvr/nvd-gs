#!/usr/bin/env python3
"""
analyze_section.py -- offline binary-structure analyzer for a dumped section.

Pure stdlib. Operates only on local files produced by SectionDump.exe; it does
not touch the live section or any driver.

Usage:
    python analyze_section.py section.bin [section_before.bin]

Passes:
  1. Structural classification of DWORD/QWORD values at aligned offsets.
  2. Shannon entropy per 0x100 block.
  3. Optional byte-diff against a second file, cross-referenced to the map.

Outputs a table to stdout and writes section_map.json.
"""

import json
import math
import struct
import sys
from collections import Counter
from pathlib import Path


# --------------------------------------------------------------------------
# Classification
# --------------------------------------------------------------------------

def classify_dword(off, val):
    """Return (class, annotation) for a 4-byte value, or (None, None)."""
    # magic / signature: at offset 0 or every 0x100 boundary
    if (off == 0 or off % 0x100 == 0) and val != 0 and val != 0xFFFFFFFF:
        return "magic", "section signature candidate"
    # size / length: multiple of 0x10 or 0x1000 within a plausible range
    if (val % 0x10 == 0 or val % 0x1000 == 0) and 0x10 <= val <= 0x10000000:
        return "size", "value=0x%x" % val
    # version: small value near the header
    if val < 0x10000 and off < 0x40:
        return "version", "value=%d" % val
    # count: small positive value
    if 0 < val < 0x1000:
        return "count", "value=%d" % val
    return None, None


def classify_qword(off, val):
    """Return (class, annotation) for an 8-byte value, or (None, None)."""
    # large size: page-aligned, in the 1 MiB .. 4 GiB range
    if val % 0x1000 == 0 and 0x100000 < val < 0x100000000:
        return "large_size", "value=0x%x" % val
    # user-mode VA pointer range
    if 0x10000 <= val <= 0x7FFFFFFFFFFF:
        return "pointer", "user-mode VA candidate 0x%x" % val
    return None, None


def raw_hex(data, off, n):
    return " ".join("%02X" % b for b in data[off:off + n])


# --------------------------------------------------------------------------
# Structural pass
# --------------------------------------------------------------------------

def structural_pass(data):
    rows = []          # (off, size, raw, cls, annotation)
    section_map = {}   # "0x..": {...}

    # DWORD pass (4-byte aligned)
    for off in range(0, len(data) - 3, 4):
        (val,) = struct.unpack_from("<I", data, off)
        cls, ann = classify_dword(off, val)
        if cls is None:
            continue
        raw = raw_hex(data, off, 4)
        rows.append((off, 4, raw, cls, ann))
        section_map["0x%x" % off] = {
            "size": 4, "raw": raw, "class": cls, "value": val,
        }

    # QWORD pass (8-byte aligned); 4-byte entries win on key collision
    for off in range(0, len(data) - 7, 8):
        (val,) = struct.unpack_from("<Q", data, off)
        cls, ann = classify_qword(off, val)
        if cls is None:
            continue
        raw = raw_hex(data, off, 8)
        rows.append((off, 8, raw, cls, ann))
        key = "0x%x" % off
        if key not in section_map:
            section_map[key] = {
                "size": 8, "raw": raw, "class": cls, "value": val,
            }

    rows.sort(key=lambda r: (r[0], r[1]))
    return rows, section_map


def print_structural(rows):
    print("%-10s  %-4s  %-23s  %-13s  %s" %
          ("OFFSET", "SIZE", "RAW_HEX", "CLASS", "ANNOTATION"))
    for off, size, raw, cls, ann in rows:
        print("0x%08X  %-4d  %-23s  %-13s  %s" % (off, size, raw, cls, ann))


# --------------------------------------------------------------------------
# Entropy pass
# --------------------------------------------------------------------------

def shannon_entropy(block):
    if not block:
        return 0.0
    counts = Counter(block)
    n = len(block)
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


def annotate_entropy(ent):
    if ent < 1.0:
        return "[ZERO/PAD]"
    if ent < 4.0:
        return "[STRUCTURED DATA]"
    if ent < 6.5:
        return "[DENSE DATA / TABLE]"
    return "[POINTER TABLE / COMPRESSED]"


def print_entropy(data):
    blocks = []
    for off in range(0, len(data), 0x100):
        block = data[off:off + 0x100]
        ent = shannon_entropy(block)
        blocks.append((off, len(block), ent))
    blocks.sort(key=lambda b: b[2], reverse=True)

    print()
    print("ENTROPY (per 0x100 block, highest first)")
    print("%-10s  %-8s  %-7s  %s" % ("OFFSET", "LEN", "ENTROPY", "ANNOTATION"))
    for off, length, ent in blocks:
        print("0x%08X  %-8d  %-7.3f  %s"
              % (off, length, ent, annotate_entropy(ent)))


# --------------------------------------------------------------------------
# Diff pass
# --------------------------------------------------------------------------

def changed_ranges(a, b):
    n = max(len(a), len(b))
    ranges = []
    start = None
    for i in range(n):
        ba = a[i] if i < len(a) else None
        bb = b[i] if i < len(b) else None
        if ba != bb:
            if start is None:
                start = i
        else:
            if start is not None:
                ranges.append((start, i - 1))
                start = None
    if start is not None:
        ranges.append((start, n - 1))
    return ranges


def _slice_hex(data, lo, hi, cap=16):
    end = min(hi + 1, lo + cap, len(data))
    out = " ".join("%02X" % data[i] for i in range(lo, end))
    if hi + 1 > lo + cap:
        out += " ..."
    return out if out else "(absent)"


def print_diff(before, after, section_map):
    ranges = changed_ranges(before, after)
    print()
    print("DIFF  before=%d bytes  after=%d bytes  changed_ranges=%d"
          % (len(before), len(after), len(ranges)))
    if not ranges:
        print("  (no byte differences)")
        return

    for lo, hi in ranges:
        bhex = _slice_hex(before, lo, hi)
        ahex = _slice_hex(after, lo, hi)
        line = "CHANGED  0x%05X-0x%05X  before: %s  after: %s" % (lo, hi, bhex, ahex)

        # DWORD delta annotation for a clean 4-byte aligned change
        if (hi - lo + 1) == 4 and lo % 4 == 0 \
                and lo + 4 <= len(before) and lo + 4 <= len(after):
            (bv,) = struct.unpack_from("<I", before, lo)
            (av,) = struct.unpack_from("<I", after, lo)
            delta = av - bv
            sign = "+" if delta >= 0 else "-"
            line += "  (delta: %s%d at DWORD)" % (sign, abs(delta))
        print(line)

        # cross-reference against the structural map: exact aligned hit first,
        # otherwise the classified field that encloses this offset.
        key = "0x%x" % lo
        if key in section_map:
            m = section_map[key]
            print("         -> map[%s]: class=%s size=%s raw=%s"
                  % (key, m["class"], m["size"], m["raw"]))
        else:
            for base in (lo & ~0x3, lo & ~0x7):
                bkey = "0x%x" % base
                m = section_map.get(bkey)
                if m and base + m["size"] > lo:
                    print("         -> inside map[%s] (+%d): class=%s size=%s raw=%s"
                          % (bkey, lo - base, m["class"], m["size"], m["raw"]))
                    break


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main(argv):
    if len(argv) < 2:
        print("usage: python analyze_section.py section.bin [section_before.bin]")
        return 2

    path = Path(argv[1])
    if not path.is_file():
        print("[!] not a file: %s" % path)
        return 1
    data = path.read_bytes()
    print("[+] loaded %s (%d bytes)" % (path, len(data)))

    rows, section_map = structural_pass(data)
    print_structural(rows)

    map_path = Path("section_map.json")
    map_path.write_text(json.dumps(section_map, indent=2), encoding="utf-8")
    print()
    print("[+] wrote %s (%d classified offsets)" % (map_path, len(section_map)))

    print_entropy(data)

    if len(argv) >= 3:
        other = Path(argv[2])
        if not other.is_file():
            print("[!] diff file not found: %s" % other)
            return 1
        before = other.read_bytes()
        after = data
        print_diff(before, after, section_map)

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
