#!/usr/bin/env python3
"""Generate a flash-resident exact suffix index from the pinned offline snapshot."""
import argparse
from collections import Counter
import hashlib
import json
from os.path import commonprefix
from pathlib import Path
import re
import struct
from tempfile import NamedTemporaryFile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "data/hagezi"
OUTPUT = ROOT / "main/generated/blocklist.inc"
FACTORY = ROOT / "data/releases/factory-light.bin"
GROUP = 32
DIRECT_SYMBOLS = 14
LABEL = re.compile(rb"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?")


def read_rules():
    manifest = json.loads((SOURCE / "source.json").read_text())
    data = (SOURCE / "light-onlydomains.txt").read_bytes()
    for contents, key in [(data, "sha256"), ((SOURCE / "LICENSE").read_bytes(), "license_sha256")]:
        if hashlib.sha256(contents).hexdigest() != manifest[key]:
            raise ValueError(f"pinned {key} does not match the vendored input")
    rules = [line for line in data.splitlines() if line and not line.startswith(b"#")]
    if not rules or len(rules) != manifest["source_entries"] or len(set(rules)) != len(rules):
        raise ValueError("empty, duplicate or unexpected rule count")
    for name in rules:
        labels = name.split(b".")
        if len(labels) < 2 or len(name) > 253 or not all(LABEL.fullmatch(s) for s in labels):
            raise ValueError(f"invalid suffix rule {name!r}")
    # Reverse each full spelling so DNS suffixes become byte prefixes. A final
    # dot makes both equality and descendants exact at label boundaries.
    keys = []
    for key in sorted(name[::-1] + b"." for name in rules):
        if not keys or not key.startswith(keys[-1]):
            keys.append(key)
    return keys


def continuation_rows(group):
    for previous, key in zip(group, group[1:]):
        shared = len(commonprefix([previous, key]))
        yield shared, key[shared:] + b"\x00"


def c_array(name, c_type, values, line_width):
    lines = [f"static const {c_type} {name}[] = {{"]
    for offset in range(0, len(values), line_width):
        row = values[offset:offset + line_width]
        lines.append("    " + ", ".join(str(x) for x in row) + ",")
    lines.append("};")
    return "\n".join(lines)


def encode(keys):
    groups = [keys[i:i + GROUP] for i in range(0, len(keys), GROUP)]
    frequencies = Counter()
    for group in groups:
        for _, suffix in continuation_rows(group):
            frequencies.update(suffix)
    alphabet = sorted(frequencies, key=lambda c: (-frequencies[c], c))
    if len(alphabet) > DIRECT_SYMBOLS + 32:
        raise ValueError("the alphabet exceeds the 4/8-bit code space")
    codes = {}
    for i, value in enumerate(alphabet):
        if i < DIRECT_SYMBOLS:
            codes[value] = [i]
        else:
            n = i - DIRECT_SYMBOLS
            codes[value] = [DIRECT_SYMBOLS + n // 16, n % 16]

    anchors, compressed = bytearray(), bytearray()
    anchor_offsets, group_offsets = [], []
    for group in groups:
        anchor_offsets.append(len(anchors))
        anchors.extend(group[0] + b"\x00")
        group_offsets.append(len(compressed))
        nibbles = []
        for shared, suffix in continuation_rows(group):
            if shared < 15:
                nibbles.append(shared)
            else:
                nibbles.extend((15, shared // 16, shared % 16))
            for symbol in suffix:
                nibbles.extend(codes[symbol])
        if len(nibbles) % 2:
            nibbles.append(0)
        compressed.extend(16 * hi + lo for hi, lo in zip(nibbles[::2], nibbles[1::2]))

    return anchor_offsets, group_offsets, bytes(alphabet), bytes(anchors), bytes(compressed)


def render(keys):
    anchor_offsets, group_offsets, alphabet, anchors, compressed = encode(keys)
    groups = anchor_offsets
    factory = (struct.pack("<5I", len(keys), 0, len(alphabet), len(anchors), len(compressed))
               + struct.pack(f"<{len(groups)}I", *anchor_offsets)
               + struct.pack(f"<{len(groups)}I", *group_offsets) + alphabet + anchors + compressed)
    if len(factory) > 0xc8000:
        raise ValueError("factory table exceeds the fixed external-baseline region")
    sections = [
        "/* Generated from HaGeZi Multi LIGHT (GPL-3.0). See data/hagezi/LICENSE. */",
        f"#define RULE_COUNT {len(keys)}U\n#define GROUP_SIZE {GROUP}U\n"
        f"#define GROUP_COUNT {len(groups)}U\n#define MAX_RULE_KEY {max(map(len, keys))}U",
        c_array("baseline_sha256", "uint8_t", bytes.fromhex(json.loads((SOURCE / "source.json").read_text())["sha256"]), 16),
        "#ifdef SHIELD_EXTERNAL_BASE",
        f"#define FACTORY_LENGTH {len(factory)}U",
        c_array("factory_sha256", "uint8_t", hashlib.sha256(factory).digest(), 16),
        "#else",
        c_array("anchor_offsets", "uint32_t", anchor_offsets, 10),
        c_array("group_offsets", "uint32_t", group_offsets, 10),
        c_array("alphabet", "uint8_t", alphabet, 16),
        c_array("anchors", "uint8_t", anchors, 32),
        c_array("encoded", "uint8_t", compressed, 32),
        "#endif"
    ]
    table_bytes = len(anchors) + len(compressed) + len(alphabet) + len(groups) * 8
    return "\n\n".join(sections) + "\n", table_bytes, factory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify the committed index")
    args = parser.parse_args()
    keys = read_rules()
    content, size, factory = render(keys)
    if args.check:
        if not FACTORY.exists() or FACTORY.read_bytes() != factory:
            parser.exit(1, f"out of date: {FACTORY}\n")
        if not OUTPUT.exists() or OUTPUT.read_bytes() != content.encode("ascii"):
            parser.exit(1, f"out of date: {OUTPUT}\n")
    else:
        with NamedTemporaryFile(dir=FACTORY.parent, delete=False) as blob:
            blob.write(factory)
        Path(blob.name).chmod(0o644)
        Path(blob.name).replace(FACTORY)
        with NamedTemporaryFile(mode="w", encoding="ascii", dir=OUTPUT.parent,
                                delete=False) as output:
            output.write(content)
        Path(output.name).chmod(0o644)
        Path(output.name).replace(OUTPUT)
    print(f"{len(keys):,} suffix rules, {size:,} table bytes")


if __name__ == "__main__":
    main()
