"""Measure the exact production encoder on local HaGeZi snapshots. No network I/O."""
import argparse
import hashlib
from pathlib import Path
import zlib

from build_blocklist import encode, LABEL, read_rules

SLOT = 0x1E0000 // 2
HEADER_SECTOR = 4096


def keys_from_source(path):
    names = [n for n in path.read_bytes().splitlines() if n and not n.startswith(b"#")]
    for n in names:
        labels = n.split(b".")
        if len(labels) < 2 or len(n) > 253 or not all(LABEL.fullmatch(l) for l in labels):
            raise ValueError(f"invalid domain in {path}: {n!r}")
    return compact(sorted({n[::-1] + b"." for n in names}))


def compact(keys):
    result = []
    for key in keys:
        if not result or not key.startswith(result[-1]):
            result.append(key)
    return result


def size(keys):
    a, g, alphabet, anchors, encoded = encode(keys)
    return 4 * (len(a) + len(g)) + len(alphabet) + len(anchors) + len(encoded)


def measure(name, keys, baseline):
    extra = sorted(set(keys) - baseline)
    data_size = 20 + (len(baseline) + 7) // 8 + size(extra)
    print(f"{name}: {len(keys):,} canonical; {size(keys):,} full; {len(extra):,} additions; "
          f"{data_size:,} delta; {SLOT - HEADER_SECTOR - data_size:,} A/B headroom")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for edition in ("normal", "pro", "ultimate", "tif"):
        cli.add_argument(edition, type=Path)
    cli.add_argument("--single-bank", action="store_true",
                     help="measure a fitting Ultimate/TIF prefix for a single-bank layout")
    args = cli.parse_args()
    baseline = set(read_rules())
    measure("bundled Light", sorted(baseline), baseline)
    data = {}
    for edition in ("normal", "pro", "ultimate", "tif"):
        path = getattr(args, edition)
        print(edition, hashlib.sha256(path.read_bytes()).hexdigest())
        data[edition] = keys_from_source(path)
        if edition != "tif":
            measure(edition, data[edition], baseline)
    union = compact(sorted(set(data["ultimate"]) | set(data["tif"])))
    # Keep the entire irredundant Ultimate contribution, then sample other
    # TIF rules evenly by SHA-256 rather than concentrating on selected TLDs.
    core = set(union).intersection(data["ultimate"])
    other = sorted(set(union) - core, key=lambda k: hashlib.sha256(k).digest())
    sample = sorted(core.union(other[:537000-len(core)]))
    if len(sample) != 537000:
        raise ValueError("snapshot does not contain enough independent suffixes")
    measure("mixed exact 537k", sample, baseline)
    print("537k reverse-sorted byte stream zlib-9 (no index):",
          len(zlib.compress(b"\0".join(sample), level=9)))
    if args.single_bank:
        limit = 2 * SLOT - HEADER_SECTOR
        def candidate_size(extra_count):
            wanted = core.union(other[:extra_count])
            return 20 + (len(baseline) + 7) // 8 + size(sorted(wanted - baseline))
        # Find a fitting point in the same deterministic ordering as the 537k
        # benchmark. Restart keys and alphabet selection can vary across nearby
        # counts, so report the measured prefix and its immediate successor.
        lo, hi = 0, len(sample) - len(core)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if candidate_size(mid) <= limit:
                lo = mid
            else:
                hi = mid - 1
        for count in (lo, lo + 1):
            used = candidate_size(count)
            print(f"single-bank prefix: {len(core) + count:,} rules, "
                  f"{used:,} payload bytes, {limit - used:,} headroom")


if __name__ == "__main__":
    main()
