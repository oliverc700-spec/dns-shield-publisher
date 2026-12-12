"""Create and verify signed offline DNS Shield releases (P-256/SHA-256)."""
import argparse
import hashlib
import json
from pathlib import Path
import os
import struct
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from build_blocklist import SOURCE, read_rules, encode
from measure_capacity import keys_from_source

MAGIC = b"DNSDB002"
HEADER = struct.Struct("<8sII32s32s")
HEADER_BYTES = HEADER.size + 64
MAX_PAYLOAD = 0xF0000 - 4096
DEFAULT_KEY = Path.home() / ".local/share/dns-shield-release/publisher-p256.pem"


def payload(target):
    base = read_rules()
    wanted = set(target)
    removed = bytearray((len(base) + 7) // 8)
    muted = 0
    for i, key in enumerate(base):
        if key not in wanted:
            removed[i // 8] |= 1 << (i % 8)
            muted += 1
    added = sorted(wanted - set(base))
    a, g, alphabet, anchors, encoded = encode(added)
    data = (struct.pack("<5I", len(added), muted, len(alphabet), len(anchors), len(encoded))
            + removed + struct.pack(f"<{len(a)}I", *a) + struct.pack(f"<{len(g)}I", *g)
            + alphabet + anchors + encoded)
    if not target or len(data) > MAX_PAYLOAD:
        raise ValueError(f"target has {len(target)} rules and {len(data):,} payload bytes, "
                         f"limit {MAX_PAYLOAD:,}")
    return data


def assemble(target, generation, key):
    if not 1 <= generation <= 0xffffffff:
        raise ValueError("generation must be in [1, 4294967295]")
    data = payload(target)
    base_sha = bytes.fromhex(json.loads((SOURCE / "source.json").read_text())["sha256"])
    header = HEADER.pack(MAGIC, generation, len(data), base_sha, hashlib.sha256(data).digest())
    der = key.sign(header, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    return header + r.to_bytes(32, "big") + s.to_bytes(32, "big") + data


def verifier():
    import re
    header = (SOURCE.parents[1] / "main/db_public_key.h").read_text()
    pub = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-f]{2})", header))
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub)


def verify(blob, public_key=None):
    if not HEADER_BYTES < len(blob) <= HEADER_BYTES + MAX_PAYLOAD:
        raise ValueError("invalid bundle length")
    header = blob[:HEADER.size]
    magic, generation, length, base_sha, sha = HEADER.unpack(header)
    desired_base = bytes.fromhex(json.loads((SOURCE / "source.json").read_text())["sha256"])
    if (magic != MAGIC or not generation or base_sha != desired_base or len(blob) != HEADER_BYTES + length
            or hashlib.sha256(blob[HEADER_BYTES:]).digest() != sha):
        raise ValueError("bundle header, baseline, length or payload digest mismatch")
    sig = blob[HEADER.size:HEADER_BYTES]
    der = utils.encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    (public_key or verifier()).verify(der, header, ec.ECDSA(hashes.SHA256()))
    return generation


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="action", required=True)
    make = sub.add_parser("pack")
    make.add_argument("source", type=Path, help="complete plain suffix list, one domain per line")
    make.add_argument("output", type=Path)
    make.add_argument("--generation", type=int, required=True)
    make.add_argument("--key", type=Path, default=DEFAULT_KEY)
    check = sub.add_parser("verify")
    check.add_argument("bundle", type=Path)
    image = sub.add_parser("slot-image", help="build a boot-verifiable raw A/B slot image")
    image.add_argument("bundle", type=Path)
    image.add_argument("output", type=Path)
    args = cli.parse_args()
    if args.action == "slot-image":
        blob = args.bundle.read_bytes()
        generation = verify(blob)
        data = bytearray(b"\xff" * (MAX_PAYLOAD + 4096))
        data[:HEADER_BYTES] = blob[:HEADER_BYTES]
        data[4096:4096 + len(blob) - HEADER_BYTES] = blob[HEADER_BYTES:]
        args.output.write_bytes(data)
        print(f"Generation {generation}: 983,040-byte slot; header at 0, payload at 4096")
        return
    if args.action == "verify":
        print(f"Verified signature, digest and baseline for generation {verify(args.bundle.read_bytes())}")
        return
    if args.key.is_symlink() or args.key.stat().st_mode & 0o077:
        raise ValueError("signing key must be an owner-only file")
    key = serialization.load_pem_private_key(args.key.read_bytes(), None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("expected a P-256 signing key")
    rules = keys_from_source(args.source)
    blob = assemble(rules, args.generation, key)
    verify(blob)
    with tempfile.NamedTemporaryFile(dir=args.output.parent, delete=False) as staged:
        staged.write(blob)
    os.replace(staged.name, args.output)
    print(f"Signed generation {args.generation}: {len(rules):,} rules; {len(blob):,} bundle bytes")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, InvalidSignature) as err:
        raise SystemExit(str(err) or "invalid signature")
