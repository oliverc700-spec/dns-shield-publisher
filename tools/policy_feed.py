"""Fetch maintained HaGeZi inputs and build, sign or check a two-bank DNS Shield release."""
import argparse
from bisect import bisect_left
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
import urllib.request

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
import db_bundle as db
from build_blocklist import DIRECT_SYMBOLS, GROUP, SOURCE, encode, read_rules
from measure_capacity import keys_from_source, compact, size

ROOT = Path(__file__).resolve().parents[1]
EDITION = {'normal': 'multi', 'pro': 'pro', 'tif': 'tif'}
G5_SHA = '9c34193e13136198fb97273c8a18fd6c4e51582f7562672cd671035275505cad'
MINIMUM = {'normal': 150_000, 'pro': 200_000, 'tif': 500_000}
MAX_SOURCE = 24 * 1024 * 1024
UTC = dt.timezone.utc
GITHUB = 'https://api.github.com/repos/hagezi/dns-blocklists'
RAW = 'https://raw.githubusercontent.com/hagezi/dns-blocklists'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def request(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'DNS-Shield-policy-feed', 'Accept-Encoding': 'identity'})
    token = os.environ.get('GH_TOKEN')
    if token and url.startswith(GITHUB + '/'):
        req.add_unredirected_header('Authorization', 'Bearer ' + token)
    return req


def get(url, limit, context=None, require_size=False):
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context))
    with opener.open(request(url), timeout=30) as r:
        if r.status != 200 or r.headers.get('Content-Encoding', 'identity') != 'identity':
            raise ValueError('rejected HTTP response')
        data = r.read(limit + 1)
        if len(data) > limit:
            raise ValueError('response exceeds size ceiling')
        if require_size and (r.headers.get('Transfer-Encoding') or r.headers.get('Content-Length') != str(len(data))):
            raise ValueError('endpoint requires a direct HTTP 200 and exact Content-Length')
        return data


def fetch(directory):
    directory.mkdir(parents=True, exist_ok=True)
    commit = json.loads(get(GITHUB + '/commits/main', 4 * 1024 * 1024))['sha']
    if not re.fullmatch('[a-f0-9]{40}', commit):
        raise ValueError('invalid upstream revision')
    for target, item in {**{k: f'wildcard/{v}-onlydomains.txt' for k, v in EDITION.items()},
                         'LICENSE': 'LICENSE'}.items():
        meta = json.loads(get(f'{GITHUB}/contents/{item}?ref={commit}', 512 * 1024))
        blob = get(f'{RAW}/{commit}/{item}', MAX_SOURCE)
        git_oid = hashlib.sha1(f'blob {len(blob)}\0'.encode() + blob).hexdigest()
        if meta['type'] != 'file' or git_oid != meta['sha'] or len(blob) != meta['size']:
            raise ValueError('source differs from versioned Git blob')
        (directory / target).write_bytes(blob)
    (directory / 'revision').write_text(commit + '\n')
    return commit


def source(path, now, minimum):
    if not 0 < path.stat().st_size <= MAX_SOURCE:
        raise ValueError('invalid source size')
    raw = path.read_bytes()
    def field(name):
        m = re.findall(b'^# '+name+b': ([^\r\n]+)\r?$', raw, re.MULTILINE)
        if len(m) != 1:
            raise ValueError('missing or ambiguous source metadata')
        return m[0].decode('ascii')
    date = dt.datetime.strptime(field(b'Last modified'), '%d %b %Y %H:%M UTC').replace(tzinfo=UTC)
    if not -dt.timedelta(minutes=5) <= now - date <= dt.timedelta(hours=36):
        raise ValueError('source timestamp is stale or in the future')
    count = sum(1 for line in raw.splitlines() if line and not line.startswith(b'#'))
    if count != int(field(b'Number of entries')) or not minimum <= count <= 1_000_000:
        raise ValueError('source count outside reviewed bounds or differs from declared count')
    keys = keys_from_source(path)
    if len(keys) < minimum:
        raise ValueError('insufficient canonical entries')
    return keys, {'modified': int(date.timestamp()), 'sha256': hashlib.sha256(raw).hexdigest(), 'raw_entries': count}


def check_progress(current, previous):
    if current['modified'] < previous['modified']:
        raise ValueError('upstream edition moved backwards')
    if current['modified'] == previous['modified'] and current['sha256'] != previous['sha256']:
        raise ValueError('upstream rewrote an already published timestamp')


def check_editions(current, previous):
    if set(previous) not in ({'normal', 'pro'}, set(EDITION)) or set(current) != set(EDITION):
        raise ValueError('unexpected source editions')
    for edition, prior in previous.items():
        check_progress(current[edition], prior)


def fit(normal, pro, limit=db.MAX_PAYLOAD):
    normal = set(normal)
    baseline = set(read_rules())
    extra = sorted(set(pro) - normal, key=lambda k: (hashlib.sha256(k).digest(), k))
    def candidate(n):
        return compact(sorted(normal.union(extra[:n])))
    def bytes_needed(rules):
        return 20 + (len(baseline) + 7) // 8 + size(sorted(set(rules) - baseline))
    if bytes_needed(candidate(0)) > limit:
        raise ValueError('mandatory Normal edition exceeds recoverable capacity')
    low, high = 0, len(extra)
    while low < high:
        n = (low + high + 1) // 2
        if bytes_needed(candidate(n)) <= limit:
            low = n
        else:
            high = n - 1
    return candidate(low)


def expand(core, candidates, limit=db.MAX_PAYLOAD):
    """Keep every core key and fit independent additions at restart boundaries."""
    if not core or core != compact(sorted(core)) or not 0 < limit <= db.MAX_PAYLOAD:
        raise ValueError('invalid core policy or bank size')
    baseline = set(read_rules())
    fixed_bytes = 20 + (len(baseline) + 7) // 8
    required = set(core) - baseline
    anchors, offsets, alphabet, names, encoded = encode(sorted(required))
    fixed_size = 4 * (len(anchors) + len(offsets)) + len(names) + len(encoded) + len(alphabet)
    if fixed_bytes + fixed_size > limit:
        raise ValueError('core policy exceeds bank')
    eligible = set()
    for key in compact(sorted(candidates)):
        i = bisect_left(core, key)
        if i and key.startswith(core[i-1]):
            continue
        if i < len(core) and core[i].startswith(key):
            continue
        eligible.add(key)
    # Re-enable eligible factory rules directly in the existing removal bitmap.
    keep = set(core) | (eligible & baseline)
    optional = eligible - baseline
    if fixed_bytes + size(sorted(required | optional)) <= limit:
        return sorted(keep | optional)

    # The production encoder recomputes the most frequent direct symbols, so
    # this fixed alphabet yields a conservative upper bound on actual cost.
    letters = set(b'\0')
    for key in required:
        letters.update(key)
    for key in optional:
        letters.update(key)
    budget = limit - fixed_bytes - len(letters)
    if budget <= 0:
        return sorted(keep)
    rows = [str(budget).encode(), alphabet[:DIRECT_SYMBOLS]]
    gap = 0
    for key in sorted(required | optional):
        if key in required:
            rows.append(b'=' + key)
            gap = 0
        elif gap < GROUP:
            rows.append(b'+' + key)
            gap += 1
    with tempfile.TemporaryDirectory() as temp:
        exe = str(Path(temp) / 'pack')
        subprocess.run(['c++', '-std=c++17', '-O3', str(ROOT/'tools/pack_rules.cpp'),
                        '-o', exe], check=True)
        extra = set(subprocess.check_output([exe], input=b'\n'.join(rows) + b'\n',
                                            timeout=180).splitlines())
    result = sorted(keep | extra)
    if not extra <= optional or compact(result) != result or len(db.payload(result)) > limit:
        raise ValueError('expanded policy failed source, coverage or size checks')
    return result


def policy_generation(modified):
    # Minute-granularity source time leaves separate versions for the original
    # publisher (0), offline expansion (1) and scheduled expansion (2).
    if modified % 60:
        raise ValueError('unexpected source timestamp precision')
    return modified + 2


def make_header(generation, payload):
    if not 5 < generation <= 0xffffffff or not 0 < len(payload) <= db.MAX_PAYLOAD:
        raise ValueError('invalid generation or payload size')
    baseline = bytes.fromhex(json.loads((SOURCE / 'source.json').read_text())['sha256'])
    return db.HEADER.pack(db.MAGIC, generation, len(payload), baseline, hashlib.sha256(payload).digest())


def seal(header, payload, der, key):
    sig = b''.join(n.to_bytes(32, 'big') for n in utils.decode_dss_signature(der))
    blob = header + sig + payload
    db.verify(blob, key)
    return blob


def release_state(generation, digest, previous):
    if generation < previous['generation']:
        raise ValueError('release rollback rejected')
    if digest == previous['payload_sha256']:
        return 'current'
    if generation == previous['generation']:
        raise ValueError('different payload for published generation')
    return 'new'


def public(path):
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError('P-256 public key required')
    return key


def key_header(key):
    raw = key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return ('#pragma once\n#include <stdint.h>\n#define SHIELD_ONLINE_PUBLIC_KEY 1\n'
            'static const uint8_t db_online_public_key[65] = {' +
            ', '.join(f'0x{x:02x}' for x in raw) + '};\n')


def validate_native(directory):
    with tempfile.TemporaryDirectory() as temp:
        exe = str(Path(temp) / 'check')
        subprocess.run(['cc', '-O2', '-std=c11', '-I', str(ROOT/'main'), str(ROOT/'tools/check_feed.c'),
                        str(ROOT/'main/shield_blocklist.c'), '-o', exe], check=True)
        subprocess.run([exe, str(directory/'payload'), str(directory/'rules.txt')], check=True)


def build(directory, out, previous=None, key=None, now=None):
    now = now or dt.datetime.now(UTC)
    deployed = (ROOT/'data/releases/normal-plus-g5.db').read_bytes()
    if hashlib.sha256(deployed).hexdigest() != G5_SHA or db.verify(deployed) != 5:
        raise ValueError('G5 rollback baseline verification failed')
    revision = (directory / 'revision').read_text().strip()
    if not re.fullmatch('[a-f0-9]{40}', revision):
        raise ValueError('invalid source commit')
    license_text = (directory/'LICENSE').read_bytes()
    if license_text != (SOURCE/'LICENSE').read_bytes():
        raise ValueError('source license changed; review before publishing')
    policy, sources = {}, {}
    for edition in EDITION:
        policy[edition], sources[edition] = source(directory / edition, now, MINIMUM[edition])
    generation = policy_generation(max(m['modified'] for m in sources.values()))
    old = None
    if previous:
        old = check_assets(previous, key)
        check_editions(sources, old['sources'])
    core = fit(policy['normal'], policy['pro'])
    rules = expand(core, policy['pro'] + policy['tif'])
    payload = db.payload(rules)
    header = make_header(generation, payload)
    digest = hashlib.sha256(payload).hexdigest()
    out.mkdir(parents=True, exist_ok=True)
    (out/'header').write_bytes(header)
    (out/'payload').write_bytes(payload)
    (out/'rules.txt').write_bytes(b'\n'.join(sorted(k[:-1][::-1] for k in rules)) + b'\n')
    record = {'generation': generation, 'source_commit': revision, 'sources': sources,
              'rules': len(rules), 'payload_bytes': len(payload), 'payload_sha256': digest,
              'rules_sha256': hashlib.sha256((out/'rules.txt').read_bytes()).hexdigest()}
    (out/'manifest.json').write_text(json.dumps(record, sort_keys=True, indent=2) + '\n')
    (out/'LICENSE').write_bytes(license_text)
    validate_native(out)
    return release_state(generation, digest, old) if old else 'new'


def check_assets(directory, key):
    blob = (directory/'database.db').read_bytes()
    g = db.verify(blob, key)
    meta = json.loads((directory/'manifest.json').read_text())
    if (meta['generation'] != g or meta['payload_sha256'] != blob[48:80].hex()
        or meta['payload_bytes'] != len(blob) - db.HEADER_BYTES
        or meta['rules_sha256'] != hashlib.sha256((directory/'rules.txt').read_bytes()).hexdigest()
        or (directory/'LICENSE').read_bytes() != (SOURCE/'LICENSE').read_bytes()):
        raise ValueError('artifact manifest, data, license or signature mismatch')
    return meta


def sign_environment(directory, key):
    pem = os.environ.pop('DNS_SHIELD_SIGNING_KEY_PEM', '')
    signer = serialization.load_pem_private_key(pem.encode('ascii'), None)
    del pem
    if (not isinstance(signer, ec.EllipticCurvePrivateKey)
            or signer.public_key().public_numbers() != key.public_numbers()):
        raise ValueError('dedicated signing key differs from the reviewed public identity')
    header = (directory/'header').read_bytes()
    payload = (directory/'payload').read_bytes()
    record = json.loads((directory/'manifest.json').read_text())
    if header != make_header(record['generation'], payload):
        raise ValueError('prepared header differs from content')
    validate_native(directory)
    signature = signer.sign(header, ec.ECDSA(hashes.SHA256()))
    blob = seal(header, payload, signature, key)
    (directory/'database.db').write_bytes(blob)
    check_assets(directory, key)


def endpoint(url, local):
    if not url.startswith('https://') or len(url.encode()) >= 256 or any(c in url for c in '@#\\?'):
        raise ValueError('invalid public static origin URL')
    if not 0 < local.stat().st_size <= db.HEADER_BYTES + db.MAX_PAYLOAD:
        raise ValueError('unexpected reference release length')
    # CA material matches the two public roots embedded in the G5 client.
    data = (ROOT/'main/publisher_ca.h').read_text()
    roots = []
    for label in ('x1', 'x2'):
        body = re.search(r'root_' + label + r'\[\]\s*=\s*\{([^}]+)\}', data).group(1)
        roots.append(ssl.DER_cert_to_PEM_cert(bytes(int(x.strip(), 0) for x in body.split(',') if x.strip())))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cadata=''.join(roots))
    if get(url, db.HEADER_BYTES + db.MAX_PAYLOAD, ctx, True) != local.read_bytes():
        raise ValueError('static origin does not serve the immutable release bytes')


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest='action', required=True)
    sub.add_parser('fetch').add_argument('input', type=Path)
    make = sub.add_parser('build')
    make.add_argument('input', type=Path)
    make.add_argument('output', type=Path)
    make.add_argument('--previous', type=Path)
    make.add_argument('--public-key', type=Path)
    for name in ('sign', 'verify'):
        cmd = sub.add_parser(name)
        cmd.add_argument('directory', type=Path)
        cmd.add_argument('public_key', type=Path)
    kh = sub.add_parser('key-header')
    kh.add_argument('public_key', type=Path)
    kh.add_argument('output', type=Path)
    ep = sub.add_parser('endpoint')
    ep.add_argument('url')
    ep.add_argument('bundle', type=Path)
    args = cli.parse_args()
    if args.action == 'fetch': print(fetch(args.input))
    elif args.action == 'build':
        if args.previous and not args.public_key: cli.error('--previous requires --public-key')
        print(build(args.input, args.output, args.previous, public(args.public_key) if args.public_key else None))
    elif args.action == 'verify': print(check_assets(args.directory, public(args.public_key))['generation'])
    elif args.action == 'key-header': args.output.write_text(key_header(public(args.public_key)))
    elif args.action == 'endpoint': endpoint(args.url, args.bundle)
    else: sign_environment(args.directory, public(args.public_key))


if __name__ == '__main__':
    main()
