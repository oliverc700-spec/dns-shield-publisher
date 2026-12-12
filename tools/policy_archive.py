"""Use immutable GitHub Releases as an append-only archive for signed policy assets."""
import argparse
import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from policy_feed import check_assets, public, release_state

FILES = ('database.db', 'manifest.json', 'rules.txt', 'LICENSE')


def gh(*argv):
    # gh reads the job-scoped GH_TOKEN from its environment.
    return subprocess.check_output(['gh', *map(str, argv)], text=True)


def releases():
    repo = os.environ['GITHUB_REPOSITORY']
    select = r'.[] | select(.tag_name | test("^policy-[0-9]+$")) | [.tag_name, .draft, (.immutable // false)] | @tsv'
    rows = gh('api', '--paginate', f'repos/{repo}/releases?per_page=100', '--jq', select)
    entries = []
    for line in rows.splitlines():
        tag, draft, immutable = line.split('\t')
        entries.append({'tag_name': tag, 'draft': draft == 'true', 'immutable': immutable == 'true'})
    return entries


def latest(entries):
    result = [e for e in entries if not e['draft']]
    if not result:
        return
    release = max(result, key=lambda e: int(e['tag_name'][7:]))
    if not release.get('immutable'):
        raise ValueError('latest policy release does not have GitHub immutability enabled')
    return release['tag_name']


def download(tag, directory):
    directory.mkdir(parents=True, exist_ok=True)
    args = [arg for name in FILES for arg in ('--pattern', name)]
    gh('release', 'download', tag, '--dir', directory, *args, '--repo', os.environ['GITHUB_REPOSITORY'])


def previous(directory, key):
    tag = latest(releases())
    if tag:
        download(tag, directory)
        meta = check_assets(directory, key)
        if tag != 'policy-' + str(meta['generation']):
            raise ValueError('release tag disagrees with signed generation')
    return tag


def record_publication(directory):
    """Keep a public history branch current, including activity for GitHub's schedule policy."""
    repo = os.environ['GITHUB_REPOSITORY']
    branch = 'policy-history'
    refs = json.loads(gh('api', f'repos/{repo}/git/matching-refs/heads/{branch}'))
    if not any(r['ref'] == 'refs/heads/' + branch for r in refs):
        gh('api', '--method', 'POST', f'repos/{repo}/git/refs', '-f', 'ref=refs/heads/' + branch,
           '-f', 'sha=' + os.environ['GITHUB_SHA'])
    meta = json.loads((directory/'manifest.json').read_text())
    meta['checked_month_utc'] = dt.datetime.now(dt.timezone.utc).strftime('%Y-%m')
    raw = (json.dumps(meta, sort_keys=True, indent=2) + '\n').encode()
    listing = json.loads(gh('api', f'repos/{repo}/contents?ref={branch}'))
    old = next((f for f in listing if f['name'] == 'publication.json'), None)
    oid = hashlib.sha1(f'blob {len(raw)}\0'.encode() + raw).hexdigest()
    if old and old['sha'] == oid:
        return
    args = ['-f', 'sha=' + old['sha']] if old else []
    generation = json.loads(raw)['generation']
    gh('api', '--method', 'PUT', f'repos/{repo}/contents/publication.json', '-f', 'branch=' + branch,
       '-f', f'message=Record signed policy {generation}', '-f', 'content=' + base64.b64encode(raw).decode(), *args)


def archive(directory, key):
    meta = check_assets(directory, key)
    tag = 'policy-' + str(meta['generation'])
    repo = os.environ['GITHUB_REPOSITORY']
    entries = releases()
    last = latest(entries)
    if last:
        with tempfile.TemporaryDirectory() as temp:
            prior = Path(temp)
            download(last, prior)
            old = check_assets(prior, key)
            if last != 'policy-' + str(old['generation']):
                raise ValueError('last immutable release has inconsistent generation')
            state = release_state(meta['generation'], meta['payload_sha256'], old)
            if state == 'current':
                for f in FILES:
                    (directory/f).write_bytes((prior/f).read_bytes())
                return
    if not any(e['tag_name'] == tag and e['draft'] for e in entries):
        gh('release', 'create', tag, '--draft', '--target', os.environ['GITHUB_SHA'], '--title', tag,
           '--notes', f"HaGeZi Normal-plus at {meta['source_commit']}. Indexed rules: {meta['rules']}.",
           '--repo', repo)
    # A crashed writer may have left a partial draft. Only drafts are editable.
    gh('release', 'upload', tag, *(directory/f for f in FILES), '--clobber', '--repo', repo)
    gh('release', 'edit', tag, '--draft=false', '--latest', '--repo', repo)
    entry = json.loads(gh('api', f'repos/{repo}/releases/tags/{tag}'))
    if not entry.get('immutable') or entry['draft']:
        raise ValueError('configure repository immutable releases before Pages promotion')
    with tempfile.TemporaryDirectory() as temp:
        upstream = Path(temp)
        download(tag, upstream)
        check_assets(upstream, key)
        for f in FILES:
            if hashlib.sha256((directory/f).read_bytes()).digest() != hashlib.sha256((upstream/f).read_bytes()).digest():
                raise ValueError('immutable release differs from staged content')


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('action', choices=['previous', 'archive'])
    cli.add_argument('directory', type=Path)
    cli.add_argument('public_key', type=Path)
    args = cli.parse_args()
    if args.action == 'previous': previous(args.directory, public(args.public_key))
    else:
        archive(args.directory, public(args.public_key))
        record_publication(args.directory)


if __name__ == '__main__':
    main()
