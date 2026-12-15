"""Publication gates protect both the historical key and the active release."""
import datetime as dt
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
import db_bundle
import policy_feed as feed
import policy_archive as archive


class Publication(unittest.TestCase):
    now = dt.datetime(2026, 12, 12, 17, tzinfo=dt.timezone.utc)

    def test_runner_authentication_is_exclusive_to_metadata(self):
        with patch.dict(feed.os.environ, {'GH_TOKEN': 'dummy'}):
            meta = feed.request(feed.GITHUB + '/commits/main')
            self.assertEqual(meta.get_header('Authorization'), 'Bearer dummy')
            self.assertNotIn('Authorization', meta.headers)
            for url in (feed.RAW + '/revision/LICENSE', 'https://example.com/database.db'):
                self.assertFalse(feed.request(url).has_header('Authorization'))

    def test_validates_freshness_count_duplicates_and_bad_domains(self):
        def source(date='12 Dec 2026 15:00 UTC', count=3, domain=b'a.example'):
            return (f'# Last modified: {date}\n# Number of entries: {count}\n'.encode()
                    + domain + b'\na.example\nchild.a.example\n')
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'multi.txt'
            path.write_bytes(source())
            rules, meta = feed.source(path, self.now, minimum=1)
            self.assertEqual(rules, [b'elpmaxe.a.'])
            self.assertEqual(meta['raw_entries'], 3)
            for bad in (source('05 Dec 2026 15:00 UTC'), source('13 Dec 2026 12:00 UTC'),
                        source(count=2), source(domain=b'com'), source(domain=b'invalid ...')):
                path.write_bytes(bad)
                with self.assertRaises(ValueError):
                    feed.source(path, self.now, minimum=1)

    def test_older_source_and_changed_same_timestamp_fail(self):
        meta = {'modified': 100, 'sha256': 'a' * 64}
        feed.check_progress(meta, meta)
        feed.check_progress(dict(meta, modified=101), meta)
        for candidate in (dict(meta, modified=99), dict(meta, sha256='b' * 64)):
            with self.assertRaises(ValueError):
                feed.check_progress(candidate, meta)

    def test_refuses_oversized_mandatory_core(self):
        with self.assertRaisesRegex(ValueError, 'mandatory Normal'):
            feed.fit([b'a.b.'], [], 1)

    def test_expand_by_realigning_expensive_restart_without_losing_rules(self):
        # Inserting one short key moves a long, highly compressible sibling
        # off the 32-key restart. Even a completely full bank can grow.
        prefix = b'tset.' + b'a' * 55 + b'.'
        core = [b'tset.0%03d.' % i for i in range(31)] + [prefix + b'1.', prefix + b'2.']
        candidate = b'tset.0000a.'
        limit = len(db_bundle.payload(core))
        # The oversized candidate forces the constrained path.
        oversized = b'tset.z.' + b'z' * 63 + b'.' + b'z' * 63 + b'.'
        fitted = feed.expand(core, [candidate, oversized], limit)
        self.assertEqual(fitted, sorted(core + [candidate]))
        self.assertLessEqual(len(db_bundle.payload(fitted)), limit)

    def test_expansion_omits_redundant_rules_and_honors_byte_limit(self):
        core = [b'tset.a.b.', b'tset.c.']
        extras = [b'tset.a.', b'tset.c.d.', b'tset.c.', b'tset.e.', b'tset.e.']
        self.assertEqual(feed.expand(core, extras), sorted(core + [b'tset.e.']))
        self.assertEqual(feed.expand(core, extras, len(db_bundle.payload(core))), core)

    def test_packing_revision_is_stable_and_precedes_next_minute(self):
        self.assertEqual(feed.policy_generation(1797247800), 1797247802)
        self.assertLess(feed.policy_generation(1797247800), 1797247860)
        with self.assertRaises(ValueError):
            feed.policy_generation(1797247801)

    def test_source_transition_checks_every_existing_edition(self):
        old = {name: {'modified': 100, 'sha256': 'a'} for name in ('normal', 'pro')}
        new = dict(old, tif={'modified': 110, 'sha256': 'b'})
        feed.check_editions(new, old)
        with self.assertRaises(ValueError):
            feed.check_editions(old, new)
        with self.assertRaises(ValueError):
            feed.check_editions(dict(new, tif={'modified': 80, 'sha256': 'a'}), new)

    def test_signs_exact_format_with_ephemeral_key(self):
        key = ec.generate_private_key(ec.SECP256R1())
        header = feed.make_header(6, b'prepared payload')
        signature = key.sign(header, ec.ECDSA(hashes.SHA256()))
        blob = feed.seal(header, b'prepared payload', signature, key.public_key())
        self.assertEqual(db_bundle.verify(blob, key.public_key()), 6)
        with self.assertRaises(InvalidSignature):
            db_bundle.verify(blob)
        with self.assertRaises(ValueError):
            feed.seal(header, b'bad', signature, key.public_key())
        with self.assertRaises(ValueError):
            feed.make_header(5, b'prepared payload')

    def test_archive_ignores_partial_drafts_and_refuses_mutable_history(self):
        entries = [dict(tag_name='policy-8', draft=True, immutable=False),
                   dict(tag_name='policy-7', draft=False, immutable=True)]
        self.assertEqual(archive.latest(entries), 'policy-7')
        entries[1]['immutable'] = False
        with self.assertRaisesRegex(ValueError, 'immutability'):
            archive.latest(entries)

    def test_equal_generation_requires_identical_content(self):
        prior = {'generation': 100, 'payload_sha256': 'abc'}
        self.assertEqual(feed.release_state(101, 'xyz', prior), 'new')
        self.assertEqual(feed.release_state(100, 'abc', prior), 'current')
        self.assertEqual(feed.release_state(101, 'abc', prior), 'current')
        for gen, digest in ((99, 'abc'), (100, 'xyz')):
            with self.assertRaises(ValueError):
                feed.release_state(gen, digest, prior)
