import copy
import json
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import release_catalog as release

ROOT = Path(__file__).resolve().parents[2]


class CatalogReleaseTests(unittest.TestCase):
    def setUp(self):
        self.catalog = json.loads((ROOT / 'browser-specs.json').read_text(encoding='utf-8'))
        self.state = json.loads((ROOT / 'maintenance-state.json').read_text(encoding='utf-8'))
        self.provider = (ROOT / 'provider.go').read_text(encoding='utf-8')

    def test_current_verified_catalog_is_releasable(self):
        self.assertIn(release.validate_catalog(self.catalog, self.state, self.provider), self.provider)

    def test_revision_tampering_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'revision'):
            release.validate_catalog(self.catalog, self.state, self.provider.replace('browser-', 'changed-'))

    def test_each_product_and_all_evidence_are_required(self):
        for product in ('edge', 'chrome', 'firefox'):
            with self.subTest(product=product):
                state = copy.deepcopy(self.state)
                state['products'].pop(product)
                with self.assertRaisesRegex(ValueError, 'three'):
                    release.validate_catalog(self.catalog, state, self.provider)
                state = copy.deepcopy(self.state)
                state['products'][product]['verified_fields'] = ['http2.initial_frames.cold']
                with self.assertRaisesRegex(ValueError, 'evidence'):
                    release.validate_catalog(self.catalog, state, self.provider)

    def test_changed_spec_cannot_reuse_reviewed_digest(self):
        state = copy.deepcopy(self.state)
        state['products']['edge']['spec_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'digest'):
            release.validate_catalog(self.catalog, state, self.provider)

    def test_only_stable_patch_versions(self):
        self.assertEqual(release.next_version('v0.1.3'), '0.1.4')
        for value in ('v0.1.4-rc1', 'main', '0.1.3', 'v0.1.3/evil'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                release.next_version(value)

    def test_runtime_comparison_only_ignores_release_metadata(self):
        files = 'go.mod\nprovider.go\ninternal/recipes/chrome.go\nprovider_test.go'
        baseline = {'go.mod': b'module example\n', 'provider.go': b'const Version = "0.1.3"\nconst DataRevision = "old"\nfunc Resolve() {}\n',
                    'internal/recipes/chrome.go': b'package recipes\n'}
        newer = dict(baseline, **{'provider.go': baseline['provider.go'].replace(b'0.1.3', b'0.1.4').replace(b'old', b'new')})
        with patch.object(release, 'git', return_value=files), patch.object(release, 'show', side_effect=lambda ref, p: (baseline if ref == 'old' else newer)[p]):
            self.assertEqual(release.production('old'), release.production('new'))
            newer['internal/recipes/chrome.go'] += b'var changed = true\n'
            self.assertNotEqual(release.production('old'), release.production('new'))

    def test_ambiguous_version_declaration_is_rejected(self):
        with self.assertRaises(ValueError):
            release.version('const Version = "0.1.3"\nconst Version = "0.1.4"')

    def test_original_draft_is_finalized_by_id_and_assets_are_never_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            location = Path(directory)
            for name in ('fingerprints.json', 'manifest.json', 'SHA256SUMS'):
                (location / name).write_text(name)
            assets = [{'name':p.name, 'digest':'sha256:' + hashlib.sha256(p.read_bytes()).hexdigest()} for p in location.iterdir()]
            calls = []
            draft = dict(id=42, tag_name='v0.1.4', draft=True, assets=assets, html_url='https://github.com/FastTLS/imitate/releases/tag/v0.1.4')
            def request(repo, route, method='GET', body=None):
                calls.append((route, method, body))
                if route == 'releases?per_page=100':
                    return [draft]
                if route.endswith('/assets?per_page=100'):
                    return assets
                if route == 'releases/42':
                    if method == 'PATCH':
                        self.assertEqual(body, {'draft':False})
                        draft['draft'] = False
                    return draft
                self.fail('Unexpected API call: ' + route)
            with patch.object(release, 'DIRECTORY', location), patch.object(release, 'git', return_value='a' * 40 + '\trefs/tags/v0.1.4'), patch.object(release, 'output'), patch.object(release, 'summary'):
                release.finalize_assets({'tag':'v0.1.4'}, 'a' * 40, {}, request, lambda *args:self.fail('Original assets must not be uploaded again'))
                self.assertFalse(draft['draft'])
                calls.clear()
                release.finalize_assets({'tag':'v0.1.4'}, 'a' * 40, {}, request, lambda *args:self.fail('No replacement'))
                self.assertTrue(all(method == 'GET' for _,method,_ in calls))
                draft['draft'] = True
                assets[0]['digest'] = 'sha256:' + '0' * 64
                calls.clear()
                with self.assertRaisesRegex(ValueError, 'differs'):
                    release.finalize_assets({'tag':'v0.1.4'}, 'a' * 40, {}, request)
                self.assertTrue(all(method == 'GET' for _,method,_ in calls))
