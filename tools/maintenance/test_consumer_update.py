import json
import base64
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import consumer_update as update

ROOT = Path(__file__).resolve().parents[2]
SHA = 'a' * 40


class ConsumerUpdateTests(unittest.TestCase):
    def test_formal_stable_pin_and_replacements(self):
        self.assertEqual(update.module_version('require (\n github.com/FastTLS/imitate v0.1.3\n)'), 'v0.1.3')
        for text in ('github.com/FastTLS/imitate v0.1.4-rc1',
                     'github.com/FastTLS/imitate v0.1.3\nreplace example => ../local',
                     'github.com/FastTLS/imitate v0.1.3\ngithub.com/FastTLS/imitate v0.1.4'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                update.module_version(text)

    def test_module_stream_does_not_drop_transitive_modules(self):
        records = list(update.json_stream('{"Path":"first"}\n {"Path":"second"}\n'))
        self.assertEqual([r['Path'] for r in records], ['first', 'second'])

    def test_integration_inputs_wait_for_matching_formal_modules(self):
        def request(repo, route, **kwargs):
            if route.startswith('branches/'):
                return {'commit':{'sha':SHA}}
            version = 'v0.1.3' if repo.endswith('fastls-mitm') else 'v0.1.4'
            return {'content':base64.b64encode(('github.com/FastTLS/imitate ' + version).encode()).decode()}
        self.assertIsNone(update.matching_integration_refs('automation/browser-v0.1.4', 'v0.1.4', request))
        def complete(repo, route, **kwargs):
            if route.startswith('branches/automation/'):
                return None
            if route == 'branches/main':
                return {'commit':{'sha':SHA}}
            return {'content':base64.b64encode(b'github.com/FastTLS/imitate v0.1.4').decode()}
        self.assertEqual(update.matching_integration_refs('automation/browser-v0.1.4', 'v0.1.4', complete), {'fetch_ref':SHA,'mitm_ref':SHA})

    def test_only_stable_semver(self):
        self.assertEqual(update.stable('v0.1.14'), (0, 1, 14))
        for value in ('main', 'v0.1.4-rc1', 'v0.1.4/../../', '0.1.4'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                update.stable(value)

    def test_tag_resolution_is_bounded_and_source_bound(self):
        def request(repo, route):
            return {'object': dict(type='tag', sha='b' * 40)} if 'ref/tags' in route else {'object': dict(type='commit', sha=SHA)}
        self.assertEqual(update.upstream('v0.1.4', request), SHA)
        calls = []
        def loop(repo, route):
            calls.append(route)
            return {'object': dict(type='tag', sha='b' * 40)}
        with self.assertRaises(ValueError):
            update.upstream('v0.1.4', loop)
        self.assertLessEqual(len(calls), 5)

    def test_dispatch_is_explicit_and_does_not_repeat_success_or_running(self):
        for status, conclusion in [('completed', 'success'), ('in_progress', None)]:
            calls = []
            def request(repo, route, *args):
                calls.append((route, args))
                return {'workflow_runs': [dict(status=status, conclusion=conclusion, head_sha=SHA,
                        head_branch='automation/browser-v0.1.4', event='workflow_dispatch', path='.github/workflows/ci.yml')]}
            update.dispatch('FastTLS/fastls-fetch', 'automation/browser-v0.1.4', SHA, 'ci.yml', {}, request)
            self.assertEqual(len(calls), 1)

    def test_failed_or_wrong_source_ci_never_counts_as_a_pass(self):
        for head, conclusion in [(SHA, 'failure'), ('b' * 40, 'success')]:
            def request(repo, route):
                return {'workflow_runs': [dict(status='completed', conclusion=conclusion, head_sha=head,
                        head_branch='automation/browser-v0.1.4', event='workflow_dispatch', path='.github/workflows/ci.yml')]}
            with self.subTest(head=head), self.assertRaises(ValueError):
                update.dispatch('FastTLS/fastls-fetch', 'automation/browser-v0.1.4', SHA, 'ci.yml', {}, request)

    def test_missing_ci_is_dispatched_against_the_exact_branch(self):
        calls = []
        def request(repo, route, *args):
            calls.append((route, args))
            return {'workflow_runs': []}
        update.dispatch('FastTLS/fastls-fetch', 'automation/browser-v0.1.4', SHA, 'ci.yml', {'validation':'candidate'}, request)
        self.assertEqual(calls[-1][1], ('POST', {'ref':'automation/browser-v0.1.4', 'inputs':{'validation':'candidate'}}))

    def test_notice_changes_require_human_review(self):
        with tempfile.TemporaryDirectory() as directory:
            old = Path.cwd()
            try:
                os.chdir(directory)
                Path('ci').mkdir()
                Path('upstream').mkdir()
                Path('upstream/LICENSE').write_text('Changed license')
                Path('ci/reviewed-source-licenses.json').write_text(json.dumps({'sources':{'imitate':{'files':{'LICENSE':{'text':'Old license','normalized_sha256':'0'*64}}}}}))
                with self.assertRaisesRegex(ValueError, 'human review'):
                    update.review_notices(Path('upstream'), SHA)
            finally:
                os.chdir(old)

    def test_formal_notice_capture_cannot_bypass_clean_source_gate(self):
        with patch.object(update, 'git', return_value=' M go.mod'):
            with self.assertRaisesRegex(ValueError, 'Commit dependency proposal'):
                update.refresh_notices()

    def test_all_five_consumers_get_exact_catalog_assertions(self):
        state = json.loads((ROOT / 'maintenance-state.json').read_text())
        provider = (ROOT / 'provider.go').read_text()
        import release_catalog
        tag = 'v' + release_catalog.version(provider)
        for repository, (_, filename) in update.CONSUMERS.items():
            with self.subTest(repository=repository), tempfile.TemporaryDirectory() as directory:
                old = Path.cwd()
                try:
                    os.chdir(directory)
                    Path(filename).parent.mkdir(parents=True, exist_ok=True)
                    if repository.endswith(('fastls-fetch', 'fastls-mitm', 'fastls-rpc')):
                        gate = Path('internal/fingerprint/provider.go' if repository.endswith('fastls-rpc') else 'fingerprint.go')
                        gate.parent.mkdir(parents=True, exist_ok=True)
                        gate.write_text('major >= 151 && major <= 160\n// existing defaults retained\n')
                    if repository.endswith('fastls-rpc'):
                        Path('integration/policy').mkdir(parents=True)
                        Path('integration/policy/policy_e2e_test.go').write_text('"github.com/FastTLS/imitate": "v0.1.3"')
                        Path('.github/workflows').mkdir(parents=True)
                        Path('.github/workflows/workspace-integration.yml').write_text(
                            "  FETCH_REF: ${{ inputs.fetch_ref || '" + 'b' * 40 + "' }}\n"
                            "  MITM_REF: ${{ inputs.mitm_ref || '" + 'c' * 40 + "' }}\n")
                    with patch.object(update, 'command', return_value=''), patch.object(update, 'review_notices'):
                        receipt = update.update_files(repository, ROOT, tag, SHA, {'fetch_ref':SHA,'mitm_ref':SHA} if repository.endswith('fastls-rpc') else None)
                    fixture = Path(filename).read_text()
                    for product in state['products'].values():
                        self.assertIn(product['profile_id'], fixture)
                    self.assertIn(receipt['data_revision'], fixture)
                    self.assertEqual(receipt['source_commit'], SHA)
                    if repository.endswith('fastls-rpc'):
                        self.assertEqual(receipt['integration_refs'], {'fetch_ref':SHA,'mitm_ref':SHA})
                        self.assertEqual(Path('.github/workflows/workspace-integration.yml').read_text().count(SHA), 2)
                    if repository.endswith(('fastls-fetch', 'fastls-mitm', 'fastls-rpc')):
                        self.assertIn('existing defaults retained', gate.read_text())
                        self.assertIn('major <= ' + state['products']['firefox']['version'].split('.')[0], gate.read_text())
                finally:
                    os.chdir(old)
