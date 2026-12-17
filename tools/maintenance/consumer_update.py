"""Prepare one reviewed dependency PR; never merge, tag or publish a consumer."""
import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import urllib.parse

from github_api import api, output, summary
from release_catalog import validate_catalog

MODULE = 'github.com/FastTLS/imitate'
REPOSITORY = 'FastTLS/imitate'
CONSUMERS = {
    'FastTLS/fastls-ffi': ('bridge', 'internal/bridge/browser_catalog_test.go'),
    'FastTLS/fastls-fetch': ('main', 'browser_catalog_test.go'),
    'FastTLS/fastls-rpc': ('fingerprint', 'internal/fingerprint/browser_catalog_test.go'),
    'FastTLS/fastls-mitm': ('main', 'browser_catalog_test.go'),
    'FastTLS/fastls-curl': ('cli', 'internal/cli/browser_catalog_test.go'),
}


def command(*args):
    return subprocess.check_output(args, text=True, encoding='utf-8').strip()


def git(*args):
    return command('git', *args)


def stable(tag):
    if not re.fullmatch(r'v\d+\.\d+\.\d+', tag):
        raise ValueError('Expected stable module version')
    return tuple(map(int, tag[1:].split('.')))


def module_version(text):
    matches = re.findall(r'(?m)^\s*github\.com/FastTLS/imitate\s+(v\d+\.\d+\.\d+)\s*(?://.*)?$', text)
    if len(matches) != 1 or re.search(r'(?m)^\s*replace\b', text):
        raise ValueError('Exactly one formal imitate dependency without replacements is required')
    return matches[0]


def graph():
    # Keep every other selected module fixed. A data-only patch cannot silently
    # upgrade a transport, TLS implementation or unrelated transitive module.
    return {m['Path']: m.get('Version') for m in json_stream(command('go', 'list', '-m', '-json', 'all')) if m['Path'] != MODULE}


def json_stream(text):
    decoder = json.JSONDecoder()
    while text.strip():
        value, offset = decoder.raw_decode(text.lstrip())
        text = text.lstrip()[offset:]
        yield value


def upstream(tag, request=api):
    ref = request(REPOSITORY, 'git/ref/tags/' + tag)['object']
    for _ in range(4):
        if ref['type'] == 'commit':
            if not re.fullmatch('[0-9a-f]{40}', ref['sha']):
                raise ValueError('Invalid upstream source identity')
            return ref['sha']
        if ref['type'] != 'tag':
            break
        ref = request(REPOSITORY, 'git/tags/' + ref['sha'])['object']
    raise ValueError('Unresolvable upstream release tag')


def review_notices(root, sha):
    path = Path('ci/reviewed-source-licenses.json')
    reviewed = json.loads(path.read_text())
    record = reviewed['sources']['imitate']
    actual = {p.name for p in root.iterdir() if p.is_file() and p.name.upper().startswith(('LICENSE', 'COPYING', 'NOTICE', 'PATENTS'))}
    if actual != set(record['files']):
        raise ValueError('Source notice inventory changed; human review required')
    for name, value in record['files'].items():
        text = (root / name).read_text(encoding='utf-8')
        if text != value['text'] or hashlib.sha256(text.encode()).hexdigest() != value['normalized_sha256']:
            raise ValueError('Source notice bytes changed; human review required: ' + name)
    record['commit'] = sha
    path.write_text(json.dumps(reviewed, indent=2) + '\n')
    path = Path('ci/dependencies.json')
    deps = json.loads(path.read_text())
    if deps['build_mode'] != 'formal':
        raise ValueError('Formal SDK dependency mode required')
    deps['imitate_ref'] = sha
    path.write_text(json.dumps(deps, indent=2) + '\n')


def refresh_notices():
    if git('status', '--porcelain', '--untracked-files=no'):
        raise ValueError('Commit dependency proposal before capturing formal notice inputs')
    # Generate notices using the new explicit formal graph, without stale build-info.
    import sys
    sys.path.insert(0, str(Path('scripts').resolve()))
    import module_inputs
    import release_materials
    modules = module_inputs.capture(Path.cwd(), dict(os.environ, GOWORK='off', CGO_ENABLED='1'))
    info = dict(sources=module_inputs.source_commits(modules), local_dependencies=False, module_graph=modules)
    release_materials.materials(True, info)


def matching_integration_refs(branch, tag, request=api):
    refs = {}
    for name, key in [('fastls-fetch', 'fetch_ref'), ('fastls-mitm', 'mitm_ref')]:
        ref = request('FastTLS/' + name, 'branches/' + branch, missing=True)
        if not ref:
            # A reviewed and merged matching consumer is also a valid input.
            ref = request('FastTLS/' + name, 'branches/main')
        sha = ref['commit']['sha']
        content = request('FastTLS/' + name, 'contents/go.mod?ref=' + sha)
        if module_version(base64.b64decode(content['content']).decode()) != tag:
            return None
        refs[key] = sha
    return refs


def update_files(repository, root, tag, sha, paired_refs=None):
    provider = (root / 'provider.go').read_text(encoding='utf-8')
    catalog = json.loads((root / 'browser-specs.json').read_text(encoding='utf-8'))
    state = json.loads((root / 'maintenance-state.json').read_text(encoding='utf-8'))
    revision = validate_catalog(catalog, state, provider)
    if f'const Version = "{tag[1:]}"' not in provider:
        raise ValueError('Module and provider version differ')
    package, filename = CONSUMERS[repository]
    rows = '\n'.join('        ' + json.dumps(p['profile_id']) + ': ' + json.dumps(catalog[p['profile_id']]['match']['baseline_id']) + ','
                     for b, p in sorted(state['products'].items()))
    text = '''package PACKAGE

import (
    "context"
    "testing"
    "github.com/FastTLS/fastls/profile"
    generators "github.com/FastTLS/imitate"
)

func TestDeliveredBrowserCatalog(t *testing.T) {
    cases := map[string]string{
ROWS
    }
    for id, baseline := range cases {
        t.Run(id, func(t *testing.T) {
            result, err := generators.New().Resolve(context.Background(), profile.ResolveRequest{Selector: id})
            if err != nil { t.Fatal(err) }
            if result.Match.BaselineID != baseline || result.Match.ProviderVersion != VERSION || result.Match.DataRevision != REVISION {
                t.Fatalf("stale delivered profile: %+v", result.Match)
            }
        })
    }
}
'''.replace('PACKAGE', package).replace('ROWS', rows).replace('VERSION', json.dumps(tag[1:])).replace('REVISION', json.dumps(revision))
    if repository in ('FastTLS/fastls-fetch', 'FastTLS/fastls-rpc', 'FastTLS/fastls-mitm'):
        major = int(state['products']['firefox']['version'].split('.')[0])
        if not 151 <= major <= 299:
            raise ValueError('Unexpected Firefox selector range')
        path = Path('internal/fingerprint/provider.go' if repository.endswith('fastls-rpc') else 'fingerprint.go')
        content = path.read_text(encoding='utf-8')
        match = re.search(r'major >= 151 && major <= (\d+)', content)
        if not match:
            raise ValueError('Cannot identify bounded Firefox selector gate')
        if int(match[1]) < major:
            path.write_text(content.replace(match[0], f'major >= 151 && major <= {major}'), encoding='utf-8')
            command('gofmt', '-w', str(path))
        selector = 'Selector' if repository.endswith('fastls-rpc') else 'browserSelector'
        text += '\nfunc TestNewFirefoxSelectors(t *testing.T) {\n'
        for v in sorted({159, 160, major}):
            text += f'    if got := {selector}("firefox{v}"); got != "firefox/{v}/windows" {{ t.Fatalf("firefox{v}: %s", got) }}\n'
        text += '}\n'
    Path(filename).write_text(text, encoding='utf-8')
    command('gofmt', '-w', filename)
    if repository.endswith('fastls-ffi'):
        review_notices(root, sha)
    elif repository.endswith('fastls-rpc'):
        path = Path('integration/policy/policy_e2e_test.go')
        text, count = re.subn(r'("github.com/FastTLS/imitate":\s*)"v\d+\.\d+\.\d+"', r'\g<1>"' + tag + '"', path.read_text())
        if count != 1:
            raise ValueError('Missing unique integration dependency pin')
        path.write_text(text)
        command('gofmt', '-w', str(path))
        if paired_refs is None or set(paired_refs) != {'fetch_ref', 'mitm_ref'}:
            raise ValueError('RPC requires frozen matching Fetch/MITM input commits')
        path = Path('.github/workflows/workspace-integration.yml')
        text = path.read_text()
        for key, variable in [('fetch_ref', 'FETCH_REF'), ('mitm_ref', 'MITM_REF')]:
            if not re.fullmatch('[0-9a-f]{40}', paired_refs[key]):
                raise ValueError('Integration inputs must be immutable commits')
            text, count = re.subn(r'(?m)^(  ' + variable + r': \$\{\{ inputs\.' + key + r" \|\| ')[0-9a-f]{40}(' \}\})$",
                                 lambda m:m[1] + paired_refs[key] + m[2], text)
            if count != 1:
                raise ValueError('Cannot identify unique frozen integration input: ' + variable)
        path.write_text(text)
    receipt = dict(schema_version=1, module_version=tag, source_commit=sha, data_revision=revision,
                   products={b: {'profile_id': p['profile_id'], 'version': p['version']} for b, p in state['products'].items()})
    if paired_refs:
        receipt['integration_refs'] = paired_refs
    Path('browser-upgrade.json').write_text(json.dumps(receipt, indent=2) + '\n')
    return receipt


def dispatch(repository, branch, sha, workflow, inputs, request=api):
    runs = request(repository, f'actions/workflows/{workflow}/runs?event=workflow_dispatch&head_sha={sha}&per_page=10')['workflow_runs']
    if any(r.get('head_sha') != sha or r.get('head_branch') != branch or r.get('event') != 'workflow_dispatch'
           or r.get('path') != '.github/workflows/' + workflow for r in runs):
        raise ValueError('Validation run identity differs from the upgrade PR')
    if runs:
        if any(r['status'] != 'completed' or r['conclusion'] == 'success' for r in runs):
            return
        raise ValueError('Existing validation failed; inspect and retry only failed tasks')
    request(repository, f'actions/workflows/{workflow}/dispatches', 'POST', dict(ref=branch, inputs=inputs))


def validate_pr(repository, branch, sha, tag, request=api):
    inputs = {'test_tier': 'minor'} if repository.endswith('fastls-ffi') else {'validation': 'candidate'} if repository.endswith(('fastls-fetch', 'fastls-rpc', 'fastls-mitm')) else {}
    dispatch(repository, branch, sha, 'ci.yml', inputs, request)
    if repository.endswith('fastls-rpc'):
        record = request(repository, 'contents/browser-upgrade.json?ref=' + sha)
        receipt = json.loads(base64.b64decode(record['content']))
        refs = receipt.get('integration_refs') or matching_integration_refs(branch, tag, request)
        if not refs:
            summary('Workspace integration waits for matching Fetch/MITM proposals; the next poll resumes it.')
            return
        dispatch(repository, branch, sha, 'workspace-integration.yml', refs, request)


def main(request=api):
    repository = os.environ['GITHUB_REPOSITORY']
    if repository not in CONSUMERS or os.environ['GITHUB_REF'] != 'refs/heads/main':
        raise ValueError('Dependency PRs only run on supported default branches')
    if git('status', '--porcelain', '--untracked-files=no'):
        raise ValueError('Consumer checkout must be clean')
    release = request(REPOSITORY, 'releases/latest')
    tag = release['tag_name']
    old = module_version(Path('go.mod').read_text())
    if release['draft'] or release['prerelease'] or stable(tag)[:2] != stable(old)[:2]:
        raise ValueError('Only published same-minor patch modules can be proposed automatically')
    if stable(tag) <= stable(old):
        output(changed=False, reason='Consumer already has the latest published catalog')
        return
    branch = 'automation/browser-' + tag
    prs = request(repository, 'pulls?state=open&per_page=100')
    pending = [p for p in prs if p['head']['ref'].startswith('automation/browser-')]
    if pending:
        pr = pending[0]
        existing_tag = pr['head']['ref'].removeprefix('automation/browser-')
        stable(existing_tag)
        validate_pr(repository, pr['head']['ref'], pr['head']['sha'], existing_tag, request)
        output(changed=False, pr=pr['html_url'], reason='Existing upgrade PR awaits review; no duplicate or force update')
        return
    history = request(repository, 'pulls?state=closed&head=FastTLS:' + branch + '&per_page=100')
    if history:
        output(changed=False, reason='This upgrade PR was already closed; preserve the review decision')
        return
    sha = upstream(tag, request)
    paired_refs = matching_integration_refs(branch, tag, request) if repository.endswith('fastls-rpc') else None
    if repository.endswith('fastls-rpc') and paired_refs is None:
        output(changed=False, reason='RPC proposal waits for matching Fetch/MITM upgrades; the next scheduled poll resumes it')
        return
    existing = request(repository, 'branches/' + branch, missing=True)
    if existing:
        git('fetch', 'origin', 'refs/heads/' + branch)
        git('checkout', '--detach', 'FETCH_HEAD')
        receipt = json.loads(Path('browser-upgrade.json').read_text())
        if receipt['source_commit'] != sha or receipt['module_version'] != tag or module_version(Path('go.mod').read_text()) != tag:
            raise ValueError('Existing branch has different upgrade inputs')
    else:
        before = graph()
        download = json.loads(command('go', 'mod', 'download', '-json', MODULE + '@' + tag))
        if download.get('Origin', {}).get('Hash') != sha or download.get('Replace'):
            raise ValueError('Downloaded module differs from the immutable release tag')
        command('go', 'get', MODULE + '@' + tag)
        command('go', 'mod', 'tidy')
        command('go', 'mod', 'download', 'all')
        if not repository.endswith('fastls-ffi'):
            # Services enforce tidy-clean sums; SDK formal capture deliberately
            # retains full selected-module checksums. Respect both contracts.
            command('go', 'mod', 'tidy')
        if graph() != before:
            raise ValueError('Unrelated module selection changed; human dependency review required')
        command('go', 'mod', 'verify')
        receipt = update_files(repository, Path(download['Dir']), tag, sha, paired_refs)
        package = './internal/bridge' if repository.endswith('fastls-ffi') else './internal/fingerprint' if repository.endswith('fastls-rpc') else './internal/cli' if repository.endswith('fastls-curl') else './...'
        command('go', 'test', package, '-run', 'TestDeliveredBrowserCatalog|TestNewFirefoxSelectors', '-count=1')
        git('diff', '--check')
        git('checkout', '-b', branch)
        git('config', 'user.name', 'github-actions[bot]')
        git('config', 'user.email', '41898282+github-actions[bot]@users.noreply.github.com')
        git('add', '--', 'go.mod', 'go.sum', CONSUMERS[repository][1], 'browser-upgrade.json')
        extras = {'FastTLS/fastls-ffi': ['ci/dependencies.json', 'ci/reviewed-source-licenses.json', 'python/THIRD_PARTY_LICENSES.txt'],
                  'FastTLS/fastls-fetch': ['fingerprint.go'], 'FastTLS/fastls-mitm': ['fingerprint.go'],
                  'FastTLS/fastls-rpc': ['internal/fingerprint/provider.go', 'integration/policy/policy_e2e_test.go', '.github/workflows/workspace-integration.yml']}
        if extras.get(repository):
            git('add', '--', *extras[repository])
        if git('diff', '--name-only'):
            raise ValueError('Unexpected unstaged consumer changes; never commit unrelated inputs')
        git('commit', '-m', 'build: propose verified browser catalog ' + tag)
        if repository.endswith('fastls-ffi'):
            # capture() deliberately rejects dirty native inputs. Commit the
            # proposal locally first, then generate notices from that clean graph.
            # Nothing is pushed until both commits and their checks are complete.
            refresh_notices()
            git('add', '--', 'python/THIRD_PARTY_LICENSES.txt')
            if git('diff', '--cached', '--name-only'):
                git('commit', '-m', 'build: refresh notices from the clean formal dependency graph')
        git('push', 'origin', 'HEAD:refs/heads/' + branch)
    source = git('rev-parse', 'HEAD')
    body = 'Updates the pinned verified browser catalog to ' + tag + '.\n\n'
    body += '\n'.join('- ' + b + ': ' + p['version'] for b, p in receipt['products'].items())
    body += '\n\nExact module/source identity and focused catalog tests passed. Platform CI is explicitly dispatched for this commit because GITHUB_TOKEN-created PRs do not trigger push/PR workflows.\n\nReview and merge before releasing. This workflow never merges, changes consumer package versions, creates consumer tags or publishes packages.\n\nSource: ' + sha + '\nData revision: ' + receipt['data_revision']
    pr = request(repository, 'pulls', 'POST', dict(title='build: update verified browser catalog to ' + tag, head=branch, base='main', body=body))
    validate_pr(repository, branch, source, tag, request)
    summary(f'Upgrade ready for review: [{tag}]({pr["html_url"]}). Publication remains under the existing post-review release gates.')
    output(changed=True, pr=pr['html_url'], source=source)


if __name__ == '__main__':
    argparse.ArgumentParser(description=__doc__).parse_args()
    os.environ['GOWORK'] = 'off'
    main()
