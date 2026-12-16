"""Release tested data-only catalog changes as immutable patch modules."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

from github_api import api, output, summary, upload

REPOSITORY = 'FastTLS/imitate'
PLAN = Path('browser-release-plan.json')
DIRECTORY = Path('verified-release')


def git(*args):
    return subprocess.check_output(['git', *args], text=True, encoding='utf-8').strip()


def show(ref, path):
    return subprocess.check_output(['git', 'show', ref + ':' + path])


def version(text):
    matches = re.findall(r'(?m)^const Version = "(\d+\.\d+\.\d+)"$', text)
    if len(matches) != 1:
        raise ValueError('Missing unique stable provider version')
    return matches[0]


def next_version(tag):
    if not re.fullmatch(r'v\d+\.\d+\.\d+', tag):
        raise ValueError('Only stable patch modules can be automated')
    major, minor, patch = map(int, tag[1:].split('.'))
    return f'{major}.{minor}.{patch + 1}'


def production(ref):
    result = {}
    for path in git('ls-tree', '-r', '--name-only', ref).splitlines():
        if path in ('go.mod', 'go.sum') or path.endswith('.go') and not path.endswith('_test.go'):
            raw = show(ref, path).replace(b'\r\n', b'\n')
            if path == 'provider.go':
                for key in ('Version', 'DataRevision'):
                    raw, count = re.subn(('const ' + key + ' = "[^"]+"').encode(), ('const ' + key + ' = "<metadata>"').encode(), raw)
                    if count != 1:
                        raise ValueError('Provider metadata is ambiguous')
            result[path] = hashlib.sha256(raw).hexdigest()
    return result


def validate_catalog(catalog, state, provider):
    encoded = json.dumps(catalog, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
    revision = 'browser-' + hashlib.sha256(encoded).hexdigest()[:16]
    if f'const DataRevision = "{revision}"' not in provider:
        raise ValueError('Catalog and declared data revision differ')
    if state.get('schema_version') != 1 or set(state.get('products', {})) != {'chrome', 'edge', 'firefox'}:
        raise ValueError('All three browser adoption records are required')
    for browser, record in state['products'].items():
        entry = catalog[record['profile_id']]
        spec = entry['spec']
        digest = hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()
        fields = {'http2.initial_frames.cold', 'tls.static_client_hello.cold' if browser == 'firefox' else 'tls.static_client_hello.cold.chromium',
                  'http.headers.navigation.zh-CN' if browser == 'firefox' else 'http.headers.navigation.en-US'}
        if digest != record['spec_sha256'] or not fields.issubset(record['verified_fields']):
            raise ValueError('Adoption digest or evidence does not match the catalog')
        if len(spec.get('evidence', [])) != 3 or any(e['product_version'] != record['version'] or not fields.issubset(e.get('verified_fields', [])) for e in spec['evidence']):
            raise ValueError('Exact-build evidence is incomplete')
    return revision


def prepare(request=api):
    if git('status', '--porcelain', '--untracked-files=no'):
        raise ValueError('Release checkout must be clean')
    latest = request(REPOSITORY, 'releases/latest')
    if latest['draft'] or latest['prerelease']:
        raise ValueError('Published stable baseline required')
    baseline = git('rev-list', '-n', '1', latest['tag_name'])
    target = next_version(latest['tag_name'])
    tag = 'v' + target
    existing = request(REPOSITORY, 'git/ref/tags/' + tag, missing=True)
    # Finish the original immutable tag after a signing/upload/API interruption.
    # Newer source data is left on v2 for the following release.
    if existing:
        git('checkout', '--detach', tag)
    head = git('rev-parse', 'HEAD')
    if production(baseline) != production(head):
        raise ValueError('Runtime or module graph changed; reviewed release required')
    current = Path('provider.go').read_text(encoding='utf-8')
    catalog = json.loads(Path('browser-specs.json').read_text())
    state = json.loads(Path('maintenance-state.json').read_text())
    revision = validate_catalog(catalog, state, current)
    if json.loads(show(baseline, 'browser-specs.json')) == catalog:
        output(changed=False, reason='Published module already contains the current catalog')
        return
    if version(current) not in (latest['tag_name'][1:], target):
        raise ValueError('Unexpected provider version; reviewed release required')
    if existing and version(current) != target:
        raise ValueError('Existing immutable tag has another provider version')
    Path('provider.go').write_text(current.replace(f'const Version = "{version(current)}"', f'const Version = "{target}"'), encoding='utf-8')
    plan = dict(schema_version=1, source=head, baseline=baseline, tag=tag, version=target,
                data_revision=revision, resume_tag=bool(existing))
    PLAN.write_text(json.dumps(plan, indent=2) + '\n')
    output(changed=True, tag=tag, version=target, data_revision=revision)


def seal_export(plan):
    DIRECTORY.mkdir(exist_ok=True)
    subprocess.run(['go', 'run', './cmd/imitate-export', '-output', str(DIRECTORY / 'fingerprints.json')], check=True)
    raw = (DIRECTORY / 'fingerprints.json').read_bytes()
    data = json.loads(raw)
    selectors = [r['match']['selector'] for r in data['records']]
    if len(selectors) != len(set(selectors)) or any(not r.get('spec') or r.get('legacy') for r in data['records']):
        raise ValueError('Incomplete or duplicate exported Specs')
    if data['provider_version'] != plan['version'] or data['data_revision'] != plan['data_revision']:
        raise ValueError('Export identity mismatch')
    manifest = dict(schema_version=1, source_commit=git('rev-parse', 'HEAD'), module_version=plan['tag'],
                    provider_version=plan['version'], data_revision=plan['data_revision'],
                    sha256=hashlib.sha256(raw).hexdigest(), records=len(selectors),
                    catalog_sha256=hashlib.sha256(Path('browser-specs.json').read_bytes()).hexdigest(),
                    products=json.loads(Path('maintenance-state.json').read_text())['products'],
                    note='Full Go catalog Bundle; SDK ProfileStore requires a separate per-product ProfileBundle.')
    (DIRECTORY / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    (DIRECTORY / 'SHA256SUMS').write_text(''.join(hashlib.sha256((DIRECTORY / n).read_bytes()).hexdigest() + '  ' + n + '\n'
                                              for n in ('fingerprints.json', 'manifest.json')))
    return manifest


def publish(request=api, send=upload):
    plan = json.loads(PLAN.read_text())
    if git('rev-parse', 'HEAD') != plan['source']:
        raise ValueError('Release checkout advanced after validation')
    changed = git('diff', '--name-only').splitlines()
    if changed and changed != ['provider.go']:
        raise ValueError('Unexpected release changes')
    if changed:
        before = show('HEAD', 'provider.go').decode().replace('\r\n', '\n')
        after = Path('provider.go').read_text()
        if after != before.replace(f'const Version = "{version(before)}"', f'const Version = "{plan["version"]}"'):
            raise ValueError('Release commit exceeds the provider version')
        remote = request(REPOSITORY, 'git/ref/heads/v2')['object']['sha']
        if remote != plan['source']:
            raise ValueError('Source advanced; rerun validation')
        git('config', 'user.name', 'github-actions[bot]')
        git('config', 'user.email', '41898282+github-actions[bot]@users.noreply.github.com')
        git('add', '--', 'provider.go')
        git('commit', '-m', f'release: publish verified browser catalog {plan["tag"]}')
    head = git('rev-parse', 'HEAD')
    tag = request(REPOSITORY, 'git/ref/tags/' + plan['tag'], missing=True)
    if tag:
        if git('rev-list', '-n', '1', plan['tag']) != head:
            raise ValueError('Existing immutable tag differs')
    else:
        if request(REPOSITORY, 'git/ref/heads/v2')['object']['sha'] != plan['source']:
            raise ValueError('Default branch advanced before publishing')
        # Both refs advance together, without force or branch-policy overrides.
        git('push', '--atomic', 'origin', 'HEAD:refs/heads/v2', f'HEAD:refs/tags/{plan["tag"]}')
    manifest = seal_export(plan)
    finalize_assets(plan, head, manifest, request, send)


def finalize_assets(plan, head, manifest, request=api, send=upload):
    releases = request(REPOSITORY, 'releases?per_page=100')
    matches = [r for r in releases if r['tag_name'] == plan['tag']]
    if len(matches) > 1:
        raise ValueError('Duplicate release identity')
    release = matches[0] if matches else request(REPOSITORY, 'releases', 'POST', dict(
        tag_name=plan['tag'], target_commitish=head, name='imitate ' + plan['tag'], draft=True,
        body='Verified browser catalog only. Runtime and module graph are unchanged.\n\n'
             + '\n'.join(f'- {b}: {p["version"]}' for b, p in manifest['products'].items())
             + '\n\nDownstream SDK/service upgrades are proposed as PRs; existing installations do not update automatically.'))
    wanted = {p.name: 'sha256:' + hashlib.sha256(p.read_bytes()).hexdigest() for p in DIRECTORY.iterdir() if p.is_file()}
    if set(wanted) != {'fingerprints.json', 'manifest.json', 'SHA256SUMS'}:
        raise ValueError('Unexpected release file inventory')
    assets = {a['name']: a for a in request(REPOSITORY, f'releases/{release["id"]}/assets?per_page=100')}
    if assets.keys() - wanted.keys():
        raise ValueError('Unexpected existing release asset')
    for name, digest in wanted.items():
        if name in assets:
            if assets[name].get('digest') != digest:
                raise ValueError('Immutable release asset differs: ' + name)
        elif release['draft']:
            send(REPOSITORY, release['id'], name, (DIRECTORY / name).read_bytes())
        else:
            raise ValueError('Published release is incomplete; never replace its bytes')
    actual = request(REPOSITORY, f'releases/{release["id"]}')
    if {a['name']: a.get('digest') for a in actual['assets']} != wanted:
        raise ValueError('Uploaded release inventory mismatch')
    if git('ls-remote', 'origin', 'refs/tags/' + plan['tag']).split()[0] != head:
        raise ValueError('Remote tag identity changed')
    if actual['draft']:
        actual = request(REPOSITORY, f'releases/{release["id"]}', 'PATCH', {'draft': False})
    if actual['draft'] or actual['tag_name'] != plan['tag']:
        raise ValueError('Release finalization did not preserve its identity')
    summary(f'Published [{plan["tag"]}]({actual["html_url"]}) from `{head}`; exact catalog export and checksums verified. Downstream publication requires PR review.')
    output(released=True, tag=plan['tag'], source=head, url=actual['html_url'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('prepare', 'publish'))
    args = parser.parse_args()
    if os.environ.get('GITHUB_REPOSITORY') != REPOSITORY:
        raise ValueError('This workflow only releases FastTLS/imitate')
    (prepare if args.command == 'prepare' else publish)()
