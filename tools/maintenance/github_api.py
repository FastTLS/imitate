"""Small, bounded GitHub API client for same-repository automation."""
import json
import os
import urllib.error
import urllib.parse
import urllib.request


def api(repository, route, method='GET', body=None, missing=False):
    if not repository.startswith('FastTLS/') or '..' in route or route.startswith('/'):
        raise ValueError('Unexpected repository or API route')
    headers = {'Accept': 'application/vnd.github+json', 'User-Agent': 'FastTLS-browser-maintenance',
               'X-GitHub-Api-Version': '2022-11-28'}
    if os.environ.get('GH_TOKEN'):
        headers['Authorization'] = 'Bearer ' + os.environ['GH_TOKEN']
    raw = json.dumps(body).encode() if body is not None else None
    if raw is not None:
        headers['Content-Type'] = 'application/json'
    request = urllib.request.Request('https://api.github.com/repos/' + repository + '/' + route,
                                     data=raw, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            return json.load(response) if response.status != 204 else {}
    except urllib.error.HTTPError as error:
        if missing and error.code == 404:
            return None
        raise RuntimeError(f'GitHub {method} {route.split("?")[0]}: HTTP {error.code}') from None


def output(**values):
    print(json.dumps(values, indent=2))
    if os.environ.get('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as stream:
            for name, value in values.items():
                if isinstance(value, (str, int, bool)):
                    value = str(value).lower() if isinstance(value, bool) else str(value)
                    if '\n' in value or '\r' in value:
                        raise ValueError('Multiline workflow output rejected')
                    print(f'{name}={value}', file=stream)


def summary(message):
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as stream:
            print(message, file=stream)


def upload(repository, release_id, name, raw):
    if repository != 'FastTLS/imitate' or not str(release_id).isdigit() or '/' in name:
        raise ValueError('Unexpected release upload identity')
    url = f'https://uploads.github.com/repos/{repository}/releases/{release_id}/assets?name=' + urllib.parse.quote(name)
    request = urllib.request.Request(url, data=raw, method='POST', headers={
        'Authorization': 'Bearer ' + os.environ['GH_TOKEN'], 'Content-Type': 'application/octet-stream',
        'Accept': 'application/vnd.github+json', 'User-Agent': 'FastTLS-browser-maintenance'})
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)
