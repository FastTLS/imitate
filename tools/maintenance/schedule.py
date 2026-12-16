"""Use frequent catch-up opportunities without repeating a healthy capture."""
import argparse
import datetime as dt
import os

from github_api import api, output, summary

REQUIRED = {'select', 'capture (chrome) / capture', 'capture (edge) / capture',
            'capture (firefox) / capture', 'adopt'}
INTERVAL = dt.timedelta(hours=18)


def decision(repository, run_id, event, now, request=api):
    if event != 'schedule':
        return True, 'Explicit runs always check the selected browsers'
    route = 'actions/workflows/browser-maintenance.yml/runs?event=schedule&status=completed&per_page=100'
    for run in request(repository, route)['workflow_runs']:
        if str(run['id']) == str(run_id) or run.get('conclusion') != 'success':
            continue
        if run.get('path') != '.github/workflows/browser-maintenance.yml' or run.get('head_branch') != 'v2':
            continue
        ended = dt.datetime.fromisoformat(run['updated_at'].replace('Z', '+00:00'))
        if ended > now:
            raise ValueError('Completed run has a future timestamp')
        if now - ended >= INTERVAL:
            continue
        jobs = request(repository, f'actions/runs/{run["id"]}/jobs?per_page=100')['jobs']
        names = [job['name'] for job in jobs]
        # A green lightweight skip must never extend the healthy-capture clock.
        if all(names.count(name) == 1 and next(j for j in jobs if j['name'] == name)['conclusion'] == 'success'
               for name in REQUIRED):
            captures = [j for j in jobs if j['name'].startswith('capture (')]
            if any(not j.get('completed_at') for j in captures):
                continue
            completed = [dt.datetime.fromisoformat(j['completed_at'].replace('Z', '+00:00')) for j in captures]
            if any(t > now for t in completed):
                raise ValueError('Capture has a future timestamp')
            # Re-running only adoption or artifact upload cannot make old browser
            # observations fresh again. Use the oldest of the actual captures.
            oldest = min(completed)
            if now - oldest < INTERVAL:
                return False, f'All three products were checked successfully by run {run["id"]}; oldest capture completed at {oldest.isoformat()}'
    return True, 'No complete successful three-product check in the last 18 hours; catch up now'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    run, reason = decision(os.environ['GITHUB_REPOSITORY'], os.environ['GITHUB_RUN_ID'],
                           os.environ['GITHUB_EVENT_NAME'], dt.datetime.now(dt.timezone.utc))
    output(run=run, reason=reason)
    summary(reason + '\n\nCatch-up opportunities run every four hours. GitHub scheduling is best effort; this does not guarantee an exact start time.')
