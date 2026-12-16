import copy
import datetime as dt
import unittest

import schedule


class ScheduleTests(unittest.TestCase):
    def setUp(self):
        self.now = dt.datetime(2026, 12, 17, 12, tzinfo=dt.timezone.utc)
        self.run = dict(id=1, conclusion='success', path='.github/workflows/browser-maintenance.yml',
                        head_branch='v2', updated_at='2026-12-17T08:00:00Z')
        self.jobs = [dict(name=n, conclusion='success', completed_at='2026-12-17T07:55:00Z') for n in schedule.REQUIRED]

    def decide(self, event='schedule'):
        def request(repo, route):
            return {'workflow_runs': [self.run]} if '/runs?' in route else {'jobs': self.jobs}
        return schedule.decision('FastTLS/imitate', 2, event, self.now, request)[0]

    def test_recent_complete_capture_skips(self):
        self.assertFalse(self.decide())

    def test_lightweight_skip_does_not_refresh_capture_clock(self):
        self.jobs = [dict(name='select', conclusion='success')]
        self.assertTrue(self.decide())

    def test_failed_partial_or_duplicate_jobs_do_not_suppress_capture(self):
        for jobs in [self.jobs[:-1], self.jobs + [self.jobs[0]],
                     [dict(j, conclusion='skipped') for j in self.jobs]]:
            with self.subTest(jobs=jobs):
                before = self.jobs
                self.jobs = jobs
                self.assertTrue(self.decide())
                self.jobs = before

    def test_failed_runs_do_not_suppress_capture(self):
        self.run['conclusion'] = 'failure'
        self.assertTrue(self.decide())

    def test_stale_and_boundary_capture_is_due(self):
        self.run['updated_at'] = '2026-12-16T18:00:00Z'
        self.assertTrue(self.decide())

    def test_manual_is_never_throttled(self):
        self.assertTrue(self.decide('workflow_dispatch'))

    def test_recent_adoption_rerun_cannot_refresh_old_or_missing_captures(self):
        for value in ('2026-12-16T17:00:00Z', None):
            with self.subTest(value=value):
                before = copy.deepcopy(self.jobs)
                next(j for j in self.jobs if j['name'].startswith('capture ('))['completed_at'] = value
                self.assertTrue(self.decide())
                self.jobs = before

    def test_future_and_api_failure_fail_visibly(self):
        self.run['updated_at'] = '2026-12-18T08:00:00Z'
        with self.assertRaises(ValueError):
            self.decide()
        def broken(*args):
            raise RuntimeError('API unavailable')
        with self.assertRaises(RuntimeError):
            schedule.decision('FastTLS/imitate', 2, 'schedule', self.now, broken)
