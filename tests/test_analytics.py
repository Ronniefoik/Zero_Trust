"""ML quality, restart safety, event-time windows and protected API views."""

import json
from dataclasses import replace
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from zero_trust.analytics import DEFAULT_DATASET, bundle, load_rows
from zero_trust.analytics_worker import Worker
from zero_trust.api import create_app
from zero_trust.auth import Principal, Settings
from zero_trust.security_data import SecurityData


class ModelTests(unittest.TestCase):
    def test_disjoint_validation_and_single_runtime_threshold(self):
        model, quality = bundle()
        train = {features for features, _ in load_rows(DEFAULT_DATASET / 'train.csv')}
        validation = load_rows(DEFAULT_DATASET / 'validation.csv')
        self.assertFalse(train & {features for features, _ in validation})
        self.assertEqual(quality['threshold'], 0.65)
        self.assertEqual(sum(quality[k] for k in ('true_positive', 'true_negative', 'false_positive', 'false_negative')), len(validation))
        for features, _ in validation:
            self.assertTrue(0 <= model.predict_probability(features) <= 1)
        self.assertGreater(model.predict_probability((5, 1, 0)), 0.65)
        self.assertNotEqual(quality['model_version'], bundle(threshold=0.5)[1]['model_version'])

    def test_overlap_invalid_features_and_nan_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            shutil.copy(DEFAULT_DATASET / 'train.csv', directory / 'train.csv')
            shutil.copy(DEFAULT_DATASET / 'reference_validation.csv', directory / 'validation.csv')
            with self.assertRaises(ValueError):
                bundle(directory)
        for threshold in (float('nan'), 0, 1):
            with self.assertRaises(ValueError):
                bundle(threshold=threshold)
        model, _ = bundle()
        for features in ((float('nan'), 1, 0), (1, 2, 0), (-1, 0, 0), (1, 1, 2)):
            with self.assertRaises(ValueError):
                model.predict_probability(features)


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.folder = Path(self.temp.name)
        self.source_path = self.folder / 'events.sqlite'
        self.output_path = self.folder / 'ml.sqlite'
        self.source = sqlite3.connect(self.source_path)
        self.source.execute('PRAGMA journal_mode=WAL')
        self.source.executescript('''
            CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            INSERT INTO metadata VALUES('instance_id','test-source');
            CREATE TABLE events(id INTEGER PRIMARY KEY,timestamp TEXT,service TEXT,event_type TEXT,user_id TEXT,source_ip TEXT,timestamp_valid INTEGER NOT NULL DEFAULT 1);
            CREATE TABLE alerts(id INTEGER PRIMARY KEY,timestamp TEXT,rule TEXT,subject TEXT,description TEXT);
        ''')
        self.worker = Worker(self.source_path, self.output_path)

    def tearDown(self):
        self.worker.close()
        self.source.close()
        self.temp.cleanup()

    def event(self, at, user='user-1', service='idp', event_type='login_error', source_ip='192.0.2.1'):
        self.source.execute('INSERT INTO events(timestamp,service,event_type,user_id,source_ip) VALUES(?,?,?,?,?)',
                            (at, service, event_type, user, source_ip))
        self.source.commit()

    def failures(self):
        for second in range(5):
            self.event(f'2026-12-12T10:00:0{second}.000Z')

    def test_real_idp_only_and_durable_restart_no_duplicate(self):
        self.failures()
        self.event('2026-12-12T10:00:05.000Z', service='api')
        self.worker.process()
        alerts = self.worker.db.execute('SELECT * FROM ml_alerts').fetchall()
        self.assertEqual(len(alerts), 1)
        state = self.worker.db.execute('SELECT * FROM state').fetchone()
        self.assertEqual(state['scored_events'], 5)
        self.assertEqual(state['last_event_id'], 6)
        self.worker.close()
        self.worker = Worker(self.source_path, self.output_path)
        self.assertEqual(self.worker.process(), 0)
        self.assertEqual(self.worker.db.execute('SELECT count(*) FROM ml_alerts').fetchone()[0], 1)
        self.assertEqual(self.worker.db.execute('SELECT scored_events FROM state').fetchone()[0], 5)

    def test_event_time_window_boundaries_missing_users_and_utc(self):
        self.event('2026-12-12T21:59:00.000Z', user=None)
        self.event('2026-12-12T21:59:00.001Z', user='null')
        self.event('2026-12-12T22:00:00.001Z', user='target')
        self.event('2026-12-12T22:00:01.000Z', source_ip=None)
        self.event('2026-12-12T22:00:02.000Z')
        self.source.execute('UPDATE events SET timestamp_valid=0 WHERE id=5')
        self.source.commit()
        original = self.worker.model.predict_probability
        with patch.object(self.worker.model, 'predict_probability', wraps=original) as scorer:
            self.worker.process()
            self.assertEqual(scorer.call_args_list[-1].args[0], (2, 1, 1))
        self.assertEqual(self.worker.db.execute('SELECT skipped_events FROM state').fetchone()[0], 2)

    def test_out_of_order_event_does_not_count_future_events(self):
        self.event('2026-12-12T10:05:00.000Z')
        self.event('2026-12-12T10:00:00.000Z')
        with patch.object(self.worker.model, 'predict_probability', return_value=0) as scorer:
            self.worker.process()
            self.assertEqual(scorer.call_args_list[-1].args[0], (1, 1, 0))

    def test_failure_rolls_back_alerts_and_progress(self):
        self.failures()
        with patch.object(self.worker.model, 'predict_probability', side_effect=[0.99, RuntimeError('simulated crash')]):
            with self.assertRaises(RuntimeError):
                self.worker.process()
        self.assertEqual(self.worker.db.execute('SELECT count(*) FROM ml_alerts').fetchone()[0], 0)
        self.assertEqual(self.worker.db.execute('SELECT count(*) FROM state').fetchone()[0], 0)
        self.worker.process()
        self.assertEqual(self.worker.db.execute('SELECT last_event_id FROM state').fetchone()[0], 5)

    def test_source_reset_requires_migration(self):
        self.worker.process()
        self.source.execute("UPDATE metadata SET value='replacement' WHERE key='instance_id'")
        self.source.commit()
        with self.assertRaises(ValueError):
            self.worker.process()

    def test_admin_views_both_alert_types_no_ack_and_safe_unavailability(self):
        self.failures()
        self.source.execute("INSERT INTO alerts VALUES(1,'2026-12-12T10:00:00.000Z','failure_burst','192.0.2.1','Odmowy dostępu')")
        self.source.commit()
        self.worker.process()
        settings = Settings('https://id.example/realms/test', 'zero-trust-api', 'https://id.example/certs',
                            audit_file=str(self.folder / 'audit.jsonl'), collector_db=str(self.source_path), analytics_db=str(self.output_path))
        class Verifier:
            def verify(self, token):
                import jwt
                if token == 'invalid':
                    raise jwt.InvalidTokenError('invalid')
                return Principal('subject', frozenset([token]))
        with TestClient(create_app(settings, Verifier())) as client:
            client.get('/healthz')
            for path in ('/api/metrics', '/api/security-alerts'):
                self.worker.process()
                self.assertEqual(client.get(path).status_code, 401)
                self.assertEqual(client.get(path, headers={'Authorization': 'Bearer invalid'}).status_code, 401)
                self.assertEqual(client.get(path, headers={'Authorization': 'Bearer user'}).status_code, 403)
                self.assertEqual(client.get(path, headers={'Authorization': 'Bearer admin'}).status_code, 200)
            items = client.get('/api/security-alerts', headers={'Authorization': 'Bearer admin'}).json()['items']
            self.assertEqual({row['source'] for row in items}, {'rule', 'ml'})
            self.assertEqual({row['id'].split(':')[0] for row in items}, {'rule', 'ml'})
            self.assertEqual(client.post('/api/alerts/ml:1/ack', headers={'Authorization': 'Bearer admin'}).status_code, 404)
            self.assertEqual(client.get('/api/telemetry', headers={'Authorization': 'Bearer user'}).status_code, 200)
            self.worker.db.execute("UPDATE state SET updated_at='2000-01-01T00:00:00Z'")
            self.worker.db.commit()
            response = client.get('/api/metrics', headers={'Authorization': 'Bearer admin'})
            self.assertEqual(response.status_code, 503)
            self.assertEqual(response.json(), {'error': 'analytics_unavailable'})
            unavailable = replace(settings, collector_db=str(self.folder / 'missing.sqlite'))
            with TestClient(create_app(unavailable, Verifier())) as missing:
                self.assertEqual(missing.get('/api/security-alerts', headers={'Authorization': 'Bearer admin'}).status_code, 503)


if __name__ == '__main__':
    unittest.main()
