"""Read normalized Keycloak events; persist ML alerts and progress atomically."""

import json
import logging
import os
from pathlib import Path
import sqlite3
import time
from datetime import datetime, timedelta, timezone

from .analytics import DEFAULT_DATASET, DEFAULT_THRESHOLD, bundle
from .audit import utc_now


def read_database(path):
    # Never use immutable=1: these databases have active WAL writers.
    connection = sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True, timeout=3)
    connection.row_factory = sqlite3.Row
    connection.execute('PRAGMA query_only=ON')
    return connection


class Worker:
    def __init__(self, source, output, data_dir=DEFAULT_DATASET, threshold=DEFAULT_THRESHOLD):
        self.source = Path(source)
        self.model, self.quality = bundle(data_dir, threshold)
        self.threshold = threshold
        Path(output).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(output, timeout=3)
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.executescript('''
            CREATE TABLE IF NOT EXISTS state (
                id INTEGER PRIMARY KEY CHECK(id=1), source_instance TEXT NOT NULL,
                last_event_id INTEGER NOT NULL, updated_at TEXT, model_version TEXT NOT NULL,
                quality_json TEXT NOT NULL, scored_events INTEGER NOT NULL DEFAULT 0,
                skipped_events INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS ml_alerts (
                id INTEGER PRIMARY KEY, source_event_id INTEGER NOT NULL,
                timestamp TEXT NOT NULL, subject TEXT NOT NULL, score REAL NOT NULL,
                features_json TEXT NOT NULL, model_version TEXT NOT NULL,
                UNIQUE(source_event_id,model_version));
        ''')

    def close(self):
        self.db.close()

    def process(self, batch_size=500):
        source = read_database(self.source)
        try:
            source.execute('BEGIN')
            instance = source.execute("SELECT value FROM metadata WHERE key='instance_id'").fetchone()[0]
            old = self.db.execute('SELECT * FROM state WHERE id=1').fetchone()
            if old and (old['source_instance'] != instance or old['model_version'] != self.quality['model_version']):
                raise ValueError('Zmieniono źródło lub model; wymagana świadoma migracja stanu analityki')
            last = old['last_event_id'] if old else 0
            # Advance over all events, while only scoring IdP failures (no multi-service counting).
            events = source.execute('SELECT * FROM events WHERE id>? ORDER BY id LIMIT ?', (last, batch_size)).fetchall()
            with self.db:
                self.db.execute('INSERT OR IGNORE INTO state(id,source_instance,last_event_id,model_version,quality_json) VALUES(1,?,0,?,?)',
                                (instance, self.quality['model_version'], json.dumps(self.quality)))
                scored = skipped = 0
                for event in events:
                    if event['service'] != 'idp' or event['event_type'] not in ('login_error', 'login_failed'):
                        continue
                    if not event['source_ip'] or not event['timestamp_valid']:
                        skipped += 1
                        continue
                    try:
                        at = datetime.fromisoformat(event['timestamp'].replace('Z', '+00:00'))
                        if at.tzinfo is None:
                            raise ValueError('Brak strefy czasowej')
                        at = at.astimezone(timezone.utc)
                    except ValueError:
                        skipped += 1
                        continue
                    cutoff = (at - timedelta(seconds=60)).isoformat(timespec='milliseconds').replace('+00:00', 'Z')
                    # source timestamps have been canonicalized to UTC by the collector.
                    counts = source.execute('''SELECT count(*) AS failures,
                        count(DISTINCT NULLIF(user_id,'null')) AS users,
                        sum(CASE WHEN user_id IS NULL OR user_id='null' THEN 1 ELSE 0 END) AS missing
                        FROM events WHERE service='idp' AND event_type IN ('login_error','login_failed')
                        AND timestamp_valid=1 AND source_ip=? AND timestamp>=? AND timestamp<=? AND id<=?''',
                        (event['source_ip'], cutoff, event['timestamp'], event['id'])).fetchone()
                    features = (counts['failures'], counts['users'], int(at.hour < 6 or at.hour >= 22))
                    score = self.model.predict_probability(features)
                    scored += 1
                    if score >= self.threshold:
                        # One notification per source in 60 event-time seconds. Out-of-order events
                        # in the same interval also suppress duplicates, rather than backdating alerts.
                        upper = (at + timedelta(seconds=60)).isoformat(timespec='milliseconds').replace('+00:00', 'Z')
                        prior = self.db.execute('SELECT 1 FROM ml_alerts WHERE subject=? AND timestamp>=? AND timestamp<=? LIMIT 1',
                                                (event['source_ip'], cutoff, upper)).fetchone()
                        if not prior:
                            details = dict(zip(('failed_attempts_60s', 'distinct_users_60s', 'off_hours'), features))
                            details['missing_user_ids_60s'] = counts['missing'] or 0
                            self.db.execute('INSERT INTO ml_alerts(source_event_id,timestamp,subject,score,features_json,model_version) VALUES(?,?,?,?,?,?)',
                                            (event['id'], event['timestamp'], event['source_ip'], score, json.dumps(details), self.quality['model_version']))
                self.db.execute('UPDATE state SET last_event_id=?,updated_at=?,scored_events=scored_events+?,skipped_events=skipped_events+? WHERE id=1',
                                (events[-1]['id'] if events else last, utc_now(), scored, skipped))
            return len(events)
        finally:
            source.close()


def main():
    worker = Worker(os.environ.get('COLLECTOR_DB', '/collector/events.sqlite'),
                    os.environ.get('ANALYTICS_DB', '/analytics/ml.sqlite'),
                    os.environ.get('ML_DATASET_DIR', str(DEFAULT_DATASET)),
                    float(os.environ.get('ML_THRESHOLD', DEFAULT_THRESHOLD)))
    logging.basicConfig(level=logging.INFO, format='%(levelname)s %(message)s')
    try:
        while True:
            try:
                count = worker.process()
                if count < 500:
                    time.sleep(2)
            except (sqlite3.Error, OSError):
                logging.warning('Baza kolektora niedostępna; ponowienie za 2 sekundy')
                time.sleep(2)
    finally:
        worker.close()


if __name__ == '__main__':
    main()
