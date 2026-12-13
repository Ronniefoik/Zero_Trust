"""Read-only central alert/ML views used only after API admin authorization."""

import json
from datetime import datetime, timezone

from .analytics_worker import read_database


class SecurityData:
    def __init__(self, collector_db, analytics_db):
        self.collector_db = collector_db
        self.analytics_db = analytics_db

    def _open(self):
        source = read_database(self.collector_db)
        try:
            analytics = read_database(self.analytics_db)
            try:
                state = analytics.execute('SELECT * FROM state WHERE id=1').fetchone()
                instance = source.execute("SELECT value FROM metadata WHERE key='instance_id'").fetchone()[0]
                if not state or state['source_instance'] != instance or not state['updated_at']:
                    raise ValueError('Analityka nie jest gotowa')
                updated = datetime.fromisoformat(state['updated_at'].replace('Z', '+00:00'))
                age = (datetime.now(timezone.utc) - updated).total_seconds()
                if not 0 <= age <= 15:
                    raise ValueError('Analityka nie aktualizuje stanu')
                return source, analytics, state
            except Exception:
                analytics.close()
                raise
        except Exception:
            source.close()
            raise

    def alerts(self):
        source, analytics, _ = self._open()
        try:
            rules = [dict(row) for row in source.execute('SELECT * FROM alerts ORDER BY id DESC LIMIT 100')]
            model = [dict(row) for row in analytics.execute('SELECT * FROM ml_alerts ORDER BY id DESC LIMIT 100')]
            items = [dict(id=f"rule:{row['id']}", timestamp=row['timestamp'], source='rule',
                          detector=row['rule'], subject=row['subject'], description=row['description'],
                          severity='warning', status='otwarty', score=None, features=None, model_version=None) for row in rules]
            items += [dict(id=f"ml:{row['id']}", timestamp=row['timestamp'], source='ml',
                           detector='gaussian_naive_bayes', subject=row['subject'],
                           description='Podejrzana sekwencja błędnych logowań Keycloak',
                           severity='warning', status='otwarty', score=row['score'],
                           features=json.loads(row['features_json']), model_version=row['model_version']) for row in model]
            return {'items': sorted(items, key=lambda x: (x['timestamp'], x['id']), reverse=True)[:100]}
        finally:
            source.close()
            analytics.close()

    def metrics(self):
        source, analytics, state = self._open()
        try:
            total = source.execute('SELECT count(*) FROM events').fetchone()[0]
            maximum = source.execute('SELECT coalesce(max(id),0) FROM events').fetchone()[0]
            return {
                'collected_events': total,
                'event_counts': {row['service']: row['count'] for row in source.execute('SELECT service,count(*) AS count FROM events GROUP BY service')},
                'rule_alerts': source.execute('SELECT count(*) FROM alerts').fetchone()[0],
                'ml_alerts': analytics.execute('SELECT count(*) FROM ml_alerts').fetchone()[0],
                'detection_quality': json.loads(state['quality_json']),
                'analysis': {'last_event_id': state['last_event_id'], 'pending_events': max(0, maximum-state['last_event_id']),
                             'updated_at': state['updated_at'], 'scored_events': state['scored_events'],
                             'skipped_events': state['skipped_events']},
            }
        finally:
            source.close()
            analytics.close()
