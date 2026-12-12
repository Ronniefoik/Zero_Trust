"""Gaussian Naive Bayes adapted from ZeroTrustLocalAPI/analytics.py.

Synthetic demonstration only. The score is not a calibrated attack probability.
"""

import csv
import hashlib
import json
import math
from collections import defaultdict
from pathlib import Path

FEATURES = ('failed_attempts_60s', 'distinct_users_60s', 'off_hours')
DEFAULT_DATASET = Path(__file__).resolve().parents[1] / 'datasets/login-anomalies/v1'
DEFAULT_THRESHOLD = 0.65


def checked_features(values):
    if len(values) != 3 or not all(math.isfinite(x) and x >= 0 and x == int(x) for x in values):
        raise ValueError('Cechy muszą być trzema nieujemnymi liczbami całkowitymi')
    if values[1] > values[0] or values[2] not in (0, 1):
        raise ValueError('Nieprawidłowa liczba użytkowników lub pora dnia')
    return tuple(values)


def load_rows(path):
    with Path(path).open(encoding='utf-8-sig', newline='') as stream:
        rows = []
        for row in csv.DictReader(stream):
            values = checked_features(tuple(float(row[name]) for name in FEATURES))
            label = int(row['label'])
            if label not in (0, 1):
                raise ValueError('Nieprawidłowa etykieta')
            rows.append((values, label))
    if {label for _, label in rows} != {0, 1}:
        raise ValueError('Zbiór musi zawierać obie klasy')
    return rows


class GaussianNaiveBayes:
    def fit(self, rows):
        grouped = defaultdict(list)
        for features, label in rows:
            if label not in (0, 1):
                raise ValueError('Nieprawidłowa klasa')
            grouped[label].append(checked_features(features))
        if set(grouped) != {0, 1}:
            raise ValueError('Trening wymaga obu klas')
        self.stats = {}
        for label, samples in grouped.items():
            means = tuple(sum(row[i] for row in samples) / len(samples) for i in range(3))
            variances = tuple(max(0.05, sum((row[i] - means[i]) ** 2 for row in samples) / len(samples)) for i in range(3))
            self.stats[label] = len(samples), means, variances
        return self

    def predict_probability(self, features):
        features = checked_features(features)
        total = sum(stat[0] for stat in self.stats.values())
        scores = {}
        for label, (count, means, variances) in self.stats.items():
            value = math.log(count / total)
            for observed, mean, variance in zip(features, means, variances):
                value += -0.5 * math.log(2 * math.pi * variance) - ((observed - mean) ** 2) / (2 * variance)
            scores[label] = value
        maximum = max(scores.values())
        return math.exp(scores[1] - maximum) / sum(math.exp(x - maximum) for x in scores.values())


def bundle(data_dir=DEFAULT_DATASET, threshold=DEFAULT_THRESHOLD):
    data_dir = Path(data_dir)
    if not math.isfinite(threshold) or not 0 < threshold < 1:
        raise ValueError('Próg musi należeć do przedziału (0, 1)')
    train, validation = load_rows(data_dir / 'train.csv'), load_rows(data_dir / 'validation.csv')
    if {f for f, _ in train} & {f for f, _ in validation}:
        raise ValueError('Trening i walidacja zawierają wspólne wektory cech')
    model = GaussianNaiveBayes().fit(train)
    tp = fp = tn = fn = 0
    for features, label in validation:
        predicted = model.predict_probability(features) >= threshold
        tp += int(predicted and label == 1)
        fp += int(predicted and label == 0)
        tn += int(not predicted and label == 0)
        fn += int(not predicted and label == 1)
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    digest = hashlib.sha256()
    for name in ('train.csv', 'validation.csv'):
        digest.update((data_dir / name).read_bytes())
    digest.update(f'gnb-v1;variance_floor=0.05;window=60;utc=6-22;threshold={threshold}'.encode())
    version = 'gnb-v1-' + digest.hexdigest()[:16]
    return model, {
        'model_version': version, 'detector': 'gaussian_naive_bayes',
        'dataset_version': data_dir.name, 'evaluation_basis': 'synthetic_disjoint_feature_vectors',
        'training_size': len(train), 'sample_size': len(validation), 'threshold': threshold,
        'true_positive': tp, 'false_positive': fp, 'true_negative': tn, 'false_negative': fn,
        'accuracy': (tp + tn) / len(validation), 'precision': precision, 'recall': recall,
        'f1': 2 * precision * recall / (precision + recall) if precision + recall else 0,
        'note': 'Mały zbiór syntetyczny; wynik nie opisuje skuteczności produkcyjnej ani skalibrowanego prawdopodobieństwa ataku.',
    }


if __name__ == '__main__':
    print(json.dumps(bundle()[1], indent=2, ensure_ascii=False))
