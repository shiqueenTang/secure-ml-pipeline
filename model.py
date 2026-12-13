"""A deterministic nearest-centroid classifier for synthetic camera telemetry."""
from math import dist
from random import Random

LABELS = ("normal", "degraded")


def samples(seed, count):
    rng = Random(seed)
    for index in range(count):
        label = index % 2
        # Synthetic frame delay (ms) and temperature (degrees C).
        yield LABELS[label], [round(rng.gauss(mean, 6), 2)
                              for mean in ((30, 48), (44, 58))[label]]


def train(rows):
    centers = {}
    for label in LABELS:
        points = [x for y, x in rows if y == label]
        centers[label] = [round(sum(column) / len(points), 4)
                          for column in zip(*points)]
    return centers


def predict(centers, point):
    return min(centers, key=lambda label: dist(centers[label], point))


def evaluate(centers):
    return sum(predict(centers, point) == label
               for label, point in samples(2027, 200))
