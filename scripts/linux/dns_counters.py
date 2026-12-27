"""Bounded evidence shared by the isolated DNS fixture and VPN harnesses."""
import json
from pathlib import Path


class Counts:
    """Record only fixed synthetic categories, never query text or packet bodies."""
    def __init__(self, path):
        self.path = Path(path)
        self.values = {"probe": 0, "endpoint": 0, "prefixed": 0, "other": 0}
        with self.path.open("x") as output:
            json.dump(self.values, output)

    def record(self, category):
        if category not in self.values:
            raise RuntimeError("Invalid DNS fixture category")
        if self.values[category] >= 2**63 - 1:
            raise RuntimeError("DNS fixture counter overflow")
        self.values[category] += 1
        temporary = self.path.with_name(self.path.name + ".new")
        with temporary.open("x") as output:
            json.dump(self.values, output)
        temporary.replace(self.path)


def read_counts(path):
    with Path(path).open("rb") as source:
        data = source.read(1025)
    if len(data) > 1024:
        raise RuntimeError("Oversized DNS fixture counters.")
    values = json.loads(data)
    if not (isinstance(values, dict) and set(values) == {"probe", "endpoint", "prefixed", "other"}
            and all(type(value) is int and 0 <= value < 2**63 for value in values.values())):
        raise RuntimeError("Invalid DNS fixture counters.")
    return values
