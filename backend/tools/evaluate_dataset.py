"""Measure detection on real, labelled attacks: the 1999 DARPA/MIT Lincoln Laboratory evaluation data.

https://www.ll.mit.edu/r-d/datasets/1999-darpa-intrusion-detection-evaluation-dataset

  python tools/evaluate_dataset.py download DATA_FOLDER     (about 960 MB)
  python tools/evaluate_dataset.py run DATA_FOLDER          (about 20 minutes, writes results.json)

The rules run with their default limits. The model learns from two attack-free training days and is tested on six
other days. The rules were improved with the mistakes they made on the four "tuning" days, so only the two "held-out"
days, which were not looked at before, show fairly how well they work on new traffic.

An alert counts for an attack only if it falls into the labelled time (plus a minute) and names the
attacker or the victim. Every other rule alert is a false alarm. Model alerts name no address, so they are matched
by time alone and compared with what the same number of alerts at random times would hit.
"""

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from itertools import groupby
import json
from pathlib import Path
import re
import sys
import urllib.request
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scapy.utils import RawPcapReader  # noqa: E402

from app.anomaly.ml import MLDetector, TrainedModel, train_model  # noqa: E402
from app.anomaly.rules import RuleEngine  # noqa: E402
from app.capture.pipeline import aggregate_metadata_windows  # noqa: E402
from app.core.config import Settings  # noqa: E402
from app.protocols.fast_parser import parse_frame  # noqa: E402

BASE = "https://archive.ll.mit.edu/ideval"
TRAINING = {"train_w1fri": "training/week1/friday", "train_w3thu": "training/week3/thursday"}
# Name -> (path, date, hours behind UTC: daylight saving time began on 4 April 1999)
TESTING = {
    "test_w4mon": ("testing/week4/monday", "03/29/1999", 5),
    "test_w4fri": ("testing/week4/friday", "04/02/1999", 5),
    "test_w5mon": ("testing/week5/monday", "04/05/1999", 4),
    "test_w5tue": ("testing/week5/tuesday", "04/06/1999", 4),
    "test_w5wed": ("testing/week5/wednesday", "04/07/1999", 4),
    "test_w5fri": ("testing/week5/friday", "04/09/1999", 4),
}
HELD_OUT = ("test_w5tue", "test_w5wed")
LABELS = "master_identifications.list"
TOLERANCE = timedelta(seconds=60)
SESSION = uuid.UUID(int=0)


@dataclass
class Attack:
    id: str
    name: str
    category: str
    start: datetime
    end: datetime
    addresses: set[str]


def download(folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    files = {LABELS: f"{BASE}/files/{LABELS}"}
    paths = {**TRAINING, **{k: v[0] for k, v in TESTING.items()}}
    files |= {f"{name}.gz": f"{BASE}/data/1999/{path}/outside.tcpdump.gz" for name, path in paths.items()}
    for name, url in files.items():
        if not (folder / name).exists():
            print("Downloading", name)
            partial = folder / f"{name}.part"
            urllib.request.urlretrieve(url, partial)
            partial.replace(folder / name)


def _addresses(text: str) -> set[str]:
    """Every address in a label line. They are written with leading zeros and sometimes as a range at the end."""
    found = set()
    for match in re.finditer(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:-(\d{1,3}))?", text):
        *head, first, last = match.groups()
        prefix = ".".join(str(int(p)) for p in head)
        for host in range(int(first), int(last or first) + 1):
            found.add(f"{prefix}.{host}")
    return {a for a in found if all(int(p) < 256 for p in a.split("."))}


def read_labels(path: Path, date: str, utc_offset: int) -> list[Attack]:
    attacks = []
    for block in path.read_text(encoding="latin-1").split("ID:")[1:]:
        fields = dict(re.findall(r"^(\w+): *(.*?) *$", block, re.MULTILINE))
        if fields.get("Date") != date:
            continue
        month, day, year = map(int, date.split("/"))
        hour, minute, second = map(int, fields["Start_Time"].split(":"))
        start = datetime(year, month, day, hour, minute, second, tzinfo=timezone(timedelta(hours=-utc_offset)))
        h, m, s = map(int, fields["Duration"].split(":"))
        # Long lists continue on the following lines, up to the next field
        people = re.search(r"Attacker:(.*?)Username:", block, re.DOTALL)
        attacks.append(Attack(
            block.split()[0], fields["Name"], fields["Category"], start, start + timedelta(hours=h, minutes=m, seconds=s),
            _addresses(people.group(1) if people else ""),
        ))
    return attacks


def seconds_of(path: Path):
    """Yield (second, packets) from a compressed capture without loading it whole."""
    def packets():
        with RawPcapReader(str(path)) as reader:
            for data, info in reader:
                stamp = info.sec + info.usec / 1e6
                record = parse_frame(data, "ethernet", stamp, info.wirelen)
                if record is not None:
                    yield record
    for second, group in groupby(packets(), key=lambda p: p.timestamp.replace(microsecond=0)):
        yield second, list(group)


def metric_rows(path: Path) -> list[dict]:
    keep = ("packet_count", "byte_count", "udp_count", "dns_count", "icmp_count", "syn_count", "unique_src_ips",
            "unique_dst_ips")
    return [
        {k: row[k] for k in keep}
        for _, batch in seconds_of(path) for row in aggregate_metadata_windows(batch, SESSION)[0]
    ]


def replay(path: Path, model: TrainedModel) -> dict:
    """Run both detectors over one day."""
    rules, detector = RuleEngine(Settings(_env_file=None)), MLDetector(model)
    alerts, model_alerts, packets, pairs = [], [], 0, defaultdict(set)
    first = last = None
    for second, batch in seconds_of(path):
        first, last = first or second, second
        packets += len(batch)
        minute = int(second.timestamp()) // 60
        for p in batch:
            if p.src_ip and p.dst_ip:
                pairs[minute] |= {p.src_ip, p.dst_ip}
        alerts += [(second, d.rule, {d.source_ip, d.target} - {None}, d.summary) for d in rules.process(second, batch)]
        row = aggregate_metadata_windows(batch, SESSION)[0][0]
        model_alerts += [second for _ in detector.process(second, row)]
    return {"alerts": alerts, "model_alerts": model_alerts, "packets": packets, "first": first, "last": last,
            "seen": dict(pairs)}


def _overlaps(attack: Attack, moment: datetime) -> bool:
    return attack.start - TOLERANCE <= moment <= attack.end + TOLERANCE


def _visible(attack: Attack, day: dict) -> bool:
    """Was any packet of an attacker or victim recorded while the attack ran?"""
    minutes = range(int(attack.start.timestamp()) // 60, int(attack.end.timestamp()) // 60 + 1)
    return any(attack.addresses & day["seen"].get(m, set()) for m in minutes)


def score(day: dict, attacks: list[Attack]) -> dict:
    result = {"attacks": [], "false_alarms": [], "packets": day["packets"], "model_alerts": len(day["model_alerts"]),
              "hours": round((day["last"] - day["first"]).total_seconds() / 3600, 2)}
    for a in attacks:
        rules = sorted({r for t, r, ips, _ in day["alerts"] if _overlaps(a, t) and ips & a.addresses})
        result["attacks"].append({
            "id": a.id, "name": a.name, "category": a.category, "visible": _visible(a, day), "rules": rules,
            "model": any(_overlaps(a, t) for t in day["model_alerts"]),
        })
    for t, rule, ips, summary in day["alerts"]:
        if not any(_overlaps(a, t) and ips & a.addresses for a in attacks):
            result["false_alarms"].append({"time": t.isoformat(), "rule": rule, "summary": summary})
    result["model_alerts_in_attacks"] = sum(any(_overlaps(a, t) for a in attacks) for t in day["model_alerts"])
    span = int((day["last"] - day["first"]).total_seconds())
    covered = sum(any(_overlaps(a, day["first"] + timedelta(seconds=s)) for a in attacks) for s in range(0, span, 10))
    result["attack_time_share"] = round(covered / max(span // 10, 1), 3)
    return result


def run(folder: Path) -> None:
    with ProcessPoolExecutor(max_workers=4) as pool:
        rows = [r for part in pool.map(metric_rows, [folder / f"{n}.gz" for n in TRAINING]) for r in part]
        print(f"Training on {len(rows):,} attack-free seconds")
        model = train_model(rows, version="darpa1999", source="live")
        jobs = {n: pool.submit(replay, folder / f"{n}.gz", model) for n in TESTING}
        days = {n: score(job.result(), read_labels(folder / LABELS, *TESTING[n][1:])) for n, job in jobs.items()}
    report("Tuning days", {n: d for n, d in days.items() if n not in HELD_OUT})
    report("Held-out days", {n: d for n, d in days.items() if n in HELD_OUT})
    (folder / "results.json").write_text(json.dumps(days, indent=1), encoding="utf-8")


def report(title: str, days: dict[str, dict]) -> None:
    print(f"\n=== {title} ===")
    attacks = [a for d in days.values() for a in d["attacks"]]
    hours = sum(d["hours"] for d in days.values())
    print(f"{sum(d['packets'] for d in days.values()):,} packets in {hours:.0f} hours")
    print(f"{len(attacks)} labelled attacks, {sum(a['visible'] for a in attacks)} of them visible in this traffic\n")
    print("Visible attacks       total  rules  rules or model")
    by_name: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for a in attacks:
        if a["visible"]:
            by_name[a["category"], a["name"]].append(a)
    for (category, name), group in sorted(by_name.items()):
        found = sum(bool(a["rules"]) for a in group)
        either = sum(bool(a["rules"]) or a["model"] for a in group)
        print(f"{category:6}{name[:30]:31}{len(group):3}{found:6}{either:6}")
    false = Counter(f["rule"] for d in days.values() for f in d["false_alarms"])
    print(f"\nFalse alarms from rules: {sum(false.values())} ({sum(false.values()) / hours:.2f} per hour) {dict(false)}")
    total = sum(d["model_alerts"] for d in days.values())
    inside = sum(d["model_alerts_in_attacks"] for d in days.values())
    chance = sum(d["model_alerts"] * d["attack_time_share"] for d in days.values())
    print(f"Model alerts: {total}, of which {inside} fall into an attack. By chance it would be {chance:.0f}.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("download", "run"))
    parser.add_argument("folder", type=Path)
    options = parser.parse_args()
    {"download": download, "run": run}[options.action](options.folder)
