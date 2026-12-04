#!/usr/bin/env python3
"""Прогон Sigma-подобных правил по JSON-логам Cowrie.

Поддержано: selection-блоки (поле, |contains, |startswith, |endswith, |re, списки = ИЛИ),
condition с and/or/not, и блок correlation (event_count, success_after_failures).
Использование: python detect.py [--logs docs/logs/cowrie.json] [--rules sigma] [--json]
"""
import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import yaml


def load_events(path):
    events = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            events.append(json.loads(line))
    return events


def ts(e):
    return datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00")).timestamp()


def _match_value(op, actual, expected):
    if actual is None:
        return False
    actual = str(actual)
    if op == "contains":
        return expected in actual
    if op == "startswith":
        return actual.startswith(expected)
    if op == "endswith":
        return actual.endswith(expected)
    if op == "re":
        return re.search(expected, actual) is not None
    return actual == str(expected)


def match_selection(sel, event):
    for key, expected in sel.items():
        field, _, op = key.partition("|")
        values = expected if isinstance(expected, list) else [expected]
        if not any(_match_value(op, event.get(field), v) for v in values):
            return False
    return True


def eval_condition(cond, results):
    tokens = re.findall(r"\(|\)|[A-Za-z0-9_]+", cond)
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def take():
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def p_or():
        v = p_and()
        while peek() == "or":
            take()
            r = p_and()
            v = v or r
        return v

    def p_and():
        v = p_not()
        while peek() == "and":
            take()
            r = p_not()
            v = v and r
        return v

    def p_not():
        if peek() == "not":
            take()
            return not p_not()
        if peek() == "(":
            take()
            v = p_or()
            take()
            return v
        return results[take()]

    return p_or()


def rule_matches(rule, event):
    det = rule["detection"]
    results = {k: match_selection(v, event) for k, v in det.items() if k != "condition"}
    return eval_condition(det["condition"], results)


def attack_tags(rule):
    return [t.split(".", 1)[1].upper() for t in rule.get("tags", []) if t.startswith("attack.t")]


def run_rule(rule, events):
    alerts = []
    matched = [e for e in events if rule_matches(rule, e)]
    corr = rule.get("correlation")
    base = {"rule": rule["title"], "id": rule["id"], "level": rule["level"], "attack": attack_tags(rule)}
    if not corr:
        for e in matched:
            alerts.append({**base, "time": e["timestamp"], "src_ip": e.get("src_ip"), "session": e.get("session"),
                           "detail": e.get("input") or e.get("destfile") or e.get("message")})
        return alerts
    gb = corr["group_by"]
    if corr["type"] == "event_count":
        groups = defaultdict(list)
        for e in sorted(matched, key=ts):
            groups[e.get(gb)].append(e)
        for key, evs in groups.items():
            i = 0
            for j in range(len(evs)):
                while ts(evs[j]) - ts(evs[i]) > corr["timespan"]:
                    i += 1
                if j - i + 1 >= corr["gte"]:
                    alerts.append({**base, "time": evs[j]["timestamp"], "src_ip": key,
                                   "detail": f"{j - i + 1} событий за {corr['timespan']} с"})
                    break
    elif corr["type"] == "success_after_failures":
        fails = defaultdict(list)
        for e in sorted(events, key=ts):
            if e["eventid"] == "cowrie.login.failed":
                fails[e.get(gb)].append(ts(e))
        for e in sorted(matched, key=ts):
            n = sum(1 for t in fails[e.get(gb)] if 0 <= ts(e) - t <= corr["timespan"])
            if n >= corr["failures_gte"]:
                alerts.append({**base, "time": e["timestamp"], "src_ip": e.get(gb), "session": e.get("session"),
                               "detail": f"вход {e.get('username')} после {n} неудач"})
    return alerts


def load_rules(rules_dir):
    return [yaml.safe_load(p.read_text(encoding="utf-8")) for p in sorted(Path(rules_dir).glob("*.yml"))]


def analyze(logs, rules_dir):
    events = load_events(logs)
    alerts = []
    for r in load_rules(rules_dir):
        alerts += run_rule(r, events)
    return events, alerts


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--logs", default="docs/logs/cowrie.json")
    ap.add_argument("--rules", default="sigma")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    events, alerts = analyze(a.logs, a.rules)
    if a.json:
        print(json.dumps(alerts, ensure_ascii=False, indent=2))
        return 0
    from collections import Counter
    print(f"События: {len(events)}  Сессии: {len({e['session'] for e in events})}  Алертов: {len(alerts)}")
    print("\nСобытия по типам:")
    for k, v in Counter(e["eventid"] for e in events).most_common():
        print(f"  {v:5d}  {k}")
    print("\nАлерты по правилам:")
    by = Counter((x["rule"], x["level"], ",".join(x["attack"])) for x in alerts)
    for (rule, lvl, att), n in sorted(by.items(), key=lambda kv: kv[0][0]):
        print(f"  {n:4d}  [{lvl:8}] {att:28} {rule}")
    print("\nАлерты:")
    for x in sorted(alerts, key=lambda x: x["time"]):
        print(f"  {x['time']}  [{x['level']}] {x['rule']} :: {x['detail']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
