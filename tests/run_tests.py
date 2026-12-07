"""Run every Sigma rule in rules/ against a Cowrie JSON log.

The rules are compiled to SQL with the official pySigma SQLite backend (including the
correlation rules), the log is loaded into an in-memory SQLite table, and each query is
executed. No SIEM needed.

  python tests/run_tests.py                       # sample data, checks expected results
  python tests/run_tests.py path/to/cowrie.json   # your real log, prints what fired
  python tests/run_tests.py path/to/cowrie.json --all   # list every match, not just 10

Requires Python 3.11+ and: pip install -r requirements.txt
"""
import json
import sqlite3
import sys
from pathlib import Path

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules"
SAMPLE = ROOT / "tests" / "sample_cowrie.json"
EXPECTED = ROOT / "tests" / "expected.json"


def load_log(path):
    rows, cols = [], set()
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            ev = {k: json.dumps(v) if isinstance(v, (dict, list)) else v for k, v in ev.items()}
            cols.update(ev)
            rows.append(ev)
    cols = sorted(cols)
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE logs (" + ", ".join(f'"{c}"' for c in cols) + ")")
    db.executemany(
        "INSERT INTO logs VALUES (" + ", ".join("?" for _ in cols) + ")",
        [[r.get(c) for c in cols] for r in rows],
    )
    # Columns a rule references but that never appear in this log must still exist
    for c in ("eventid", "src_ip", "session", "username", "password", "input", "timestamp"):
        if c not in cols:
            db.execute(f'ALTER TABLE logs ADD COLUMN "{c}"')
    return db, len(rows)


def run(db, backend, rule_files):
    results = {}
    for f in rule_files:
        collection = SigmaCollection.from_yaml(f.read_text(encoding="utf-8"))
        backend.convert(collection)  # compiles base rules first, so correlations resolve
        for rule in collection:
            if not rule._output:  # base rule that only feeds a correlation
                continue
            queries = rule.get_conversion_result()
            hits = set()
            alerts = 0
            for q in queries:
                cur = db.execute(q)
                names = [d[0] for d in cur.description]
                for row in cur:
                    alerts += 1
                    rec = dict(zip(names, row))
                    if "group_keys" in rec:
                        hits.add(",".join(str(v) for v in json.loads(rec["group_keys"]).values()))
                    else:
                        hits.add(str(rec.get("src_ip")))
            results[str(rule.id)] = {"title": rule.title, "file": f.name,
                                     "alerts": alerts, "hits": sorted(hits)}
    return results


def main():
    args = [a for a in sys.argv[1:] if a != "--all"]
    show = None if "--all" in sys.argv else 10
    log = Path(args[0]) if args else SAMPLE
    db, n = load_log(log)
    print(f"Loaded {n} events from {log}\n")
    results = run(db, sqliteBackend(), sorted(RULES.rglob("*.yml")))

    checking = log.resolve() == SAMPLE.resolve()
    expected = json.loads(EXPECTED.read_text()) if checking else {}
    failed = 0
    for rid, r in results.items():
        status = ""
        if checking:
            exp = sorted(expected.get(rid, []))
            ok = exp == r["hits"]
            failed += not ok
            status = "PASS " if ok else "FAIL "
        print(f"{status}{r['title']}")
        print(f"      alerts: {r['alerts']}   matched (src_ip or group): {len(r['hits'])}")
        for h in r["hits"][:show]:
            print(f"        - {h}")
        if show and len(r["hits"]) > show:
            print(f"        ... and {len(r['hits']) - show} more")
        if checking and status == "FAIL ":
            print(f"      expected: {sorted(expected.get(rid, []))}")
        print()
    if checking:
        print(f"{len(results) - failed}/{len(results)} rules behaved as expected")
        sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
