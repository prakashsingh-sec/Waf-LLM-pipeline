"""One-off cleanup: rule 9900002 was incorrectly marked 'accepted' because
regression.py didn't check whether the staged-candidate reload actually
succeeded before treating the candidate as tested. Its PCRE pattern is
malformed (compiles fine under Python's re, but Apache's real PCRE engine
rejects it), so it's been sitting in REQUEST-901-LLM-CUSTOM-RULES.conf
breaking every reload from here on. This corrects the DB and rewrites the
accepted-rules file to drop it, then clears the staging file.

STOP the running orchestrator (Ctrl+C) before running this -- writing to
the same pipeline.db from two processes at once can corrupt it.

Run with: python fix_broken_rule.py --config config.yaml
"""

import argparse
import sqlite3

import yaml

import db
import deploy

ap = argparse.ArgumentParser()
ap.add_argument("--config", default="config.yaml")
args = ap.parse_args()

cfg = yaml.safe_load(open(args.config))
conn = db.connect(cfg["pipeline"]["db_path"])

conn.execute("UPDATE rules SET status = 'rejected' WHERE rule_id = 9900002")
conn.commit()
print("rule 9900002 marked rejected in DB")

path = deploy.sync_accepted_rules_file(conn, cfg)
print(f"rewrote {path} (9900002 dropped)")

deploy.clear_staging_file(cfg)
print("cleared staging file")

ok = deploy.reload_waf(cfg)
print("reload succeeded" if ok else "reload STILL failing -- see [deploy] error above")
