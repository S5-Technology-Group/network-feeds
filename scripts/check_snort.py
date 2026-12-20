#!/usr/bin/env python3
"""Checks the Snort rules files: snort/staging.rules and snort/customers.rules.

Run as `python3 -I scripts/check_snort.py`. Prints one line per failure (file, line number,
reason codes) and exits non-zero if there is any.

Rules:
  - both files must exist;
  - every non-comment, non-blank line is one rule that passes snort_check.check_rule for the
    CVE named in its own msg (msg:"S5 interim CVE-YYYY-NNNNN ...");
  - a sid may appear only once across both files;
  - a CVE may have only one rule in a file;
  - snort/customers.rules must hold no rules in this version;
  - snort/staging.rules must hold the standing rule (CVE-0000-00002): a gateway does not apply a feed
    with no rules, so without it the last rule removed would stay active (measured 19-20 Dec 2026).
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import snort_check as sc  # noqa: E402

ROOT = os.path.dirname(HERE)
FILES = ("snort/staging.rules", "snort/customers.rules")
NO_RULES_ALLOWED = ("snort/customers.rules",)
STANDING_FILE, STANDING_CVE = "snort/staging.rules", "CVE-0000-00002"
MSG_CVE_RE = re.compile(r"^S5 interim (CVE-\d{4}-\d{1,7}) ")


def rule_lines(text):
    """(line number, text) of every line that is not blank or a comment."""
    for n, line in enumerate(text.split("\n"), 1):
        s = line.strip()
        if s and not s.startswith("#"):
            yield n, s


def _msg_and_sid(line):
    opts = sc.parse_rule(line)["options"]
    msgs = [v for k, v in opts if k == "msg"]
    sids = [(v or "").strip() for k, v in opts if k == "sid"]
    msg = msgs[0][1:-1] if len(msgs) == 1 and msgs[0] and len(msgs[0]) >= 2 and msgs[0][0] == '"' else None
    return msg, (sids[0] if len(sids) == 1 else None)


def check_files(root=ROOT, files=FILES):
    """A list of failure lines (empty = all good)."""
    failures = []
    sid_seen = {}
    for rel in files:
        path = os.path.join(root, rel)
        try:
            with open(path, encoding="utf-8") as f:
                text = f.read()
        except OSError as e:
            failures.append("%s: missing or unreadable (%s)" % (rel, e.strerror or e))
            continue
        except UnicodeDecodeError:
            failures.append("%s: not_utf8" % rel)
            continue
        if text.startswith("\ufeff"):
            failures.append("%s:1: bom_present" % rel)
            text = text[1:]
        cve_seen = {}
        for n, line in rule_lines(text):
            try:
                msg, sid = _msg_and_sid(line)
            except sc.RuleError as e:
                failures.append("%s:%d: %s" % (rel, n, e.code))
                continue
            if sid is not None:
                if sid in sid_seen:
                    pf, pn = sid_seen[sid]
                    failures.append("%s:%d: duplicate_sid %s (first in %s line %d)" % (rel, n, sid, pf, pn))
                else:
                    sid_seen[sid] = (rel, n)
            if rel in NO_RULES_ALLOWED:
                failures.append("%s:%d: rules_not_allowed_here" % (rel, n))
                continue
            m = MSG_CVE_RE.match(msg or "")
            if not m:
                failures.append("%s:%d: msg_has_no_cve" % (rel, n))
                continue
            cve = m.group(1)
            codes = sc.check_rule(line, cve)
            if codes:
                failures.append("%s:%d: %s" % (rel, n, ",".join(codes)))
            if cve in cve_seen:
                failures.append("%s:%d: duplicate_cve %s (first on line %d)" % (rel, n, cve, cve_seen[cve]))
            else:
                cve_seen[cve] = n
        if rel == STANDING_FILE and STANDING_CVE not in cve_seen:
            failures.append("%s: standing_rule_missing (%s must stay in this file)" % (rel, STANDING_CVE))
    return failures


def main(argv=None):
    root = (argv if argv is not None else sys.argv[1:]) or [ROOT]
    failures = check_files(root[0])
    for f in failures:
        print("FAIL " + f)
    if failures:
        print("%d failure(s)" % len(failures))
        return 1
    print("snort rules files OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
