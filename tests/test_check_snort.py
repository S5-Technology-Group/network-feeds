"""scripts/check_snort.py: the standing rule must stay in snort/staging.rules."""
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import check_snort as cs  # noqa: E402

with open(os.path.join(ROOT, "snort", "staging.rules"), encoding="utf-8") as _f:
    STAGING = _f.read()


def failures(staging, customers="# none\n"):
    with tempfile.TemporaryDirectory() as d:
        os.mkdir(os.path.join(d, "snort"))
        for name, text in (("staging", staging), ("customers", customers)):
            with open(os.path.join(d, "snort", name + ".rules"), "w", encoding="utf-8") as f:
                f.write(text)
        return cs.check_files(d)


class StandingRule(unittest.TestCase):
    def test_the_repository_file_passes(self):
        self.assertEqual(failures(STAGING), [])

    def test_an_empty_file_is_refused(self):
        self.assertIn("standing_rule_missing", "".join(failures("# comments only\n")))

    def test_commenting_the_rule_out_is_refused(self):
        text = STAGING.replace("\nalert ", "\n# alert ")
        self.assertIn("standing_rule_missing", "".join(failures(text)))

    def test_another_rule_does_not_stand_in_for_it(self):
        line = next(s for _, s in cs.rule_lines(STAGING) if cs.STANDING_CVE in s)
        other = "CVE-0000-00001"
        line = line.replace(cs.STANDING_CVE, other).replace("0000-00002", "0000-00001")
        line = line.replace("sid:%d" % cs.sc.sid_for(cs.STANDING_CVE), "sid:%d" % cs.sc.sid_for(other))
        got = failures(line + "\n")
        self.assertEqual(len(got), 1, got)
        self.assertIn("standing_rule_missing", got[0])


if __name__ == "__main__":
    unittest.main()
