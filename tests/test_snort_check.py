import os
import sys
import tempfile
import unittest
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
import snort_check as sc  # noqa: E402
import check_snort as cs  # noqa: E402

CVE = "CVE-2026-142748"


def rule(cve=CVE, header="alert tcp any any -> any 80", extra="", sid=None):
    return ('%s (msg:"S5 interim %s Example"; flow:to_server,established; content:"/App_Web_"; http_uri; '
            'nocase; %sreference:cve,%s; sid:%d; rev:1;)'
            % (header, cve, extra, cve[4:], sid if sid is not None else sc.sid_for(cve)))


class CheckerCopy(unittest.TestCase):
    def test_sid(self):
        self.assertEqual(sc.sid_for(CVE), 9100000 + zlib.crc32(CVE.encode()) % 100000)

    def test_valid_rule_passes(self):
        self.assertEqual(sc.check_rule(rule(), CVE), [])

    def test_destination_any_refused(self):
        self.assertIn("dest_port_any", sc.check_rule(rule(header="alert tcp any any -> any any"), CVE))

    def test_unknown_keyword_refused(self):
        self.assertIn("keyword_unsupported", sc.check_rule(rule(extra="byte_test:1,>,1,0; "), CVE))

    def test_wrong_sid_refused(self):
        self.assertIn("sid_wrong", sc.check_rule(rule(sid=1), CVE))

    def test_no_content_refused(self):
        text = rule().replace('content:"/App_Web_"; http_uri; nocase; ', "")
        self.assertIn("no_content", sc.check_rule(text, CVE))


with open(os.path.join(cs.ROOT, "snort", "staging.rules"), encoding="utf-8") as _f:
    STANDING = next(line for _, line in cs.rule_lines(_f.read()) if cs.STANDING_CVE in line)


class CheckSnortFiles(unittest.TestCase):
    """Every staging file below ends with the standing rule; tests/test_check_snort.py covers its absence."""

    def tree(self, staging="", customers="# Nothing writes here yet.\n"):
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        os.mkdir(os.path.join(d, "snort"))
        if staging is not None:
            with open(os.path.join(d, "snort", "staging.rules"), "w") as f:
                f.write(staging.rstrip("\n") + "\n" + STANDING + "\n")
        if customers is not None:
            with open(os.path.join(d, "snort", "customers.rules"), "w") as f:
                f.write(customers)
        return d

    def test_header_and_standing_rule_pass(self):
        self.assertEqual(cs.check_files(self.tree("# header\n\n")), [])

    def test_valid_rule_passes(self):
        self.assertEqual(cs.check_files(self.tree("# header\n" + rule() + "\n")), [])

    def test_repository_files_pass(self):
        self.assertEqual(cs.check_files(), [])

    def test_dest_any_fails_with_line_and_code(self):
        f = cs.check_files(self.tree("# h\n" + rule(header="alert tcp any any -> any any") + "\n"))
        self.assertEqual(f, ["snort/staging.rules:2: dest_port_any"])

    def test_msg_without_cve_fails(self):
        text = rule().replace("S5 interim " + CVE, "something else")
        self.assertEqual(cs.check_files(self.tree(text)), ["snort/staging.rules:1: msg_has_no_cve"])

    def test_two_rules_same_cve_fail(self):
        other = rule().replace("rev:1", "rev:2")
        f = cs.check_files(self.tree(rule() + "\n" + other + "\n"))
        self.assertTrue(any("duplicate_cve" in x for x in f))

    def test_duplicate_sid_across_files_fails(self):
        # the same rule in staging and customers: customers is refused, and the sid is also reported
        d = self.tree(rule() + "\n", rule(cve="CVE-2026-1111", sid=sc.sid_for(CVE)) + "\n")
        f = cs.check_files(d)
        self.assertTrue(any(x.startswith("snort/customers.rules:1: duplicate_sid") for x in f), f)
        self.assertTrue(any("rules_not_allowed_here" in x for x in f), f)

    def test_not_utf8_reported_without_traceback(self):
        d = self.tree("")
        with open(os.path.join(d, "snort", "staging.rules"), "wb") as f:
            f.write(b"# caf\xe9\n")
        self.assertEqual(cs.check_files(d), ["snort/staging.rules: not_utf8"])

    def test_bom_is_a_failure(self):
        d = self.tree("\ufeff# header\n")
        self.assertEqual(cs.check_files(d), ["snort/staging.rules:1: bom_present"])

    def test_customers_must_hold_no_rules(self):
        f = cs.check_files(self.tree("", rule() + "\n"))
        self.assertEqual(f, ["snort/customers.rules:1: rules_not_allowed_here"])

    def test_missing_file_fails(self):
        self.assertTrue(cs.check_files(self.tree(None))[0].startswith("snort/staging.rules: missing"))
        self.assertTrue(cs.check_files(self.tree("", None))[0].startswith("snort/customers.rules: missing"))

    def test_comment_and_blank_lines_ignored_unparsable_line_fails(self):
        f = cs.check_files(self.tree("# c\n\n   # indented comment\nnot a rule\n"))
        self.assertEqual(len(f), 1)
        self.assertIn("snort/staging.rules:4:", f[0])

    def test_main_exit_status(self):
        self.assertEqual(cs.main([self.tree(rule() + "\n")]), 0)
        self.assertEqual(cs.main([self.tree(rule(header="alert tcp any any -> any any") + "\n")]), 1)


if __name__ == "__main__":
    unittest.main()
