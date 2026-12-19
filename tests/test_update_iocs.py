import ipaddress
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
import update_iocs as u  # noqa: E402


def nb(*entries):
    n = u.NeverBlock()
    for e in entries:
        n.add(e, "test:" + e)
    return n


class NamedFileTest(unittest.TestCase):
    def blocks(self, text):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "manual_iocs.txt")
            with open(p, "w") as f:
                f.write(text)
            return u.read_manual_blocks(p)

    def test_blocks_are_labelled_by_their_cve_header(self):
        b = self.blocks("203.0.113.9  # before any block\n### CVE-2026-142748 ###\n198.51.100.7\nbad.example\n"
                        "*.nope.example\n### notes ###\n198.51.100.8\n### CVE-2026-18577 ###\n192.0.2.0/30\n")
        self.assertEqual(b, [("manual", "203.0.113.9"), ("CVE-2026-142748", "198.51.100.7"),
                             ("CVE-2026-142748", "bad.example"), ("manual", "198.51.100.8"),
                             ("CVE-2026-18577", "192.0.2.0/30")])

    def test_lines_name_the_cve_and_carry_no_source_ranges(self):
        lines, skipped = u.named_lines(
            ["evil.example", "Bad.Example"],
            [("CVE-2026-142748", "198.51.100.7"), ("CVE-2026-142748", "bad.example"),
             ("CVE-2026-142748", "2001:db8::1"), ("CVE-2026-18577", "192.0.2.0/30"), ("manual", "203.0.113.9")])
        self.assertEqual(lines[0], u.CHECKPOINT_HEADER)
        self.assertEqual(lines[1:], [
            "CVE_2026_142748_1,198.51.100.7,IP,high,high,AB,CVE-2026-142748",
            "CVE_2026_142748_2,bad.example,Domain,high,high,AB,CVE-2026-142748",
            "CVE_2026_18577_1,192.0.2.0-192.0.2.3,IP Range,high,high,AB,CVE-2026-18577",
            "manual_1,203.0.113.9,IP,high,high,AB,manual",
            "s5d1,evil.example,Domain,high,high,AB,S5"])      # bad.example is not written twice
        self.assertEqual(skipped, 1)
        names = [l.split(",")[0] for l in lines[1:]]
        self.assertEqual(len(names), len(set(names)))
        self.assertTrue(all(len(l.split(",")) == 7 for l in lines[1:]))

    def test_repository_manual_file_gives_labelled_lines(self):
        lines, _ = u.named_lines([], u.read_manual_blocks())
        self.assertTrue(any(l.startswith("CVE_2026_142748_") for l in lines))


class CheckPointFormatTest(unittest.TestCase):
    def test_lines_by_kind_and_ipv6_left_out(self):
        lines, skipped = u.checkpoint_lines(["192.0.2.7", "198.51.100.0/24", "2001:db8::/32"], ["Bad.Example.net"])
        self.assertEqual(lines[0], "#UNIQ-NAME,VALUE,TYPE,CONFIDENCE,SEVERITY,PRODUCT,COMMENT")
        self.assertEqual(lines[1], "s5t1,192.0.2.7,IP,high,high,AB,S5")
        self.assertEqual(lines[2], "s5t2,198.51.100.0-198.51.100.255,IP Range,high,high,AB,S5")
        self.assertEqual(lines[3], "s5t3,bad.example.net,Domain,high,high,AB,S5")
        self.assertEqual((len(lines), skipped), (4, 1))

    def test_names_are_unique_and_every_line_has_seven_fields(self):
        ips = ["192.0.2.%d" % i for i in range(1, 200)] + ["192.0.2.0/24", "192.0.2.0/25"]
        lines, _ = u.checkpoint_lines(ips, ["a.example", "b.example"])
        names = [l.split(",")[0] for l in lines[1:]]
        self.assertEqual(len(names), len(set(names)))
        self.assertTrue(all(len(l.split(",")) == 7 for l in lines))


class NetSetTest(unittest.TestCase):
    def test_overlap_and_label(self):
        s = u.NetSet([("10.0.0.0/8", "a"), ("192.0.2.0/24", "b"), ("2001:db8::/32", "c")])
        self.assertTrue(s.overlaps(ipaddress.ip_network("10.1.2.3/32")))
        self.assertTrue(s.overlaps(ipaddress.ip_network("192.0.0.0/16")))     # a wider range that contains one
        self.assertFalse(s.overlaps(ipaddress.ip_network("192.0.3.0/24")))
        self.assertTrue(s.overlaps(ipaddress.ip_network("2001:db8::1/128")))
        self.assertFalse(s.overlaps(ipaddress.ip_network("2001:db9::1/128")))
        self.assertEqual(s.label_for(ipaddress.ip_network("192.0.2.7/32")), "b")

    def test_adjacent_ranges_merge(self):
        s = u.NetSet([("192.0.2.0/25", "a"), ("192.0.2.128/25", "b")])
        self.assertTrue(s.overlaps(ipaddress.ip_network("192.0.2.200/32")))
        self.assertFalse(s.overlaps(ipaddress.ip_network("192.0.1.255/32")))


class NeverBlockTest(unittest.TestCase):
    def test_names(self):
        n = nb("githubusercontent.com", "outlook.office365.com")
        self.assertIsNotNone(n.domain_label("raw.githubusercontent.com"))   # under a protected name
        self.assertIsNotNone(n.domain_label("githubusercontent.com"))       # the name itself
        self.assertIsNotNone(n.domain_label("office365.com"))               # a parent of a protected name
        self.assertIsNone(n.domain_label("evilgithubusercontent.com"))      # not a label boundary
        self.assertIsNone(n.domain_label("example.org"))

    def test_bad_entry_is_an_error(self):
        with self.assertRaises(u.ConfigError):
            nb("not a name")

    def test_repository_file_loads_and_protects_the_feed_host(self):
        n = u.load_never_block_file()
        self.assertIsNotNone(n.domain_label("raw.githubusercontent.com"))
        self.assertIsNotNone(n.net_label(ipaddress.ip_network("8.8.8.8/32")))
        self.assertIsNotNone(n.net_label(ipaddress.ip_network("8.8.0.0/16")))


class JudgeTest(unittest.TestCase):
    def test_refusals(self):
        n = nb("8.8.8.8", "github.com")
        ips, domains, refused = u.judge(
            ["203.0.114.5", "8.8.8.8", "8.8.0.0/16", "11.0.0.0/8", "10.1.1.1", "bad.example.net",
             "raw.github.com", "203.0.114.5", "not an entry"],
            n, {4: 16, 6: 32})
        self.assertEqual(ips, ["203.0.114.5"])
        self.assertEqual(domains, ["bad.example.net"])
        self.assertEqual([e for e, _ in refused["never_block"]], ["8.8.8.8", "8.8.0.0/16", "raw.github.com"])
        self.assertEqual([e for e, _ in refused["too_wide"]], ["11.0.0.0/8"])
        self.assertEqual([e for e, _ in refused["non_routable"]], ["10.1.1.1"])

    def test_per_source_width(self):
        n = nb("8.8.8.8", "github.com")
        ips, _, refused = u.judge(["45.64.0.0/12"], n, {4: 12, 6: 32})
        self.assertEqual(ips, ["45.64.0.0/12"])
        ips, _, refused = u.judge(["45.64.0.0/12"], n, u.DEFAULT_MIN_PREFIX)
        self.assertEqual(ips, [])
        self.assertEqual(len(refused["too_wide"]), 1)

    def test_manual_width(self):
        n = nb("8.8.8.8", "github.com")
        ips, _, refused = u.judge(["203.0.114.0/24", "203.0.0.0/20"], n, u.MANUAL_MIN_PREFIX,
                                  skip_non_routable=False)
        self.assertEqual(ips, ["203.0.114.0/24"])
        self.assertEqual(len(refused["too_wide"]), 1)


class CountTest(unittest.TestCase):
    def test_floor_and_ceiling(self):
        self.assertIsNone(u.count_verdict(900, 1000))
        self.assertIsNone(u.count_verdict(800, 1000))
        self.assertIn("fell", u.count_verdict(799, 1000))
        self.assertIn("rose", u.count_verdict(3001, 1000))
        self.assertIsNone(u.count_verdict(10, 1000, accept=True))
        self.assertIsNone(u.count_verdict(10, None))       # nothing published yet

    def test_count_entries(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("# header\n#\n1.2.3.4\n\nbad.example.net\n")
        try:
            self.assertEqual(u.count_entries(f.name), 2)
        finally:
            os.unlink(f.name)
        self.assertIsNone(u.count_entries("/nonexistent/global.txt"))


class ParsersTest(unittest.TestCase):
    def test_text(self):
        text = "# c\n; c\n1.2.3.4\n5.6.0.0/16 ; SBL1\n9.9.9.1#4#2#x\nhttp://bad.example.net/x.exe\n[2001:db8::5]\n"
        self.assertEqual(u.tokens_from_text(text),
                         ["1.2.3.4", "5.6.0.0/16", "9.9.9.1", "bad.example.net", "2001:db8::5"])

    def test_threatfox(self):
        payload = {"query_status": "ok", "data": [
            {"ioc": "198.51.100.7:443", "ioc_type": "ip:port", "confidence_level": 100, "is_compromised": False},
            {"ioc": "198.51.100.8:80", "ioc_type": "ip:port", "confidence_level": 50, "is_compromised": False},
            {"ioc": "198.51.100.9:80", "ioc_type": "ip:port", "confidence_level": 100, "is_compromised": True},
            {"ioc": "c2.example.net", "ioc_type": "domain", "confidence_level": 75, "is_compromised": False},
            {"ioc": "abcd", "ioc_type": "sha256_hash", "confidence_level": 100},
            {"ioc": "http://x.example.net/a", "ioc_type": "url", "confidence_level": 100},
        ]}
        self.assertEqual(u.tokens_from_threatfox(payload, 75), ["198.51.100.7", "c2.example.net"])

    def test_threatfox_refusal_is_a_failure(self):
        with self.assertRaises(u.SourceError):
            u.tokens_from_threatfox({"query_status": "illegal_days", "data": "Invalid"}, 75)

    def test_urlhaus_skips_shared_hosts(self):
        payload = {"query_status": "ok", "urls": [
            {"url_status": "online", "host": "raw.githubusercontent.com", "blacklists": {"spamhaus_dbl": "not listed"}},
            {"url_status": "online", "host": "www.dropbox.com", "blacklists": {"spamhaus_dbl": "abused_legit_malware"}},
            {"url_status": "online", "host": "198.51.100.20", "blacklists": {"spamhaus_dbl": "not listed"}},
            {"url_status": "offline", "host": "198.51.100.21", "blacklists": {}},
            {"url_status": "online", "host": "evil.example.net", "blacklists": {"spamhaus_dbl": "malware_domain"}},
        ]}
        self.assertEqual(u.tokens_from_urlhaus(payload), ["198.51.100.20", "evil.example.net"])

    def test_m365_and_github(self):
        pairs = u.never_block_from_m365([{"serviceArea": "Exchange", "ips": ["40.92.0.0/15"],
                                          "urls": ["outlook.office365.com", "*.protection.outlook.com",
                                                   "*-files.sharepoint.com", "autodiscover.*.onmicrosoft.com"]}])
        self.assertEqual([e for e, _ in pairs],
                         ["40.92.0.0/15", "outlook.office365.com", "protection.outlook.com", "sharepoint.com"])
        pairs = u.never_block_from_github({"web": ["192.30.252.0/22"], "actions": ["4.0.0.0/8"], "api": ["2a0a:a440::/29"]})
        self.assertEqual([e for e, _ in pairs], ["192.30.252.0/22", "2a0a:a440::/29"])


class RepositoryFilesTest(unittest.TestCase):
    def test_sources_are_valid_and_https(self):
        cfg = u.load_sources()
        for section in ("ip_sources", "domain_sources"):
            for src in cfg.get(section) or []:
                if src["type"] == "text":
                    self.assertTrue(src["url"].startswith("https://"), src["name"])

    def test_check_passes_on_the_repository(self):
        self.assertEqual(u.check(), 0)


if __name__ == "__main__":
    unittest.main()
