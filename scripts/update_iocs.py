#!/usr/bin/env python3
"""
Fetch IOC feeds, normalize, dedupe, apply the guards and write a combined
IP + domain blocklist to global.txt (and its build record, stats.json) at the
repo root.

Guards (every gateway that uses this feed drops traffic on what is written
here, so nothing is published unless all of these hold):

  * A source that cannot be fetched, or yields no valid entry, FAILS the run.
    Nothing is published; the last good file stays in place.
  * An entry inside the never-block list (never_block.txt, plus the Microsoft
    365 and GitHub ranges fetched at build time) is refused and counted.
  * A range wider than the limit is refused and counted (per-source override
    in sources.yml: min_prefix_v4 / min_prefix_v6).
  * The total is compared with the last published file. A fall below 80% or a
    rise above 300% FAILS the run unless IOC_ACCEPT_COUNT_CHANGE=1.

`--check` validates sources.yml, never_block.txt and manual_iocs.txt without
any network access (run on every pull request).
"""
import argparse
import bisect
import ipaddress
import json
import os
import re
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
SOURCES_FILE = ROOT / "sources.yml"
OUTPUT_FILE = ROOT / "global.txt"
STATS_FILE = ROOT / "stats.json"
# The same entries in Check Point IoC feed format, for gateways that cannot use a Network Feed
# object (Quantum Spark and locally managed SMB appliances take the feed as a Threat Prevention
# IoC feed). Format: sk132193.
CHECKPOINT_FILE = ROOT / "global-checkpoint.csv"
CHECKPOINT_HEADER = "#UNIQ-NAME,VALUE,TYPE,CONFIDENCE,SEVERITY,PRODUCT,COMMENT"
# Names and per-CVE indicators for gateways that enforce addresses through global.txt in access
# rules: no wide ranges, so it stays far under the gateway's indicator limit, and every line of a
# CVE block is named after its CVE so the log says what a hit relates to.
NAMED_FILE = ROOT / "named-checkpoint.csv"
BLOCK_HEADER_RE = re.compile(r"^###\s*(CVE-\d{4}-\d{4,7})\s*###\s*$")
MANUAL_FILE = ROOT / "manual_iocs.txt"
NEVER_BLOCK_FILE = ROOT / "never_block.txt"

USER_AGENT = "ioc-pipeline/1.0"
DOMAIN_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})+$")

# Widest range a source may publish unless sources.yml says otherwise.
DEFAULT_MIN_PREFIX = {4: 16, 6: 32}
# Widest range a person may add by hand.
MANUAL_MIN_PREFIX = {4: 24, 6: 48}
COUNT_FLOOR = 0.80      # new total / last published total
COUNT_CEILING = 3.00
SOURCE_TYPES = ("text", "threatfox_api", "urlhaus_api")
NEVER_BLOCK_TYPES = ("m365_endpoints", "github_meta")
# Which parts of https://api.github.com/meta are protected. "actions" is left
# out on purpose: it is thousands of shared cloud ranges.
GITHUB_META_KEYS = ("web", "api", "git", "pages", "hooks", "packages", "importer")

THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS_RECENT = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
M365_ENDPOINTS = "https://endpoints.office.com/endpoints/worldwide"
GITHUB_META = "https://api.github.com/meta"

# Non-routable / reserved IP ranges to exclude from output
# (RFC1918 private space, loopback, link-local, multicast, etc.)
NON_ROUTABLE_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),          # "this" network
    ipaddress.ip_network("10.0.0.0/8"),         # RFC1918 private
    ipaddress.ip_network("100.64.0.0/10"),      # CGNAT (RFC6598)
    ipaddress.ip_network("127.0.0.0/8"),        # loopback
    ipaddress.ip_network("169.254.0.0/16"),     # link-local
    ipaddress.ip_network("172.16.0.0/12"),      # RFC1918 private
    ipaddress.ip_network("192.0.0.0/24"),       # IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),       # TEST-NET-1 (documentation)
    ipaddress.ip_network("192.88.99.0/24"),     # 6to4 relay anycast
    ipaddress.ip_network("192.168.0.0/16"),     # RFC1918 private
    ipaddress.ip_network("198.18.0.0/15"),      # benchmarking
    ipaddress.ip_network("198.51.100.0/24"),    # TEST-NET-2 (documentation)
    ipaddress.ip_network("203.0.113.0/24"),     # TEST-NET-3 (documentation)
    ipaddress.ip_network("224.0.0.0/4"),        # multicast
    ipaddress.ip_network("240.0.0.0/4"),        # reserved for future use
    ipaddress.ip_network("255.255.255.255/32"), # limited broadcast
    ipaddress.ip_network("::1/128"),            # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),           # IPv6 unique local
    ipaddress.ip_network("fe80::/10"),          # IPv6 link-local
]


class SourceError(Exception):
    """A source could not be read, or read as nothing."""


class ConfigError(Exception):
    """sources.yml, never_block.txt or manual_iocs.txt is not usable."""


# ---------------------------------------------------------------- networks
class NetSet:
    """A set of labelled networks with a fast "does this network overlap any
    of them" test (sorted, merged integer intervals per IP version)."""

    def __init__(self, labelled=()):
        self._items = {4: [], 6: []}       # (start, end, label), unmerged
        self._merged = {4: None, 6: None}  # ([starts], [ends])
        for net, label in labelled:
            self.add(net, label)

    def add(self, net, label=""):
        if not isinstance(net, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            net = ipaddress.ip_network(net, strict=False)
        self._items[net.version].append(
            (int(net.network_address), int(net.broadcast_address), label))
        self._merged[net.version] = None

    def __len__(self):
        return len(self._items[4]) + len(self._items[6])

    def _index(self, version):
        if self._merged[version] is None:
            starts, ends = [], []
            for s, e, _ in sorted(self._items[version]):
                if ends and s <= ends[-1] + 1:
                    ends[-1] = max(ends[-1], e)
                else:
                    starts.append(s)
                    ends.append(e)
            self._merged[version] = (starts, ends)
        return self._merged[version]

    def overlaps(self, net):
        starts, ends = self._index(net.version)
        s, e = int(net.network_address), int(net.broadcast_address)
        i = bisect.bisect_right(starts, e) - 1
        return i >= 0 and ends[i] >= s

    def label_for(self, net):
        s, e = int(net.network_address), int(net.broadcast_address)
        for a, b, label in self._items[net.version]:
            if a <= e and b >= s:
                return label
        return ""


NON_ROUTABLE = NetSet((n, "non-routable") for n in NON_ROUTABLE_NETWORKS)


def is_non_routable(value: str) -> bool:
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    return NON_ROUTABLE.overlaps(net)


def parse_net(value):
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def is_valid_ip_or_cidr(value: str) -> bool:
    return parse_net(value) is not None


def is_valid_domain(value: str) -> bool:
    return bool(DOMAIN_RE.match(value))


class NeverBlock:
    """Addresses and names that must never reach the feed."""

    def __init__(self):
        self.nets = NetSet()
        self.domains = {}     # suffix -> label

    def add(self, entry, label):
        entry = entry.strip().lower().rstrip(".")
        if entry.startswith("*."):
            entry = entry[2:]
        net = parse_net(entry)
        if net is not None:
            self.nets.add(net, label)
        elif is_valid_domain(entry):
            self.domains.setdefault(entry, label)
        else:
            raise ConfigError(f"never-block entry is neither an address nor a name: {entry!r}")

    def net_label(self, net):
        return self.nets.label_for(net) if self.nets.overlaps(net) else None

    def domain_label(self, domain):
        """Label when the name is a protected name, sits under one, or is a
        parent of one (blocking "example.com" would take "www.example.com")."""
        d = domain.lower().rstrip(".")
        parts = d.split(".")
        for i in range(len(parts) - 1):
            label = self.domains.get(".".join(parts[i:]))
            if label is not None:
                return label
        tail = "." + d
        for suffix, label in self.domains.items():
            if suffix.endswith(tail):
                return label
        return None


def load_never_block_file(path=NEVER_BLOCK_FILE):
    nb = NeverBlock()
    if not Path(path).exists():
        raise ConfigError(f"{Path(path).name} is missing")
    with open(path) as f:
        for raw in f:
            entry, _, comment = raw.partition("#")
            entry = entry.strip()
            if entry:
                nb.add(entry, comment.strip() or "never_block.txt")
    if not len(nb.nets) or not nb.domains:
        raise ConfigError(f"{Path(path).name} holds no addresses or no names")
    return nb


# ---------------------------------------------------------------- config
def load_sources(path=SOURCES_FILE):
    import yaml
    with open(path) as f:
        cfg = yaml.safe_load(f) or {}
    seen = set()
    for section in ("ip_sources", "domain_sources"):
        for src in cfg.get(section) or []:
            name = src.get("name")
            if not name or name in seen:
                raise ConfigError(f"{section}: a source needs a unique name (got {name!r})")
            seen.add(name)
            kind = src.setdefault("type", "text")
            if kind not in SOURCE_TYPES:
                raise ConfigError(f"{name}: unknown type {kind!r}")
            if kind == "text":
                url = str(src.get("url") or "")
                if not url.startswith("https://"):
                    raise ConfigError(f"{name}: url must be https (got {url!r})")
            for k in ("min_prefix_v4", "min_prefix_v6"):
                if k in src and not isinstance(src[k], int):
                    raise ConfigError(f"{name}: {k} must be a number")
    if not seen:
        raise ConfigError("sources.yml lists no source")
    for src in cfg.get("never_block_sources") or []:
        if src.get("type") not in NEVER_BLOCK_TYPES:
            raise ConfigError(f"never_block_sources: unknown type {src.get('type')!r}")
    return cfg


def read_manual_file(path=MANUAL_FILE):
    """manual_iocs.txt: one IP/CIDR or domain per line, '#' comments and blank
    lines ignored. Returns (ips, domains, unrecognized)."""
    ips, domains, unrecognized = [], [], []
    if not Path(path).exists():
        return ips, domains, unrecognized
    with open(path) as f:
        for raw_line in f:
            line = raw_line.split("#")[0].strip()
            if not line:
                continue
            if is_valid_ip_or_cidr(line):
                ips.append(line)
            elif is_valid_domain(line):
                domains.append(line)
            else:
                unrecognized.append(line)
    return ips, domains, unrecognized


def read_manual_blocks(path=MANUAL_FILE):
    """manual_iocs.txt as (label, entry) pairs in file order. A line `### CVE-YYYY-NNNNN ###` starts
    a block and labels every entry under it; entries above the first block are labelled "manual".
    Only valid addresses, ranges and names are returned."""
    out, label = [], "manual"
    if not Path(path).exists():
        return out
    with open(path) as f:
        for raw_line in f:
            m = BLOCK_HEADER_RE.match(raw_line.strip())
            if m:
                label = m.group(1)
                continue
            if raw_line.lstrip().startswith("###"):
                label = "manual"        # a block header that names no CVE ends the CVE block
                continue
            line = raw_line.split("#")[0].strip()
            if line and (is_valid_ip_or_cidr(line) or is_valid_domain(line)):
                out.append((label, line))
    return out


def load_manual_entries():
    """Kept for callers of the old name: (manual_ips, manual_domains)."""
    ips, domains, unrecognized = read_manual_file()
    for line in unrecognized:
        print(f"  ! skipping unrecognized manual entry: {line!r}", file=sys.stderr)
    return ips, domains


# ---------------------------------------------------------------- fetching
def http(url, *, method="GET", headers=None, json_body=None, timeout=60, tries=3):
    """One request with retries. Raises SourceError; the message never holds a
    header value."""
    import requests
    hdrs = {"User-Agent": USER_AGENT}
    hdrs.update(headers or {})
    last = "no attempt"
    for attempt in range(1, tries + 1):
        try:
            resp = requests.request(method, url, headers=hdrs, json=json_body, timeout=timeout)
            if resp.status_code == 200:
                return resp
            last = f"HTTP {resp.status_code}"
            if resp.status_code in (400, 401, 403, 404, 410):
                break                       # asking again will not change the answer
        except requests.RequestException as e:
            last = type(e).__name__
        if attempt < tries:
            time.sleep(5 * attempt)
    raise SourceError(f"{last} from {urlparse(url).hostname}")


def tokens_from_text(text):
    """Entries of a plain list: first field of every data line; a URL gives
    its host."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        # Strip brackets from bracketed IPv6 literals (e.g. "[2001:db8::1]"),
        # which some feeds use but ipaddress.ip_network() won't parse.
        line = line.replace("[", "").replace("]", "")
        # Some feeds delimit with '#' or commas; take the first field.
        fields = line.split("#")[0].split(",")[0].split()
        if not fields:
            continue
        token = fields[0].strip()
        if "://" in token:
            host = urlparse(token).hostname
            token = host if host else token
        out.append(token)
    return out


def tokens_from_threatfox(payload, min_confidence):
    """ThreatFox API get_iocs answer: addresses (port dropped) and names at or
    above the confidence level, leaving out hosts marked as compromised
    (somebody's legitimate machine)."""
    if payload.get("query_status") != "ok" or not isinstance(payload.get("data"), list):
        raise SourceError(f"ThreatFox answered {str(payload.get('query_status'))[:40]!r}")
    out = []
    for row in payload["data"]:
        if row.get("ioc_type") not in ("ip:port", "domain"):
            continue
        try:
            if int(row.get("confidence_level") or 0) < min_confidence:
                continue
        except (TypeError, ValueError):
            continue
        if row.get("is_compromised"):
            continue
        ioc = str(row.get("ioc") or "").strip()
        if row["ioc_type"] == "ip:port":
            ioc = ioc.rsplit(":", 1)[0].replace("[", "").replace("]", "")
        if ioc:
            out.append(ioc)
    return out


def tokens_from_urlhaus(payload):
    """URLhaus API recent-URLs answer. Most URLhaus entries sit on shared file
    hosts (code hosting, cloud storage), so a HOST is taken only when the URL
    is online and the host is either a bare address, or a name a domain
    blocklist lists as malicious itself (not as an abused legitimate site)."""
    if payload.get("query_status") != "ok" or not isinstance(payload.get("urls"), list):
        raise SourceError(f"URLhaus answered {str(payload.get('query_status'))[:40]!r}")
    out = []
    for row in payload["urls"]:
        if row.get("url_status") != "online":
            continue
        host = str(row.get("host") or "").strip().lower()
        if not host:
            continue
        if is_valid_ip_or_cidr(host):
            out.append(host)
            continue
        dbl = str((row.get("blacklists") or {}).get("spamhaus_dbl") or "").lower()
        if dbl and dbl != "not listed" and not dbl.startswith("abused_legit"):
            out.append(host)
    return out


def abusech_key():
    key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    if not key:
        raise SourceError("ABUSECH_AUTH_KEY is not set")
    return key


def read_source(src):
    """All raw tokens of one source. Raises SourceError."""
    kind = src.get("type", "text")
    if kind == "text":
        return tokens_from_text(http(src["url"]).text)
    if kind == "threatfox_api":
        resp = http(THREATFOX_API, method="POST", headers={"Auth-Key": abusech_key()},
                    json_body={"query": "get_iocs", "days": int(src.get("days", 7))}, timeout=180)
        return tokens_from_threatfox(resp.json(), int(src.get("min_confidence", 75)))
    if kind == "urlhaus_api":
        resp = http(URLHAUS_RECENT, headers={"Auth-Key": abusech_key()}, timeout=120)
        return tokens_from_urlhaus(resp.json())
    raise ConfigError(f"unknown source type {kind!r}")


def never_block_from_m365(payload):
    """(entry, label) pairs from the Microsoft 365 endpoints web service."""
    out = []
    for row in payload:
        label = f"Microsoft 365 ({row.get('serviceAreaDisplayName') or row.get('serviceArea') or 'endpoint'})"
        for ip in row.get("ips") or []:
            out.append((ip, label))
        for name in row.get("urls") or []:
            name = name.lower()
            while name.startswith("*.") or name.startswith("*-"):
                name = name.split(".", 1)[1] if "." in name else ""
            if "*" in name or not is_valid_domain(name):
                continue
            out.append((name, label))
    return out


def never_block_from_github(payload):
    out = []
    for key in GITHUB_META_KEYS:
        for ip in payload.get(key) or []:
            out.append((ip, f"GitHub ({key})"))
    return out


def extend_never_block(nb, sources):
    """Add the ranges published by the services themselves. A list that cannot
    be read FAILS the run: publishing without it is publishing unguarded."""
    for src in sources:
        kind = src["type"]
        if kind == "m365_endpoints":
            resp = http(M365_ENDPOINTS + "?clientrequestid=" + str(uuid.uuid4()))
            pairs = never_block_from_m365(resp.json())
        else:
            headers = {"Accept": "application/vnd.github+json"}
            token = os.environ.get("GITHUB_TOKEN", "").strip()
            if token:
                headers["Authorization"] = "Bearer " + token
            pairs = never_block_from_github(http(GITHUB_META, headers=headers).json())
        if len(pairs) < int(src.get("min_entries", 20)):
            raise SourceError(f"never-block list {kind} came back with {len(pairs)} entries")
        for entry, label in pairs:
            nb.add(entry, label)
        print(f"Never-block list {kind}: {len(pairs)} entries")


# ---------------------------------------------------------------- guards
def judge(tokens, nb, min_prefix, *, skip_non_routable=True):
    """Sort raw tokens into kept addresses, kept names and refusals.

    Returns (ips, domains, refused) where refused is a dict reason -> list of
    (entry, detail). Tokens that are neither an address nor a name are dropped
    without a count, as before."""
    ips, domains = [], []
    refused = {"non_routable": [], "too_wide": [], "never_block": []}
    seen = set()
    for token in tokens:
        if token in seen:
            continue
        seen.add(token)
        net = parse_net(token)
        if net is not None:
            if skip_non_routable and NON_ROUTABLE.overlaps(net):
                refused["non_routable"].append((token, ""))
            elif net.prefixlen < min_prefix[net.version]:
                refused["too_wide"].append((token, f"wider than /{min_prefix[net.version]}"))
            else:
                label = nb.net_label(net)
                if label is not None:
                    refused["never_block"].append((token, label))
                else:
                    ips.append(token)
        elif is_valid_domain(token):
            token = token.lower()
            label = nb.domain_label(token)
            if label is not None:
                refused["never_block"].append((token, label))
            else:
                domains.append(token)
    return ips, domains, refused


def source_min_prefix(src):
    return {4: int(src.get("min_prefix_v4", DEFAULT_MIN_PREFIX[4])),
            6: int(src.get("min_prefix_v6", DEFAULT_MIN_PREFIX[6]))}


def count_entries(path):
    """Data lines of a published global.txt, or None when there is no file."""
    try:
        with open(path) as f:
            return sum(1 for line in f if line.strip() and not line.startswith("#"))
    except OSError:
        return None


def count_verdict(new_total, previous_total, accept=False):
    """None when the size is acceptable, else the reason it is not."""
    if not previous_total:
        return None
    ratio = new_total / previous_total
    if COUNT_FLOOR <= ratio <= COUNT_CEILING or accept:
        return None
    way = "fell" if ratio < 1 else "rose"
    return (f"the feed {way} from {previous_total} to {new_total} entries "
            f"({ratio:.0%} of the last published file; allowed {COUNT_FLOOR:.0%} to {COUNT_CEILING:.0%})")


def report_refused(name, refused, limit=15):
    for reason, rows in refused.items():
        if not rows or reason == "non_routable":
            continue
        print(f"  refused ({reason}) from {name}: {len(rows)}")
        for entry, detail in rows[:limit]:
            print(f"    {entry}  {detail}")
        if len(rows) > limit:
            print(f"    ... and {len(rows) - limit} more")


# ---------------------------------------------------------------- check mode
def check():
    """Offline validation for pull requests. Returns the exit code."""
    problems, notes = [], []
    try:
        cfg = load_sources()
        n = len(cfg.get("ip_sources") or []) + len(cfg.get("domain_sources") or [])
        print(f"sources.yml: {n} sources")
    except Exception as e:  # noqa: BLE001
        problems.append(f"sources.yml: {e}")
    nb = None
    try:
        nb = load_never_block_file()
        print(f"never_block.txt: {len(nb.nets)} addresses or ranges, {len(nb.domains)} names")
    except Exception as e:  # noqa: BLE001
        problems.append(f"never_block.txt: {e}")
    ips, domains, unrecognized = read_manual_file()
    print(f"manual_iocs.txt: {len(ips)} addresses or ranges, {len(domains)} names")
    for line in unrecognized:
        notes.append(f"manual_iocs.txt: {line!r} is neither an address nor a name and is NOT published")
    if nb is not None:
        _, _, refused = judge(ips + domains, nb, MANUAL_MIN_PREFIX, skip_non_routable=False)
        for entry, detail in refused["too_wide"]:
            problems.append(f"manual_iocs.txt: {entry} is {detail}; a hand-added range may not be that wide")
        for entry, detail in refused["never_block"]:
            problems.append(f"manual_iocs.txt: {entry} is on the never-block list ({detail})")
    for n_ in notes:
        print("note: " + n_)
    for p in problems:
        print("PROBLEM: " + p, file=sys.stderr)
    print("check: " + ("FAILED" if problems else "ok"))
    return 1 if problems else 0


# ---------------------------------------------------------------- build
def build():
    cfg = load_sources()
    nb = load_never_block_file()
    failures = []
    try:
        extend_never_block(nb, cfg.get("never_block_sources") or [])
    except SourceError as e:
        failures.append(f"never-block lists: {e}")

    stats_sources = []
    ip_entries, domain_entries = [], []
    for section, label in (("ip_sources", "IP"), ("domain_sources", "domain")):
        for src in cfg.get(section) or []:
            name = src["name"]
            where = src.get("url") or src["type"]
            print(f"Fetching {label} source: {name} ({where})")
            row = {"name": name, "section": section, "type": src["type"], "status": "ok",
                   "ips": 0, "domains": 0, "refused": {}, "error": ""}
            stats_sources.append(row)
            try:
                tokens = read_source(src)
            except SourceError as e:
                row["status"], row["error"] = "failed", str(e)
                failures.append(f"{name}: {e}")
                print(f"  ! FAILED: {e}", file=sys.stderr)
                continue
            ips, domains, refused = judge(tokens, nb, source_min_prefix(src))
            row["ips"], row["domains"] = len(ips), len(domains)
            row["refused"] = {k: len(v) for k, v in refused.items() if v}
            valid = len(ips) + len(domains) + sum(len(v) for v in refused.values())
            if valid == 0:
                row["status"], row["error"] = "empty", "no valid entry"
                failures.append(f"{name}: answered, but with no valid entry")
                print("  ! EMPTY: no valid entry", file=sys.stderr)
                continue
            print(f"  -> {len(ips)} IPs, {len(domains)} domains")
            report_refused(name, refused)
            ip_entries.extend(ips)
            domain_entries.extend(domains)

    manual_ips, manual_domains, unrecognized = read_manual_file()
    for line in unrecognized:
        print(f"  ! skipping unrecognized manual entry: {line!r}", file=sys.stderr)
    # Manual entries are intentional and bypass the non-routable filter, but
    # not the never-block list or the width limit.
    m_ips, m_domains, m_refused = judge(manual_ips + manual_domains, nb, MANUAL_MIN_PREFIX,
                                        skip_non_routable=False)
    print(f"Loaded {len(m_ips)} manual IP entries and {len(m_domains)} manual domain entries")
    report_refused("manual_iocs.txt", m_refused)
    ip_entries.extend(m_ips)
    domain_entries.extend(m_domains)

    ip_entries = sorted(
        set(ip_entries),
        key=lambda x: (ipaddress.ip_network(x, strict=False).version, ipaddress.ip_network(x, strict=False))
    )
    domain_entries = sorted(set(domain_entries))
    # global.txt carries addresses and ranges only. A gateway that uses it in an access rule
    # resolves any name in it to addresses, and a name parked on a shared front end then blocks
    # every other service behind that address. Names go to the Check Point format files, where
    # the Threat Prevention blades match them by name.
    total = len(ip_entries)

    previous_file = os.environ.get("IOC_PREVIOUS_FILE", "")
    previous_total = count_entries(previous_file) if previous_file else None
    accept = os.environ.get("IOC_ACCEPT_COUNT_CHANGE", "").strip().lower() in ("1", "true", "yes")
    if not failures:
        verdict = count_verdict(total, previous_total, accept)
        if verdict:
            failures.append(verdict)

    now = datetime.now(timezone.utc)
    stats = {
        "generated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "published": not failures,
        "failures": failures,
        "sources": stats_sources,
        "manual": {"ips": len(m_ips), "domains": len(m_domains), "unrecognized": len(unrecognized),
                   "refused": {k: len(v) for k, v in m_refused.items() if v}},
        "never_block": {"networks": len(nb.nets), "names": len(nb.domains)},
        "totals": {"ips": len(ip_entries), "domains": len(domain_entries), "entries": total},
        "previous_total": previous_total,
    }
    with open(STATS_FILE, "w") as f:
        json.dump(stats, f, indent=1)
        f.write("\n")

    if failures:
        print("\nNOT PUBLISHED. The last good file stays in place.", file=sys.stderr)
        for line in failures:
            print("  FAILED: " + line, file=sys.stderr)
        return 1

    ts = now.strftime("%Y-%m-%d %H:%M:%S UTC")
    with open(OUTPUT_FILE, "w") as f:
        f.write(f"# Auto-generated {ts} — do not edit by hand\n")
        f.write("#\n")
        f.write("# ==============================\n")
        f.write("# IP Addresses / CIDR Ranges\n")
        f.write(f"# Count: {len(ip_entries)} (non-routable/reserved ranges excluded)\n")
        f.write("# ==============================\n")
        for entry in ip_entries:
            f.write(entry + "\n")

    cp_lines, cp_skipped = checkpoint_lines(ip_entries, domain_entries)
    with open(CHECKPOINT_FILE, "w") as f:
        f.write("\n".join(cp_lines) + "\n")
    print(f"Wrote {len(cp_lines) - 1} entries to {CHECKPOINT_FILE} (IPv6 left out: {cp_skipped})")

    kept = set(m_ips) | set(m_domains)
    blocks = [(label, entry) for label, entry in read_manual_blocks() if entry in kept]
    named, named_skipped = named_lines(domain_entries, blocks)
    with open(NAMED_FILE, "w") as f:
        f.write("\n".join(named) + "\n")
    print(f"Wrote {len(named) - 1} entries to {NAMED_FILE} (IPv6 left out: {named_skipped})")

    print(f"\nWrote {total} total entries to {OUTPUT_FILE}")
    print(f"  IPs: {len(ip_entries)} | Domains: {len(domain_entries)}"
          + (f" | last published: {previous_total}" if previous_total else ""))
    return 0


def checkpoint_lines(ip_entries, domain_entries):
    """The feed as Check Point IoC format lines. Returns (lines, skipped_ipv6).

    A single IPv4 address is TYPE IP. An IPv4 range is TYPE "IP Range" written first-last, the
    form sk132193 documents (CIDR under TYPE IP is not documented). IPv6 entries are left out:
    the vendor article shows no IPv6 example and one line that does not parse could cost the
    whole file. PRODUCT AB (Anti-Bot) enforces both addresses and domains. Names are a short
    running number and the comment is short, to keep the file small for small appliances."""
    lines, skipped = [CHECKPOINT_HEADER], 0
    for entry in ip_entries:
        net = ipaddress.ip_network(entry, strict=False)
        if net.version != 4:
            skipped += 1
            continue
        if net.num_addresses == 1:
            value, kind = str(net.network_address), "IP"
        else:
            value, kind = f"{net.network_address}-{net.broadcast_address}", "IP Range"
        lines.append(f"s5t{len(lines)},{value},{kind},high,high,AB,S5")
    for entry in domain_entries:
        lines.append(f"s5t{len(lines)},{entry.lower()},Domain,high,high,AB,S5")
    return lines, skipped


def named_lines(domain_entries, manual_blocks):
    """Names and labelled manual entries as Check Point IoC format lines: (lines, skipped_ipv6).

    `manual_blocks` is (label, entry) pairs from read_manual_blocks. An entry under a CVE block is
    named `CVE_YYYY_NNNNN_<n>` and carries the CVE id as its comment, so a log names the CVE. Every
    name from every source follows as `s5d<n>`. No source ranges are written here: the wide ranges
    stay in global.txt, which has no indicator limit."""
    lines, skipped, seen, per_label = [CHECKPOINT_HEADER], 0, set(), {}
    for label, entry in manual_blocks:
        if is_valid_domain(entry) and not is_valid_ip_or_cidr(entry):
            value, kind = entry.lower(), "Domain"
        else:
            net = ipaddress.ip_network(entry, strict=False)
            if net.version != 4:
                skipped += 1
                continue
            if net.num_addresses == 1:
                value, kind = str(net.network_address), "IP"
            else:
                value, kind = f"{net.network_address}-{net.broadcast_address}", "IP Range"
        if value in seen:
            continue
        seen.add(value)
        per_label[label] = per_label.get(label, 0) + 1
        name = f"{label.replace('-', '_')}_{per_label[label]}"
        lines.append(f"{name},{value},{kind},high,high,AB,{label}")
    n = 0
    for entry in domain_entries:
        value = entry.lower()
        if value in seen:
            continue
        seen.add(value)
        n += 1
        lines.append(f"s5d{n},{value},Domain,high,high,AB,S5")
    return lines, skipped


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true",
                    help="validate the repository's own files without any network access")
    args = ap.parse_args(argv)
    try:
        return check() if args.check else build()
    except ConfigError as e:
        print(f"CONFIG ERROR: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
