"""Snort interim-rule checker: decides whether a drafted rule may be published to the feed.

Pure functions, Python 3 stdlib only, no I/O, no network. A local model drafts the rule; THIS
module is the safety gate. The broker tool that opens the pull request carries its own
byte-identical copy (docker/agents/iocfeed_snort_check.py; deploy.sh refuses to run if they differ).

The supported subset is the Check Point R82 Snort converter's (admin guide, quoted in
docs/superpowers/specs/2026-12-15-snort-feed-pipeline-design.md, "Constraints"):
  - Snort 2.9 and lower; source port `any`; destination port a port or range, never `any`
  - at least one `content`; $HOME_NET / $EXTERNAL_NET are treated as any
  - protocols `icmp` and `ip` do not convert; only the `HTTP_PORTS` port macro
  - PCRE modifiers G, O, A, lookahead `?!` and `{}` quantifiers do not convert
  - `http_method` alone (as the only content buffer) is not supported

Ruling (controller, Task 0): a bracketed destination port list (`[443,1443,3443,10000]`, ranges
allowed inside), `classtype`, `metadata` and $HOME_NET / $EXTERNAL_NET / any as addresses are
ACCEPTED. The converter's acceptance of a bracketed list is "likely", not confirmed; there is
deliberately no `port_list_unsupported` code.

Rule conventions:
  msg:"S5 interim CVE-YYYY-NNNNN <short name>"
  sid = 9100000 + (crc32(CVE id upper-cased, UTF-8) mod 100000)
  rev present, a positive integer
  reference:cve,YYYY-NNNNN
Sid collisions between two CVEs are not checked here.

Option keywords are an ALLOW-list (ALLOWED_KEYWORDS): anything not named is refused as
`keyword_unsupported`; an unknown keyword must never pass.
"""
import re
import zlib
from urllib.parse import unquote_to_bytes

CVE_RE = re.compile(r"^CVE-\d{4}-\d{1,7}$")
SID_BASE = 9100000
MIN_SINGLE_CONTENT = 6      # one content of this many bytes or more is enough ...
MIN_TOTAL_CONTENT = 8       # ... or two or more contents totalling this many
HTTP_PORTS = (80, 8080)     # what $HTTP_PORTS means for `matches`

REASONS = (
    "not_one_rule", "bad_header", "action_not_alert", "protocol_unsupported", "source_port_not_any",
    "dest_port_any", "port_macro_unsupported", "no_content", "content_too_short", "no_cve_reference",
    "msg_wrong", "sid_wrong", "rev_missing", "pcre_unsupported", "http_method_alone",
    "keyword_unsupported")

BUFFER_KEYWORDS = ("http_uri", "http_raw_uri", "http_header", "http_client_body", "http_cookie",
                   "http_method")
CONTENT_MODIFIERS = ("nocase", "offset", "depth", "distance", "within", "fast_pattern") + BUFFER_KEYWORDS
ALLOWED_KEYWORDS = frozenset(
    ("content",) + CONTENT_MODIFIERS +
    ("msg", "flow", "reference", "sid", "rev", "classtype", "metadata", "pcre", "priority", "gid"))
SUPPORTED_PROTOCOLS = ("tcp", "udp")
MAX_DPORT_SPAN = 1024       # a wider destination range is `any` written another way


class RuleError(Exception):
    """A rule that cannot be parsed. `code` is one of REASONS; `detail` is for humans."""

    def __init__(self, code, detail=""):
        super().__init__("%s: %s" % (code, detail) if detail else code)
        self.code = code
        self.detail = detail


class NotEvaluated(Exception):
    """`matches` cannot evaluate this rule (it holds pcre or a keyword it does not model).
    Callers report "not evaluated"; they must never read it as False."""


# --- identity -----------------------------------------------------------------------------

def _cve(cve):
    c = str(cve).strip().upper()
    if not CVE_RE.match(c):
        raise ValueError("not a CVE id: %r" % (cve,))
    return c


def sid_for(cve):
    return SID_BASE + (zlib.crc32(_cve(cve).encode("utf-8")) % 100000)


def msg_prefix(cve):
    return "S5 interim " + _cve(cve)


# --- parsing ------------------------------------------------------------------------------

HEADER_RE = re.compile(r"^(\w+)\s+(\w+)\s+(\S+)\s+(\S+)\s+->\s+(\S+)\s+(\S+)\s*\((.*)\)\s*$", re.S)


def _split_options(body):
    """Split an option body on ';' outside double quotes, honouring backslash escapes."""
    parts, cur, inq, i = [], [], False, 0
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            cur.append(body[i:i + 2])
            i += 2
            continue
        if ch == '"':
            inq = not inq
        if ch == ";" and not inq:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    if inq:
        raise RuleError("bad_header", "unterminated quote in options")
    parts.append("".join(cur))
    return parts


def parse_rule(text):
    lines = [l for l in str(text).strip().split("\n") if l.strip()]
    if len(lines) != 1 or lines[0].lstrip().startswith("#"):
        raise RuleError("not_one_rule", "%d non-blank lines" % len(lines))
    m = HEADER_RE.match(lines[0].strip())
    if not m:
        raise RuleError("bad_header", "expected: action proto src sport -> dst dport (options)")
    action, proto, src, sport, dst, dport, body = m.groups()
    options = []
    for part in _split_options(body):
        part = part.strip()
        if not part:
            continue
        key, sep, value = part.partition(":")
        options.append((key.strip(), value.strip() if sep else None))
    return {"action": action, "proto": proto, "src": src, "sport": sport, "direction": "->",
            "dst": dst, "dport": dport, "options": options}


# --- ports --------------------------------------------------------------------------------

_PORT = r"\d{1,5}"
_PORT_ITEM_RE = re.compile(r"^(?:(%s)|(%s):(%s)?|:(%s)|(%s):(%s))$" % (_PORT, _PORT, _PORT, _PORT, _PORT, _PORT))


def _port_items(spec):
    """Return a list of (lo, hi) for a port, range or bracketed list; None if malformed."""
    s = spec.strip()
    if s.startswith("[") and s.endswith("]"):
        items = [i.strip() for i in s[1:-1].split(",")]
    else:
        items = [s]
    out = []
    for it in items:
        if not _PORT_ITEM_RE.match(it):
            return None
        open_ended = False
        if ":" in it:
            lo, _, hi = it.partition(":")
            open_ended = not lo or not hi
            lo = int(lo) if lo else 0
            hi = int(hi) if hi else 65535
        else:
            lo = hi = int(it)
        if not (0 <= lo <= 65535 and 0 <= hi <= 65535) or lo > hi:
            return None
        out.append((lo, hi, open_ended))
    return out


def _covered(items):
    """How many distinct ports a list of (lo, hi, open_ended) covers."""
    n, end = 0, -1
    for lo, hi, _ in sorted(items):
        if hi > end:
            n += hi - max(lo, end + 1) + 1
            end = hi
    return n


def _dport_ranges(spec):
    """Port ranges for matching; `any` is [(0, 65535)]."""
    if spec == "any":
        return [(0, 65535)]
    if spec == "$HTTP_PORTS":
        return [(p, p) for p in HTTP_PORTS]
    r = _port_items(spec)
    if r is None:
        raise NotEvaluated("destination port %r" % spec)
    return [(lo, hi) for lo, hi, _ in r]


# --- contents -----------------------------------------------------------------------------

def _content_bytes(raw):
    """Decode a content value (`"..."`, optionally `!`-prefixed) to (negated, bytes)."""
    v = raw.strip()
    neg = v.startswith("!")
    if neg:
        v = v[1:].strip()
    if len(v) < 2 or v[0] != '"' or v[-1] != '"':
        raise RuleError("keyword_unsupported", "content value is not quoted")
    v = v[1:-1]
    out, i, inhex = bytearray(), 0, False
    while i < len(v):
        ch = v[i]
        if ch == "|":
            inhex = not inhex
            i += 1
        elif inhex:
            if ch in " \t":
                i += 1
                continue
            h = v[i:i + 2]
            if not re.match(r"^[0-9A-Fa-f]{2}$", h):
                raise RuleError("keyword_unsupported", "bad hex in content")
            out.append(int(h, 16))
            i += 2
        elif ch == "\\" and i + 1 < len(v):
            out += v[i + 1].encode("utf-8")
            i += 2
        else:
            out += ch.encode("utf-8")
            i += 1
    if inhex:
        raise RuleError("keyword_unsupported", "unterminated hex in content")
    return neg, bytes(out)


def _contents(options):
    """Ordered list of {neg, data, buffer, nocase, offset, depth, distance, within}; modifiers
    attach to the most recent content. Orphan modifiers are ignored."""
    res = []
    for key, val in options:
        if key == "content":
            neg, data = _content_bytes(val or "")
            res.append({"neg": neg, "data": data, "buffer": None, "nocase": False,
                        "offset": None, "depth": None, "distance": None, "within": None})
        elif res and key in BUFFER_KEYWORDS:
            res[-1]["buffer"] = key
        elif res and key == "nocase":
            res[-1]["nocase"] = True
        elif res and key in ("offset", "depth", "distance", "within"):
            try:
                res[-1][key] = int((val or "").strip())
            except ValueError:
                raise RuleError("keyword_unsupported", "%s needs an integer" % key)
    return res


# --- pcre ---------------------------------------------------------------------------------

_QUANT_RE = re.compile(r"^\{\d*,?\d*\}")


def _pcre_problem(value):
    v = (value or "").strip()
    if v.startswith("!"):
        v = v[1:].strip()
    if len(v) < 2 or v[0] != '"' or v[-1] != '"':
        return "pcre value is not quoted"
    v = v[1:-1]
    if not v.startswith("/") or v.rfind("/") == 0:
        return "pcre is not /pattern/modifiers"
    end = v.rfind("/")
    pat, mods = v[1:end], v[end + 1:]
    bad = [m for m in mods if m in "GOA"]
    if bad:
        return "modifier %s does not convert" % "".join(bad)
    i, in_class = 0, False
    while i < len(pat):
        ch = pat[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
        elif ch == "[":
            in_class = True
        elif ch == "(" and pat[i + 1:i + 3] in ("?!", "?="):
            return "lookahead does not convert"
        elif ch == "(" and pat[i + 1:i + 4] in ("?<=", "?<!"):
            return "lookbehind does not convert"
        elif ch == "{":
            q = _QUANT_RE.match(pat[i:])
            if q and q.group(0) not in ("{}", "{,}"):
                return "{} quantifier does not convert"
        i += 1
    return None


# --- check --------------------------------------------------------------------------------

def _structural_problem(line):
    """Snort 2.9 splits options on ';' with no regard to quotes, and a reader may treat CR as a
    line break, so the quote-aware parse above must not be trusted alone. Returns a reason string
    for an unescaped ';' inside a quoted value or a control character (TAB only as whitespace
    outside quotes); an escaped `\\;` or `\\"` is a literal and fine."""
    inq, i = False, 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            nxt = line[i + 1]
            if ord(nxt) < 0x20 or ord(nxt) == 0x7F:
                return "control character"
            i += 2
            continue
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
            if not (ch == "\t" and not inq):
                return "control character"
        elif ch == '"':
            inq = not inq
        elif ch == ";" and inq:
            return "unescaped ';' inside a quoted value"
        i += 1
    return None


def check_rule(text, cve):
    """Reason codes, in the order of REASONS (empty list = accepted). A structural failure
    (`not_one_rule`, `bad_header`) is returned alone."""
    cve = _cve(cve)
    try:
        r = parse_rule(text)
    except RuleError as e:
        return [e.code]
    opts = r["options"]
    found = set()
    if _structural_problem(str(text).strip()):
        return ["bad_header"]
    for key in ("msg", "sid", "rev"):
        if sum(1 for k, _ in opts if k == key) > 1:
            return ["bad_header"]
    if any('"' in (v or "") for k, v in opts if k in ("metadata", "classtype")):
        return ["bad_header"]

    if r["action"] != "alert":
        found.add("action_not_alert")
    if r["proto"].lower() not in SUPPORTED_PROTOCOLS:
        found.add("protocol_unsupported")
    if r["sport"] != "any":
        found.add("source_port_not_any")
    dp = r["dport"]
    if dp == "any":
        found.add("dest_port_any")
    elif dp.startswith("$"):
        if dp != "$HTTP_PORTS":
            found.add("port_macro_unsupported")
    else:
        items = _port_items(dp[1:] if dp.startswith("!") else dp)
        if items is None:
            return ["bad_header"]
        # Ledger 66: the cap is on the ports the WHOLE list covers (overlaps counted once).
        if dp.startswith("!") or any(o for _, _, o in items) or _covered(items) > MAX_DPORT_SPAN:
            found.add("dest_port_any")

    # Ledger 57: Snort refuses a content modifier with no `content` before it; never ignore one.
    seen_content = False
    for key, _ in opts:
        if key == "content":
            seen_content = True
        elif key in CONTENT_MODIFIERS and not seen_content:
            return ["bad_header"]

    try:
        contents = _contents(opts)
    except RuleError as e:
        return [e.code]
    pos = [c for c in contents if not c["neg"]]
    sizes = [len(c["data"]) for c in pos]
    if not pos:
        found.add("no_content")
    elif not (max(sizes) >= MIN_SINGLE_CONTENT or (len(sizes) >= 2 and sum(sizes) >= MIN_TOTAL_CONTENT)):
        found.add("content_too_short")

    want_ref = cve[len("CVE-"):]
    refs = [(v or "").replace(" ", "").lower() for k, v in opts if k == "reference"]
    if "cve," + want_ref.lower() not in refs:
        found.add("no_cve_reference")

    msgs = [v for k, v in opts if k == "msg"]
    prefix = msg_prefix(cve)
    msg_ok = False
    if len(msgs) == 1 and msgs[0] and len(msgs[0]) >= 2 and msgs[0][0] == '"' and msgs[0][-1] == '"':
        m = msgs[0][1:-1]
        msg_ok = m.startswith(prefix + " ") and bool(m[len(prefix) + 1:].strip())
    if not msg_ok:
        found.add("msg_wrong")

    sids = [v for k, v in opts if k == "sid"]
    if not (len(sids) == 1 and (sids[0] or "").strip() == str(sid_for(cve))):
        found.add("sid_wrong")

    revs = [v for k, v in opts if k == "rev"]
    if not (len(revs) == 1 and re.match(r"^[1-9]\d*$", (revs[0] or "").strip())):
        found.add("rev_missing")

    if any(_pcre_problem(v) for k, v in opts if k == "pcre"):
        found.add("pcre_unsupported")

    if contents and all(c["buffer"] == "http_method" for c in contents):
        found.add("http_method_alone")

    if any(k not in ALLOWED_KEYWORDS for k, _ in opts):
        found.add("keyword_unsupported")

    return [c for c in REASONS if c in found]


# --- matches ------------------------------------------------------------------------------

def _b(x):
    if x is None:
        return b""
    if isinstance(x, bytes):
        return x
    return str(x).encode("utf-8")


def _buffers(req):
    method, uri, body = _b(req.get("method")), _b(req.get("uri")), _b(req.get("body"))
    headers = req.get("headers") or {}
    hdr = b"".join(_b(k) + b": " + _b(v) + b"\r\n" for k, v in headers.items())
    cookie = b"; ".join(_b(v) for k, v in headers.items() if str(k).lower() == "cookie")
    return {
        None: method + b" " + uri + b" HTTP/1.1\r\n" + hdr + b"\r\n" + body,
        "http_method": method,
        "http_raw_uri": uri,
        "http_uri": unquote_to_bytes(uri),
        "http_header": hdr,
        "http_client_body": body,
        "http_cookie": cookie,
    }


def matches(text, request):
    """True/False: would this rule alert on `request` (keys method, uri, headers, body, dport)?
    Raises RuleError for an unparseable rule and NotEvaluated for a rule holding `pcre` or a
    keyword outside the evaluable set, a flow towards the client, or a relative modifier whose
    previous content is in another buffer (ledger 58), so a caller never reads "not modelled" as
    False."""
    r = parse_rule(text)
    for k, v in r["options"]:
        if k == "pcre":
            raise NotEvaluated("pcre is not evaluated")
        if k not in ALLOWED_KEYWORDS:
            raise NotEvaluated("keyword %s is not evaluated" % k)
        if k == "flow" and {f.strip() for f in (v or "").split(",")} & {"to_client", "from_server"}:
            raise NotEvaluated("flow towards the client is not evaluated (a request is modelled)")
    port = int(request.get("dport"))
    if not any(lo <= port <= hi for lo, hi in _dport_ranges(r["dport"])):
        return False
    bufs = _buffers(request)
    prev_end, prev_buf, have_prev = 0, None, False
    for c in _contents(r["options"]):
        hay, pat = bufs[c["buffer"]], c["data"]
        if c["nocase"]:
            hay, pat = hay.lower(), pat.lower()
        start = 0
        end = len(hay)
        relative = c["distance"] is not None or c["within"] is not None
        if relative and have_prev and prev_buf != c["buffer"]:
            raise NotEvaluated("distance/within relative to a content in another buffer is not evaluated")
        if relative and prev_buf == c["buffer"]:
            start = prev_end + (c["distance"] or 0)
            if c["within"] is not None:
                end = min(end, prev_end + (c["distance"] or 0) + c["within"])
        else:
            if c["offset"] is not None:
                start = c["offset"]
            if c["depth"] is not None:
                end = min(end, start + c["depth"])
        start = max(0, start)
        pos = hay.find(pat, start, end) if end >= start else -1
        if c["neg"]:
            if pos != -1:
                return False
            continue
        if pos == -1:
            return False
        prev_end, prev_buf, have_prev = pos + len(pat), c["buffer"], True
    return True


# --- the staged rules file ----------------------------------------------------------------

def _owns(line, cve):
    s = line.strip()
    if not s or s.startswith("#"):
        return False
    try:
        opts = parse_rule(s)["options"]
    except RuleError:
        return False
    msgs = [v for k, v in opts if k == "msg"]
    if len(msgs) != 1 or not msgs[0] or len(msgs[0]) < 2 or msgs[0][0] != '"' or msgs[0][-1] != '"':
        return False
    msg, prefix = msgs[0][1:-1], msg_prefix(cve)
    return msg == prefix or msg.startswith(prefix + " ")


def rule_for(file_text, cve):
    """The rule line whose msg starts with msg_prefix(cve), or None."""
    for line in str(file_text).split("\n"):
        if _owns(line, cve):
            return line.strip()
    return None


def replace_rule(file_text, cve, rule):
    """Add, replace or (rule=None) remove the one rule for `cve`; every other line, comments and
    blanks included, is kept. Output ends with a newline unless empty."""
    if rule is not None:
        rule = rule.strip()
        if "\n" in rule or not rule:
            raise ValueError("rule must be one non-empty line")
    lines = str(file_text).split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    out, placed = [], False
    for line in lines:
        if _owns(line, cve):
            if rule is not None and not placed:
                out.append(rule)
                placed = True
            continue
        out.append(line)
    if rule is not None and not placed:
        out.append(rule)
    return "\n".join(out) + "\n" if out else ""
