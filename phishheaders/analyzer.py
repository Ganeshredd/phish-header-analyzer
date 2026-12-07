"""Analyze raw email headers for signs of phishing and spoofing.

Everything runs locally: no DNS lookups and no network calls. The analysis trusts the
Authentication-Results header added by *your* receiving mail server (the top-most one).
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email import message_from_string, policy
from email.utils import getaddresses, parseaddr, parsedate_to_datetime

SEVERITY_POINTS = {"high": 30, "medium": 15, "low": 5, "info": 0}

# Brand -> legitimate organisational domains. Used for display-name and lookalike checks.
BRANDS: dict[str, tuple[str, ...]] = {
    "microsoft": ("microsoft.com", "office.com", "office365.com", "outlook.com", "live.com", "microsoftonline.com", "hotmail.com"),
    "office365": ("microsoft.com", "office.com", "office365.com"),
    "outlook": ("outlook.com", "microsoft.com"),
    "paypal": ("paypal.com", "paypal.me"),
    "apple": ("apple.com", "icloud.com"),
    "google": ("google.com", "gmail.com", "googlemail.com", "youtube.com"),
    "amazon": ("amazon.com", "amazon.co.uk", "amazonses.com", "aws.amazon.com"),
    "netflix": ("netflix.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "dropbox": ("dropbox.com", "dropboxmail.com"),
    "linkedin": ("linkedin.com",),
    "chase": ("chase.com", "jpmorgan.com"),
    "wellsfargo": ("wellsfargo.com",),
    "bankofamerica": ("bankofamerica.com", "bofa.com"),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
    "ups": ("ups.com",),
    "usps": ("usps.com",),
    "adobe": ("adobe.com",),
    "irs": ("irs.gov",),
    "coinbase": ("coinbase.com",),
}
FREEMAIL = {"gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "aol.com",
            "icloud.com", "proton.me", "protonmail.com", "gmx.com", "mail.com", "yandex.com", "zoho.com"}
HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("4", "a"), ("7", "t"), ("8", "b")]
URGENT = re.compile(r"\b(urgent|immediately|verify|suspend(ed)?|locked|unusual (sign[- ]in|activity)|password|"
                    r"invoice|payment|wire|gift ?card|action required|confirm your|final notice|expire[sd]?)\b", re.I)
IPV4 = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])")
IPV6 = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F:]{2,39}:[0-9a-fA-F:]*)\]")
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu"}


@dataclass
class Hop:
    index: int                     # 1 = first server the message touched
    from_host: str = ""
    from_ip: str = ""
    by_host: str = ""
    protocol: str = ""
    timestamp: datetime | None = None
    delay_s: float | None = None   # seconds since the previous hop
    raw: str = ""

    @property
    def ip_kind(self) -> str:
        return ip_kind(self.from_ip)


@dataclass
class Finding:
    severity: str                  # high | medium | low | info
    title: str
    detail: str


@dataclass
class Report:
    subject: str = ""
    date: str = ""
    from_name: str = ""
    from_addr: str = ""
    reply_to: str = ""
    return_path: str = ""
    sender: str = ""
    message_id: str = ""
    auth: dict[str, str] = field(default_factory=dict)          # spf/dkim/dmarc -> result
    auth_detail: dict[str, str] = field(default_factory=dict)   # e.g. dkim -> "header.d=example.com"
    auth_source: str = ""
    dkim_domains: list[str] = field(default_factory=list)
    hops: list[Hop] = field(default_factory=list)
    origin_ip: str = ""
    findings: list[Finding] = field(default_factory=list)
    score: int = 0
    verdict: str = ""
    iocs: dict[str, list[str]] = field(default_factory=dict)


# ---------- helpers ----------
def domain_of(addr: str) -> str:
    addr = (addr or "").strip().strip("<>").lower()
    return addr.rsplit("@", 1)[1].strip(".>") if "@" in addr else ""


def org_domain(domain: str) -> str:
    parts = [p for p in (domain or "").lower().strip(".").split(".") if p]
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def ip_kind(ip: str) -> str:
    if not ip:
        return ""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if any(a in n for n in DOC_NETS):
        return "public"   # RFC 5737/3849 documentation ranges stand in for real public IPs in examples
    if a.is_loopback:
        return "loopback"
    if a.is_private or a.is_link_local:
        return "private"
    if a.is_reserved or a.is_multicast:
        return "reserved"
    return "public"


def levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def deglyph(label: str) -> str:
    for a, b in HOMOGLYPHS:
        label = label.replace(a, b)
    return label


def lookalike(domain: str, extra: dict[str, tuple[str, ...]] | None = None) -> tuple[str, str] | None:
    """Return (brand, reason) if the domain imitates a known brand (or your own domain) without belonging to it."""
    d = org_domain(domain)
    if not d:
        return None
    label = d.split(".")[0]
    brands = {**BRANDS, **(extra or {})}
    for brand, legit in brands.items():
        if d in legit or any(domain.endswith("." + l) or domain == l for l in legit):
            return None
    if domain.startswith("xn--") or ".xn--" in domain:
        return ("unknown", "uses punycode (internationalised characters that can imitate Latin letters)")
    flat = label.replace("-", "")
    g = deglyph(flat)
    for brand in brands:
        if g == brand and flat != brand:
            return (brand, f"swaps characters to imitate '{brand}' ({label})")
        if len(brand) >= 4 and brand in g and g != brand:
            how = "embeds the name" if brand in flat else "embeds a disguised spelling of"
            return (brand, f"{how} '{brand}' in a domain that doesn't belong to it")
        if len(brand) >= 5 and levenshtein(flat, brand) == 1:
            return (brand, f"is one character away from '{brand}'")
    return None


def _parse_received(value: str) -> Hop:
    v = " ".join(value.split())
    hop = Hop(index=0, raw=v)
    body, _, date_part = v.rpartition(";")
    if not body:
        body, date_part = v, ""
    m = re.search(r"\bfrom\s+(\S+)", body, re.I)
    if m:
        hop.from_host = m.group(1).strip("()[]")
    from_clause = re.split(r"\bby\b", body, maxsplit=1, flags=re.I)[0]
    m = IPV4.search(from_clause) or IPV6.search(from_clause)
    if m:
        hop.from_ip = m.group(1)
    m = re.search(r"\bby\s+(\S+)", body, re.I)
    if m:
        hop.by_host = m.group(1).strip("()[];")
    m = re.search(r"\bwith\s+([A-Za-z0-9_-]+)", body, re.I)
    if m:
        hop.protocol = m.group(1)
    if date_part.strip():
        try:
            hop.timestamp = parsedate_to_datetime(date_part.strip())
            if hop.timestamp.tzinfo is None:
                hop.timestamp = hop.timestamp.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError, IndexError):
            hop.timestamp = None
    return hop


def _parse_auth(value: str) -> tuple[dict[str, str], dict[str, str]]:
    results, detail = {}, {}
    for method, result, props in re.findall(r"\b(spf|dkim|dmarc|compauth)\s*=\s*([a-z]+)([^;]*)", value, re.I):
        method = method.lower()
        if method == "dkim" and results.get("dkim") == "pass":
            continue  # keep the first passing signature
        results[method] = result.lower()
        p = " ".join(re.findall(r"(?:header|smtp)\.[a-z]+=\S+", props, re.I))
        if p:
            detail[method] = p
    return results, detail


# ---------- main entry ----------
def analyze(raw: str, now: datetime | None = None, org_domains: list[str] | None = None) -> Report:
    """org_domains: your own domains, so lookalikes of them (BEC) are flagged too."""
    raw = raw.replace("\r\n", "\n").lstrip()
    head = raw.split("\n\n", 1)[0] + "\n\n"
    msg = message_from_string(head, policy=policy.compat32)
    r = Report()
    g = lambda k: " ".join(str(msg.get(k, "")).split())  # noqa: E731
    r.subject, r.date, r.message_id, r.sender = g("Subject"), g("Date"), g("Message-ID"), g("Sender")
    r.from_name, r.from_addr = parseaddr(g("From"))
    r.from_addr = r.from_addr.lower()
    rt = getaddresses([g("Reply-To")]) if g("Reply-To") else []
    r.reply_to = rt[0][1].lower() if rt else ""
    r.return_path = parseaddr(g("Return-Path"))[1].lower()

    # Received chain: headers are prepended, so reverse to get chronological order.
    hops = [_parse_received(str(v)) for v in (msg.get_all("Received") or [])][::-1]
    prev = None
    for i, h in enumerate(hops, 1):
        h.index = i
        if prev and prev.timestamp and h.timestamp:
            h.delay_s = (h.timestamp - prev.timestamp).total_seconds()
        prev = h if h.timestamp else prev
    r.hops = hops
    r.origin_ip = next((h.from_ip for h in hops if h.ip_kind == "public"), "")

    ars = msg.get_all("Authentication-Results") or []
    if ars:
        r.auth, r.auth_detail = _parse_auth(" ".join(str(ars[0]).split()))
        r.auth_source = "Authentication-Results"
    else:
        arc = msg.get_all("ARC-Authentication-Results") or []
        if arc:
            r.auth, r.auth_detail = _parse_auth(" ".join(str(arc[0]).split()))
            r.auth_source = "ARC-Authentication-Results"
    if "spf" not in r.auth and msg.get("Received-SPF"):
        r.auth["spf"] = g("Received-SPF").split()[0].lower()
        r.auth_source = r.auth_source or "Received-SPF"
    r.dkim_domains = sorted({m.lower() for v in (msg.get_all("DKIM-Signature") or [])
                             for m in re.findall(r"\bd=([^;\s]+)", str(v))})

    extra = {org_domain(d).split(".")[0].replace("-", ""): (org_domain(d),) for d in (org_domains or []) if org_domain(d)}
    _checks(r, msg, now or datetime.now(timezone.utc), extra)
    r.score = min(100, sum(SEVERITY_POINTS[f.severity] for f in r.findings))
    high = any(f.severity == "high" for f in r.findings)
    r.verdict = ("Likely phishing" if r.score >= 45 or (high and r.score >= 30)
                 else "Suspicious" if r.score >= 15 else "No strong warning signs")
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    r.findings.sort(key=lambda f: order[f.severity])
    r.iocs = {
        "ips": sorted({h.from_ip for h in hops if h.ip_kind == "public"}),
        "domains": sorted({d for d in [domain_of(r.from_addr), domain_of(r.reply_to), domain_of(r.return_path)] if d}),
        "addresses": sorted({a for a in [r.from_addr, r.reply_to, r.return_path] if a}),
    }
    return r


def _checks(r: Report, msg, now: datetime, extra: dict) -> None:
    add = lambda s, t, d: r.findings.append(Finding(s, t, d))  # noqa: E731
    from_dom = domain_of(r.from_addr)
    from_org = org_domain(from_dom)

    if not r.from_addr:
        add("high", "No valid From address", "The From header is missing or unparseable.")
    # --- authentication ---
    spf, dkim, dmarc = r.auth.get("spf"), r.auth.get("dkim"), r.auth.get("dmarc")
    if not r.auth:
        add("medium", "No authentication results",
            "No Authentication-Results header was found, so SPF/DKIM/DMARC can't be confirmed. "
            "Copy the full headers from your mail client (\"Show original\"), not just the visible fields.")
    else:
        if dmarc in ("fail", "permerror"):
            add("high", "DMARC failed", f"The sender's domain ({from_dom}) does not authorise this message. "
                "This is the strongest single sign the From address is spoofed.")
        elif dmarc in (None, "none", "temperror"):
            add("medium", "No DMARC result", "The receiving server did not report a DMARC pass for the From domain.")
        else:
            add("info", "DMARC passed", "The From domain is authenticated by SPF or DKIM and aligned.")
        if spf in ("fail", "softfail"):
            add("medium" if dmarc == "pass" else "high", f"SPF {spf}",
                "The sending server's IP is not authorised to send for the envelope sender domain.")
        elif spf in (None, "none", "neutral", "permerror", "temperror"):
            add("low", f"SPF {spf or 'missing'}", "SPF could not confirm the sending server.")
        if dkim in ("fail", "permerror"):
            add("medium", "DKIM signature failed", "The message was altered after signing, or the signature is forged.")
        elif dkim in (None, "none"):
            add("low", "No DKIM signature", "Nothing cryptographically ties the message to a domain.")
        elif dkim == "pass" and from_org and r.dkim_domains and not any(org_domain(d) == from_org for d in r.dkim_domains):
            add("low", "DKIM domain not aligned",
                f"DKIM passed for {', '.join(r.dkim_domains)}, not for the From domain {from_dom}. "
                "Common with mailing services, but it means DKIM doesn't vouch for the From address.")
    # --- identity ---
    if r.reply_to and org_domain(domain_of(r.reply_to)) != from_org:
        add("high" if domain_of(r.reply_to) in FREEMAIL else "medium", "Reply-To goes somewhere else",
            f"Replies go to {r.reply_to}, not {r.from_addr}. A classic trick to harvest responses.")
    if r.return_path and from_org and org_domain(domain_of(r.return_path)) != from_org:
        add("low", "Envelope sender differs from From",
            f"Return-Path is {r.return_path}. Normal for newsletters and ticketing systems; suspicious when combined with other signs.")
    name = (r.from_name or "").lower()
    embedded = re.search(r"[\w.+-]+@[\w-]+(\.[\w-]+)+", name)
    if embedded and embedded.group(0) != r.from_addr:
        add("high", "Display name contains a different address",
            f"The name shows \"{embedded.group(0)}\" but the real sender is {r.from_addr}.")
    name_flat = re.sub(r"[^a-z0-9]", "", name)
    for brand, legit in BRANDS.items():
        if brand in name_flat and from_org not in {org_domain(d) for d in legit}:
            sev = "high" if from_dom in FREEMAIL or lookalike(from_dom) else "medium"
            add(sev, f"Display name claims to be {brand.title()}",
                f"\"{r.from_name}\" is sent from {from_dom}, which is not a {brand.title()} domain.")
            break
    la = lookalike(from_dom, extra)
    if la:
        add("high", "Lookalike sender domain", f"{from_dom} {la[1]}.")
    if r.reply_to:
        la2 = lookalike(domain_of(r.reply_to), extra)
        if la2 and not la:
            add("high", "Lookalike Reply-To domain", f"{domain_of(r.reply_to)} {la2[1]}.")
    mid = domain_of(r.message_id.strip("<>"))
    if mid and from_org and org_domain(mid) != from_org and not mid.endswith(("outlook.com", "google.com", "mail.gmail.com", "amazonses.com")):
        add("info", "Message-ID from another domain", f"Message-ID was generated by {mid}.")
    if URGENT.search(r.subject or ""):
        add("low", "Pressure language in subject", f"\"{r.subject}\" uses urgency or account/payment wording.")
    mailer = str(msg.get("X-Mailer", "") or msg.get("User-Agent", ""))
    if re.search(r"phpmailer|swiftmailer|sendblaster|mass ?mail", mailer, re.I):
        add("low", "Bulk-mail script", f"Sent with {mailer.strip()}, common in phishing kits.")
    # --- routing ---
    backwards = [h for h in r.hops if h.delay_s is not None and h.delay_s < -60]
    if backwards:
        add("medium", "Timestamps go backwards",
            f"Hop {backwards[0].index} is stamped earlier than the hop before it. Clock skew, or forged Received headers.")
    slow = [h for h in r.hops if h.delay_s is not None and h.delay_s > 3600]
    if slow:
        add("low", "Long delay in transit", f"Hop {slow[0].index} took {slow[0].delay_s / 3600:.1f} h. Often greylisting or a queued spam run.")
    if r.hops and not r.origin_ip:
        add("info", "No public origin IP", "Every relay in the chain uses a private or unknown address.")
    try:
        sent = parsedate_to_datetime(r.date) if r.date else None
        if sent and sent.tzinfo is None:
            sent = sent.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError, IndexError):
        sent = None
    last = next((h.timestamp for h in reversed(r.hops) if h.timestamp), None)
    ref = last or now
    if sent and (sent - ref).total_seconds() > 3600:
        add("medium", "Date is in the future", f"The Date header ({r.date}) is later than the time it was received.")
