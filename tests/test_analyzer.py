import json
from pathlib import Path

from phishheaders.analyzer import analyze, ip_kind, lookalike, org_domain
from phishheaders.cli import main, to_markdown

S = Path(__file__).resolve().parent.parent / "samples"
read = lambda n: (S / n).read_text()  # noqa: E731
titles = lambda r: {f.title for f in r.findings}  # noqa: E731


def test_legit_newsletter_is_clean():
    r = analyze(read("legit_newsletter.eml"))
    assert r.verdict == "No strong warning signs" and r.score == 0
    assert r.auth == {"dkim": "pass", "spf": "pass", "dmarc": "pass"}
    assert r.origin_ip == "198.51.100.24"
    assert [h.index for h in r.hops] == [1, 2, 3] and r.hops[0].from_ip == "10.12.4.4"


def test_credential_phish():
    r = analyze(read("phish_credential.eml"))
    assert r.verdict == "Likely phishing"
    t = titles(r)
    assert {"Lookalike sender domain", "Display name claims to be Microsoft", "Reply-To goes somewhere else",
            "Timestamps go backwards", "Bulk-mail script", "SPF softfail"} <= t
    assert r.origin_ip == "203.0.113.77"
    assert r.findings[0].severity == "high"                       # sorted by severity
    assert "gmail.com" in r.iocs["domains"]


def test_bec_needs_org_domain_for_lookalike():
    raw = read("bec_lookalike.eml")
    without = analyze(raw)
    assert "Lookalike sender domain" not in titles(without)
    assert "Reply-To goes somewhere else" in titles(without)      # still caught via freemail reply-to
    with_org = analyze(raw, org_domains=["contoso.example"])
    assert "Lookalike sender domain" in titles(with_org)
    assert with_org.auth["dmarc"] == "pass"                        # DMARC passing does not mean safe


def test_lookalike_rules():
    assert lookalike("paypa1.com")[0] == "paypal"
    assert lookalike("rnicrosoft.com")[0] == "microsoft"
    assert lookalike("paypal-secure-login.net")[0] == "paypal"
    assert lookalike("netflx.com")[0] == "netflix"
    assert lookalike("xn--pypal-4ve.com")[1].startswith("uses punycode")
    assert lookalike("paypal.com") is None and lookalike("mail.paypal.com") is None
    assert lookalike("example.org") is None


def test_helpers():
    assert org_domain("a.b.example.co.uk") == "example.co.uk"
    assert org_domain("mail.google.com") == "google.com"
    assert ip_kind("10.0.0.1") == "private" and ip_kind("8.8.8.8") == "public" and ip_kind("127.0.0.1") == "loopback"


def test_display_name_with_embedded_address():
    raw = ("From: \"support@paypal.com\" <alerts@random-shop.example>\nSubject: hi\n"
           "Authentication-Results: mx; spf=pass smtp.mailfrom=random-shop.example; dkim=pass header.d=random-shop.example; dmarc=pass\n\n")
    assert "Display name contains a different address" in titles(analyze(raw))


def test_missing_auth_and_future_date():
    raw = ("From: Ops <ops@example.com>\nSubject: report\nDate: Mon, 1 Jan 2035 00:00:00 +0000\n"
           "Received: from a (a [8.8.4.4]) by b; Mon, 1 Dec 2026 10:00:00 +0000\n\n")
    t = titles(analyze(raw))
    assert "No authentication results" in t and "Date is in the future" in t


def test_cli_json_and_markdown(tmp_path, capsys):
    md = tmp_path / "r.md"
    assert main([str(S / "phish_credential.eml"), "--json", "--md", str(md)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"] == "Likely phishing" and data["hops"][0]["timestamp"]
    assert md.read_text().startswith("# Header analysis: Likely phishing")
    assert "## Route" in to_markdown(analyze(read("legit_newsletter.eml")))
