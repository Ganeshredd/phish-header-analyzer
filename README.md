<div align="center">

# phish-header-analyzer

**Is this email really from who it says?**

Paste raw email headers and get a plain-English verdict covering SPF, DKIM and DMARC,<br>lookalike domains, Reply-To tricks and the full delivery route.

[**Live dashboard →**](https://ganeshredd.github.io/phish-header-analyzer/) &nbsp;·&nbsp; [What it checks](#what-it-checks) &nbsp;·&nbsp; [CLI](#command-line) &nbsp;·&nbsp; [Finding headers](#where-to-find-the-raw-headers)

![tests](https://github.com/Ganeshredd/phish-header-analyzer/actions/workflows/ci.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.10%2B-8b5cf6)
![deps](https://img.shields.io/badge/dependencies-none-10b981)
![privacy](https://img.shields.io/badge/runs-100%25%20offline-0ea5e9)
![license](https://img.shields.io/badge/license-MIT-f97316)

<img src="docs/screenshot.png" alt="Dashboard for a credential-phishing sample: Likely phishing, 100/100, with SPF softfail, a Microsoft lookalike domain and a Gmail Reply-To" width="860">

</div>

## Why

Most "is this phishing?" questions end up in a SOC queue or with a confused colleague. The answer is usually in the headers, but they are hard to read: a dozen `Received` lines in reverse order, results buried in `Authentication-Results`, and tricks that look fine at a glance (`micros0ft`, a Gmail Reply-To, "PayPal" as a display name).

This tool reads the headers the way an analyst would, then explains each signal in one sentence. It works for people reporting a suspicious email and for analysts triaging one.

## What it checks

| Area | Signals |
|---|---|
| **Authentication** | SPF, DKIM and DMARC results recorded by *your* receiving server (the top-most `Authentication-Results`, with ARC and `Received-SPF` as fallbacks). Also flags DKIM that passes for a different domain than the From address. |
| **Identity** | Reply-To pointing elsewhere (worse if it's a free webmail address), Return-Path alignment, a brand name in the display name sent from a non-brand domain, an email address hidden in the display name, and Message-ID domain mismatch |
| **Lookalike domains** | Character swaps (`paypa1`, `rnicrosoft`, `micros0ft`), brand names inside unrelated domains (`paypal-secure-login`), one-letter typos (`netflx`), punycode. Pass `--org yourcompany.com` to catch **impostors of your own domain** (BEC). |
| **Delivery route** | Rebuilds the hop-by-hop path oldest first, finds the first public origin IP, and flags timestamps that run backwards or stall for over an hour |
| **Content hints** | Pressure language in the subject, and bulk-mail scripts such as PHPMailer |

Each signal is weighted (high 30 · medium 15 · low 5) into a 0–100 risk score with one of three verdicts: **Likely phishing**, **Suspicious** or **No strong warning signs**. The output also lists **indicators** (public IPs, domains, addresses) ready for a blocklist or ticket.

> **Note:** a DMARC pass does not mean the email is safe. In the BEC sample, the attacker owns `contoso-corp.example`, so SPF, DKIM and DMARC all pass. The lookalike domain and the Outlook.com Reply-To still give it away.

## Web app

Open the **[live dashboard](https://ganeshredd.github.io/phish-header-analyzer/)**, then paste headers, open an `.eml` file, or try one of the three samples (credential phish, CEO fraud, legitimate newsletter).

| Panel | What it shows |
|---|---|
| **Verdict** | A risk gauge (0–100), the verdict, and who the email claims to be |
| **KPIs** | Authentication passes, red flags, relay count with transit time, and the origin IP |
| **Authentication** | SPF, DKIM and DMARC tiles with the exact `header.*` and `smtp.*` values |
| **Where the risk comes from** | Signal points split by area (authentication, identity, routing, content) and severity |
| **Signals** | Every finding with a plain-English explanation, filterable by severity |
| **Identity alignment** | From, display name, Reply-To, Return-Path, DKIM signer and Message-ID, each marked aligned or not |
| **Indicators** | Public IPs, domains and addresses, each with a copy button |
| **Delivery route** | A hop-by-hop timeline with a delay bar per hop. Backwards timestamps are shown in red. |
| **Raw headers** | The original headers with the key fields highlighted |

- **Nothing is sent anywhere.** There are no DNS lookups or API calls, and analysis happens in the page.
- Add your company domain to catch lookalikes of it.
- Light and dark themes are included. Download the analysis as a Markdown report for a ticket.

## Command line

Uses the Python standard library only.

```bash
git clone https://github.com/Ganeshredd/phish-header-analyzer && cd phish-header-analyzer
pip install -e .

phish-headers samples/bec_lookalike.eml --org contoso.example
pbpaste | phish-headers                     # or read headers from stdin
phish-headers suspicious.eml --json         # machine-readable
phish-headers suspicious.eml --md report.md # for the ticket
```

```
  LIKELY PHISHING  ·  risk 65/100

  Subject   Quick favor - wire needed before 3pm
  From      Dana Whitfield <dana.whitfield@contoso-corp.example>
  Reply-To  dana.whitfield.ceo@outlook.com
  Auth      SPF=pass  DKIM=pass  DMARC=pass
  Origin    198.51.100.140  (2 hops)

  [HIGH  ] Reply-To goes somewhere else
           Replies go to dana.whitfield.ceo@outlook.com, not dana.whitfield@contoso-corp.example. A classic trick to harvest responses.
  [HIGH  ] Lookalike sender domain
           contoso-corp.example embeds the name 'contoso' in a domain that doesn't belong to it.
  [LOW   ] Pressure language in subject
           "Quick favor - wire needed before 3pm" uses urgency or account/payment wording.
```

## Where to find the raw headers

| Client | Steps |
|---|---|
| **Gmail** | Open the email → ⋮ → *Show original* → copy everything |
| **Outlook (web)** | Open the email → ⋯ → *View* → *View message source* |
| **Outlook (desktop)** | File → *Properties* → copy the *Internet headers* box |
| **Apple Mail** | View → Message → *All Headers*, or drag the message out and open the `.eml` |

## Project layout

```
phishheaders/  analyzer.py (all checks) · cli.py
tests/         pytest suite: samples, lookalike rules, helpers, CLI
samples/       synthetic .eml headers using reserved example domains and documentation IP ranges
index.html · app.js · dashboard.css   the web dashboard (a line-for-line port of analyzer.py), served by GitHub Pages
```

CI runs the tests on Python 3.10 and 3.13 and runs the CLI against every sample. During development, the web app's verdicts and scores were checked against the Python version on every sample.

## Limitations

- It trusts the top-most `Authentication-Results` header, which your own server should add. Headers forwarded as an attachment or edited by hand can mislead it.
- It does no live DNS or reputation lookups, by design, so it can run offline and private. Indicators are listed so you can check them in your own tools.
- The brand list is short and US-focused, and lookalike detection uses heuristics. Treat the verdict as triage, not proof.

## Feedback and related tools

Found an issue or have an improvement idea? Open a [GitHub issue](https://github.com/Ganeshredd/phish-header-analyzer/issues). If this tool is useful, a star helps other practitioners discover it.

Related: [vuln-triage](https://github.com/Ganeshredd/vuln-triage) — exploit-aware vulnerability prioritization.

## License

MIT © Venkataganesh Reddy Annapureddy · [Portfolio](https://ganeshredd.github.io/) · [LinkedIn](https://www.linkedin.com/in/ganesh-reddy34/)
