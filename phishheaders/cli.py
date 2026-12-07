"""phish-headers: explain whether an email's headers look spoofed or phishy. Runs offline."""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .analyzer import Report, analyze

SEV = {"high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}


def to_markdown(r: Report) -> str:
    L = [f"# Header analysis: {r.verdict} ({r.score}/100)", "",
         f"- **Subject:** {r.subject}", f"- **From:** {r.from_name} <{r.from_addr}>"]
    if r.reply_to:
        L.append(f"- **Reply-To:** {r.reply_to}")
    if r.return_path:
        L.append(f"- **Return-Path:** {r.return_path}")
    L += [f"- **Authentication:** " + (", ".join(f"{k.upper()} {v}" for k, v in r.auth.items()) or "none found"),
          f"- **Origin IP:** {r.origin_ip or 'unknown'}", "", "## Findings", ""]
    L += [f"- **[{f.severity.upper()}] {f.title}:** {f.detail}" for f in r.findings] or ["- None"]
    L += ["", "## Route", "", "| # | From | IP | By | Delay |", "|---|---|---|---|---|"]
    for h in r.hops:
        d = "" if h.delay_s is None else f"{h.delay_s:+.0f}s"
        L.append(f"| {h.index} | {h.from_host} | {h.from_ip} | {h.by_host} | {d} |")
    L += ["", "## Indicators", ""] + [f"- **{k}:** {', '.join(v) or '-'}" for k, v in r.iocs.items()]
    return "\n".join(L) + "\n"


def to_dict(r: Report) -> dict:
    d = asdict(r)
    for h in d["hops"]:
        h["timestamp"] = h["timestamp"].isoformat() if h["timestamp"] else None
    return d


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="phish-headers", description=__doc__)
    ap.add_argument("file", nargs="?", help=".eml or a text file of headers (default: stdin)")
    ap.add_argument("--org", action="append", default=[], metavar="DOMAIN", help="your own domain, to catch lookalikes of it (repeatable)")
    ap.add_argument("--json", action="store_true", help="print JSON")
    ap.add_argument("--md", metavar="PATH", help="write a Markdown report")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    a = ap.parse_args(argv)
    raw = Path(a.file).read_text(errors="replace") if a.file else sys.stdin.read()
    r = analyze(raw, org_domains=a.org)
    if a.md:
        Path(a.md).write_text(to_markdown(r))
    if a.json:
        print(json.dumps(to_dict(r), indent=2))
        return 0
    tty = sys.stdout.isatty()
    c = (lambda s, t: f"{SEV[s]}{t}\033[0m") if tty else (lambda s, t: t)
    print(f"\n  {r.verdict.upper()}  ·  risk {r.score}/100\n")
    print(f"  Subject   {r.subject}")
    print(f"  From      {r.from_name} <{r.from_addr}>")
    if r.reply_to:
        print(f"  Reply-To  {r.reply_to}")
    print(f"  Auth      " + ("  ".join(f"{k.upper()}={v}" for k, v in r.auth.items()) or "none found"))
    print(f"  Origin    {r.origin_ip or 'unknown'}  ({len(r.hops)} hops)\n")
    for f in r.findings:
        print("  " + c(f.severity, f"[{f.severity.upper():<6}] {f.title}"))
        print(f"           {f.detail}")
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
