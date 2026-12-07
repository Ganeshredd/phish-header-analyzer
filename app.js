/* phish-header-analyzer web app: a line-for-line port of phishheaders/analyzer.py. Nothing leaves the browser. */
(() => {
"use strict";
const POINTS = {high: 30, medium: 15, low: 5, info: 0};
const BRANDS = {
  microsoft: ["microsoft.com","office.com","office365.com","outlook.com","live.com","microsoftonline.com","hotmail.com"],
  office365: ["microsoft.com","office.com","office365.com"], outlook: ["outlook.com","microsoft.com"],
  paypal: ["paypal.com","paypal.me"], apple: ["apple.com","icloud.com"], google: ["google.com","gmail.com","googlemail.com","youtube.com"],
  amazon: ["amazon.com","amazon.co.uk","amazonses.com","aws.amazon.com"], netflix: ["netflix.com"], docusign: ["docusign.com","docusign.net"],
  dropbox: ["dropbox.com","dropboxmail.com"], linkedin: ["linkedin.com"], chase: ["chase.com","jpmorgan.com"], wellsfargo: ["wellsfargo.com"],
  bankofamerica: ["bankofamerica.com","bofa.com"], dhl: ["dhl.com"], fedex: ["fedex.com"], ups: ["ups.com"], usps: ["usps.com"],
  adobe: ["adobe.com"], irs: ["irs.gov"], coinbase: ["coinbase.com"],
};
const FREEMAIL = new Set(["gmail.com","googlemail.com","yahoo.com","outlook.com","hotmail.com","live.com","aol.com","icloud.com","proton.me","protonmail.com","gmx.com","mail.com","yandex.com","zoho.com"]);
const HOMO = [["rn","m"],["vv","w"],["0","o"],["1","l"],["3","e"],["5","s"],["4","a"],["7","t"],["8","b"]];
const URGENT = /\b(urgent|immediately|verify|suspend(ed)?|locked|unusual (sign[- ]in|activity)|password|invoice|payment|wire|gift ?card|action required|confirm your|final notice|expire[sd]?)\b/i;
const IPV4 = /(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])/;
const IPV6 = /\[(?:IPv6:)?([0-9a-fA-F:]{2,39}:[0-9a-fA-F:]*)\]/;
const SLD = new Set(["co","com","org","net","gov","ac","edu"]);
const $ = s => document.querySelector(s);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

/* ---------- parsing helpers ---------- */
function parseHeaders(raw) {
  const head = raw.replace(/\r\n/g, "\n").replace(/^\s+/, "").split(/\n\s*\n/)[0];
  const out = [];
  for (const line of head.split("\n")) {
    if (/^[ \t]/.test(line) && out.length) out[out.length - 1][1] += " " + line.trim();
    else { const i = line.indexOf(":"); if (i > 0) out.push([line.slice(0, i).trim().toLowerCase(), line.slice(i + 1).trim()]); }
  }
  return {all: k => out.filter(h => h[0] === k.toLowerCase()).map(h => h[1].replace(/\s+/g, " ")), get(k) { return this.all(k)[0] || ""; }};
}
function parseAddr(v) {
  v = (v || "").trim(); if (!v) return ["", ""];
  const m = v.match(/^(.*?)<([^>]*)>\s*$/);
  if (m) return [m[1].trim().replace(/^"(.*)"$/, "$1").trim(), m[2].trim()];
  const e = v.match(/[\w.+'-]+@[\w.-]+/); return ["", e ? e[0] : v];
}
const domainOf = a => { a = (a || "").trim().replace(/^<|>$/g, "").toLowerCase(); return a.includes("@") ? a.split("@").pop().replace(/[.>]+$/, "") : ""; };
function orgDomain(d) {
  const p = (d || "").toLowerCase().replace(/^\.+|\.+$/g, "").split(".").filter(Boolean);
  if (p.length >= 3 && p[p.length - 1].length === 2 && SLD.has(p[p.length - 2])) return p.slice(-3).join(".");
  return p.slice(-2).join(".");
}
function ipKind(ip) {
  if (!ip) return "";
  if (ip.includes(":")) { const l = ip.toLowerCase(); return l === "::1" ? "loopback" : /^(fc|fd|fe8)/.test(l) ? "private" : /^2001:db8/.test(l) ? "public" : "public"; }
  const [a, b, c] = ip.split(".").map(Number);
  if (a === 192 && b === 0 && c === 2 || a === 198 && b === 51 && c === 100 || a === 203 && b === 0 && c === 113) return "public"; // documentation ranges
  if (a === 127) return "loopback";
  if (a === 10 || a === 172 && b >= 16 && b <= 31 || a === 192 && b === 168 || a === 169 && b === 254 || a === 100 && b >= 64 && b <= 127) return "private";
  if (a === 0 || a >= 224) return "reserved";
  return "public";
}
function lev(a, b) {
  let prev = Array.from({length: b.length + 1}, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) cur.push(Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] !== b[j - 1])));
    prev = cur;
  }
  return prev[b.length];
}
const deglyph = s => HOMO.reduce((t, [a, b]) => t.split(a).join(b), s);
function lookalike(domain, extra = {}) {
  const d = orgDomain(domain); if (!d) return null;
  const label = d.split(".")[0], brands = {...BRANDS, ...extra};
  for (const legit of Object.values(brands)) if (legit.includes(d) || legit.some(l => domain === l || domain.endsWith("." + l))) return null;
  if (domain.startsWith("xn--") || domain.includes(".xn--")) return ["unknown", "uses punycode (internationalised characters that can imitate Latin letters)"];
  const flat = label.replace(/-/g, ""), g = deglyph(flat);
  for (const brand of Object.keys(brands)) {
    if (g === brand && flat !== brand) return [brand, `swaps characters to imitate '${brand}' (${label})`];
    if (brand.length >= 4 && g.includes(brand) && g !== brand) return [brand, `${flat.includes(brand) ? "embeds the name" : "embeds a disguised spelling of"} '${brand}' in a domain that doesn't belong to it`];
    if (brand.length >= 5 && lev(flat, brand) === 1) return [brand, `is one character away from '${brand}'`];
  }
  return null;
}
const parseDate = s => { if (!s) return null; const t = Date.parse(s.replace(/\([^)]*\)/g, "").trim()); return isNaN(t) ? null : new Date(t); };
function parseReceived(v) {
  const semi = v.lastIndexOf(";"), body = semi >= 0 ? v.slice(0, semi) : v, date = semi >= 0 ? v.slice(semi + 1) : "";
  const h = {from_host: "", from_ip: "", by_host: "", protocol: "", ts: parseDate(date), raw: v};
  let m = body.match(/\bfrom\s+(\S+)/i); if (m) h.from_host = m[1].replace(/^[(\[]+|[)\]]+$/g, "");
  const fromClause = body.split(/\bby\b/i)[0];
  m = fromClause.match(IPV4) || fromClause.match(IPV6); if (m) h.from_ip = m[1];
  m = body.match(/\bby\s+(\S+)/i); if (m) h.by_host = m[1].replace(/^[(\[]+|[)\];]+$/g, "");
  m = body.match(/\bwith\s+([A-Za-z0-9_-]+)/i); if (m) h.protocol = m[1];
  return h;
}
function parseAuth(v) {
  const res = {}, det = {};
  for (const m of v.matchAll(/\b(spf|dkim|dmarc|compauth)\s*=\s*([a-z]+)([^;]*)/gi)) {
    const k = m[1].toLowerCase(); if (k === "dkim" && res.dkim === "pass") continue;
    res[k] = m[2].toLowerCase(); const p = (m[3].match(/(?:header|smtp)\.[a-z]+=\S+/gi) || []).join(" "); if (p) det[k] = p;
  }
  return [res, det];
}

/* ---------- analysis (mirrors analyzer.analyze) ---------- */
function analyze(raw, orgDomains = []) {
  const H = parseHeaders(raw), r = {findings: []};
  r.subject = H.get("Subject"); r.date = H.get("Date"); r.message_id = H.get("Message-ID");
  [r.from_name, r.from_addr] = parseAddr(H.get("From")); r.from_addr = r.from_addr.toLowerCase();
  r.reply_to = H.get("Reply-To") ? parseAddr(H.get("Reply-To").split(",")[0])[1].toLowerCase() : "";
  r.return_path = parseAddr(H.get("Return-Path"))[1].toLowerCase();
  const hops = H.all("Received").map(parseReceived).reverse();
  let prev = null;
  hops.forEach((h, i) => { h.index = i + 1; h.delay = prev && prev.ts && h.ts ? (h.ts - prev.ts) / 1000 : null; h.kind = ipKind(h.from_ip); if (h.ts) prev = h; });
  r.hops = hops; r.origin_ip = (hops.find(h => h.kind === "public") || {}).from_ip || "";
  r.auth = {}; r.auth_detail = {}; r.auth_source = "";
  const ars = H.all("Authentication-Results"), arc = H.all("ARC-Authentication-Results");
  if (ars.length) { [r.auth, r.auth_detail] = parseAuth(ars[0]); r.auth_source = "Authentication-Results"; }
  else if (arc.length) { [r.auth, r.auth_detail] = parseAuth(arc[0]); r.auth_source = "ARC-Authentication-Results"; }
  if (!("spf" in r.auth) && H.get("Received-SPF")) { r.auth.spf = H.get("Received-SPF").split(/\s/)[0].toLowerCase(); r.auth_source ||= "Received-SPF"; }
  r.dkim_domains = [...new Set(H.all("DKIM-Signature").flatMap(v => [...v.matchAll(/\bd=([^;\s]+)/g)].map(m => m[1].toLowerCase())))].sort();
  const extra = {}; for (const d of orgDomains) { const o = orgDomain(d); if (o) extra[o.split(".")[0].replace(/-/g, "")] = [o]; }
  checks(r, H, extra);
  r.score = Math.min(100, r.findings.reduce((s, f) => s + POINTS[f.sev], 0));
  const high = r.findings.some(f => f.sev === "high");
  r.verdict = r.score >= 45 || (high && r.score >= 30) ? "Likely phishing" : r.score >= 15 ? "Suspicious" : "No strong warning signs";
  const ord = {high: 0, medium: 1, low: 2, info: 3}; r.findings.sort((a, b) => ord[a.sev] - ord[b.sev]);
  r.iocs = {
    ips: [...new Set(hops.filter(h => h.kind === "public").map(h => h.from_ip))].sort(),
    domains: [...new Set([r.from_addr, r.reply_to, r.return_path].map(domainOf).filter(Boolean))].sort(),
    addresses: [...new Set([r.from_addr, r.reply_to, r.return_path].filter(Boolean))].sort(),
  };
  return r;
}
function checks(r, H, extra) {
  const add = (sev, title, detail) => r.findings.push({sev, title, detail});
  const fromDom = domainOf(r.from_addr), fromOrg = orgDomain(fromDom);
  if (!r.from_addr) add("high", "No valid From address", "The From header is missing or unparseable.");
  const {spf, dkim, dmarc} = r.auth;
  if (!Object.keys(r.auth).length) add("medium", "No authentication results", "No Authentication-Results header was found, so SPF/DKIM/DMARC can't be confirmed. Copy the full headers from your mail client (\"Show original\"), not just the visible fields.");
  else {
    if (dmarc === "fail" || dmarc === "permerror") add("high", "DMARC failed", `The sender's domain (${fromDom}) does not authorise this message. This is the strongest single sign the From address is spoofed.`);
    else if (!dmarc || dmarc === "none" || dmarc === "temperror") add("medium", "No DMARC result", "The receiving server did not report a DMARC pass for the From domain.");
    else add("info", "DMARC passed", "The From domain is authenticated by SPF or DKIM and aligned.");
    if (spf === "fail" || spf === "softfail") add(dmarc === "pass" ? "medium" : "high", `SPF ${spf}`, "The sending server's IP is not authorised to send for the envelope sender domain.");
    else if (!spf || ["none","neutral","permerror","temperror"].includes(spf)) add("low", `SPF ${spf || "missing"}`, "SPF could not confirm the sending server.");
    if (dkim === "fail" || dkim === "permerror") add("medium", "DKIM signature failed", "The message was altered after signing, or the signature is forged.");
    else if (!dkim || dkim === "none") add("low", "No DKIM signature", "Nothing cryptographically ties the message to a domain.");
    else if (dkim === "pass" && fromOrg && r.dkim_domains.length && !r.dkim_domains.some(d => orgDomain(d) === fromOrg))
      add("low", "DKIM domain not aligned", `DKIM passed for ${r.dkim_domains.join(", ")}, not for the From domain ${fromDom}. Common with mailing services, but it means DKIM doesn't vouch for the From address.`);
  }
  if (r.reply_to && orgDomain(domainOf(r.reply_to)) !== fromOrg)
    add(FREEMAIL.has(domainOf(r.reply_to)) ? "high" : "medium", "Reply-To goes somewhere else", `Replies go to ${r.reply_to}, not ${r.from_addr}. A classic trick to harvest responses.`);
  if (r.return_path && fromOrg && orgDomain(domainOf(r.return_path)) !== fromOrg)
    add("low", "Envelope sender differs from From", `Return-Path is ${r.return_path}. Normal for newsletters and ticketing systems; suspicious when combined with other signs.`);
  const name = (r.from_name || "").toLowerCase(), emb = name.match(/[\w.+-]+@[\w-]+(\.[\w-]+)+/);
  if (emb && emb[0] !== r.from_addr) add("high", "Display name contains a different address", `The name shows "${emb[0]}" but the real sender is ${r.from_addr}.`);
  const flatName = name.replace(/[^a-z0-9]/g, "");
  for (const [brand, legit] of Object.entries(BRANDS)) {
    if (flatName.includes(brand) && !legit.map(orgDomain).includes(fromOrg)) {
      add(FREEMAIL.has(fromDom) || lookalike(fromDom) ? "high" : "medium", `Display name claims to be ${brand[0].toUpperCase() + brand.slice(1)}`, `"${r.from_name}" is sent from ${fromDom}, which is not a ${brand[0].toUpperCase() + brand.slice(1)} domain.`);
      break;
    }
  }
  const la = lookalike(fromDom, extra);
  if (la) add("high", "Lookalike sender domain", `${fromDom} ${la[1]}.`);
  if (r.reply_to) { const la2 = lookalike(domainOf(r.reply_to), extra); if (la2 && !la) add("high", "Lookalike Reply-To domain", `${domainOf(r.reply_to)} ${la2[1]}.`); }
  const mid = domainOf(r.message_id.replace(/^<|>$/g, ""));
  if (mid && fromOrg && orgDomain(mid) !== fromOrg && !/(outlook\.com|google\.com|mail\.gmail\.com|amazonses\.com)$/.test(mid)) add("info", "Message-ID from another domain", `Message-ID was generated by ${mid}.`);
  if (URGENT.test(r.subject || "")) add("low", "Pressure language in subject", `"${r.subject}" uses urgency or account/payment wording.`);
  const mailer = H.get("X-Mailer") || H.get("User-Agent");
  if (/phpmailer|swiftmailer|sendblaster|mass ?mail/i.test(mailer)) add("low", "Bulk-mail script", `Sent with ${mailer.trim()}, common in phishing kits.`);
  const back = r.hops.find(h => h.delay != null && h.delay < -60);
  if (back) add("medium", "Timestamps go backwards", `Hop ${back.index} is stamped earlier than the hop before it. Clock skew, or forged Received headers.`);
  const slow = r.hops.find(h => h.delay != null && h.delay > 3600);
  if (slow) add("low", "Long delay in transit", `Hop ${slow.index} took ${(slow.delay / 3600).toFixed(1)} h. Often greylisting or a queued spam run.`);
  if (r.hops.length && !r.origin_ip) add("info", "No public origin IP", "Every relay in the chain uses a private or unknown address.");
  const sent = parseDate(r.date), last = [...r.hops].reverse().find(h => h.ts)?.ts || new Date();
  if (sent && (sent - last) / 1000 > 3600) add("medium", "Date is in the future", `The Date header (${r.date}) is later than the time it was received.`);
}

/* ---------- rendering ---------- */
const fmtDelay = s => s == null ? "" : Math.abs(s) < 60 ? `${s >= 0 ? "+" : "−"}${Math.round(Math.abs(s))}s` : Math.abs(s) < 3600 ? `${s >= 0 ? "+" : "−"}${Math.round(Math.abs(s) / 60)}m` : `${s >= 0 ? "+" : "−"}${(Math.abs(s) / 3600).toFixed(1)}h`;
const badge = (k, v) => { const ok = v === "pass", bad = ["fail","softfail","permerror"].includes(v); return `<div class="auth ${ok ? "ok" : bad ? "bad" : "meh"}"><b>${k.toUpperCase()}</b><span>${esc(v || "not found")}</span></div>`; };
let LAST = null;
function render(r) {
  LAST = r;
  const cls = r.verdict === "Likely phishing" ? "bad" : r.verdict === "Suspicious" ? "meh" : "ok";
  const fromOrg = orgDomain(domainOf(r.from_addr));
  const row = (label, val, flag) => val ? `<tr><th>${label}</th><td><span class="mono">${esc(val)}</span>${flag ? ` <span class="flag">${flag}</span>` : ""}</td></tr>` : "";
  const counts = ["high","medium","low"].map(s => r.findings.filter(f => f.sev === s).length);
  $("#out").innerHTML = `
  <div class="verdict ${cls}">
    <div class="gauge" style="--v:${r.score}"><svg viewBox="0 0 120 70" aria-hidden="true"><path d="M10 64 A50 50 0 0 1 110 64" class="track"/><path d="M10 64 A50 50 0 0 1 110 64" class="fill" pathLength="100" style="stroke-dasharray:${r.score} 100"/></svg><b>${r.score}</b><span>risk / 100</span></div>
    <div><span class="kick">Verdict</span><h2>${esc(r.verdict)}</h2>
      <p>${counts[0]} high · ${counts[1]} medium · ${counts[2]} low signal${counts[2] === 1 ? "" : "s"}${r.subject ? ` · <i>${esc(r.subject)}</i>` : ""}</p></div>
  </div>
  <div class="grid">
    <section class="card"><h3>Authentication <small>${esc(r.auth_source || "none found")}</small></h3>
      <div class="auths">${badge("spf", r.auth.spf)}${badge("dkim", r.auth.dkim)}${badge("dmarc", r.auth.dmarc)}</div>
      ${Object.entries(r.auth_detail).map(([k, v]) => `<p class="mono small">${k}: ${esc(v)}</p>`).join("")}
      ${r.dkim_domains.length ? `<p class="mono small">DKIM-Signature d=${esc(r.dkim_domains.join(", "))}</p>` : ""}
    </section>
    <section class="card"><h3>Who it claims to be</h3>
      <table class="id">
        ${row("Display name", r.from_name)}
        ${row("From", r.from_addr)}
        ${row("Reply-To", r.reply_to, r.reply_to && orgDomain(domainOf(r.reply_to)) !== fromOrg ? "different domain" : "")}
        ${row("Return-Path", r.return_path, r.return_path && orgDomain(domainOf(r.return_path)) !== fromOrg ? "not aligned" : "")}
        ${row("Message-ID", r.message_id)}
        ${row("Origin IP", r.origin_ip)}
      </table>
    </section>
  </div>
  <section class="card"><h3>What we found</h3>
    <ul class="findings">${r.findings.map(f => `<li class="${f.sev}"><span class="sev">${f.sev}</span><div><b>${esc(f.title)}</b><p>${esc(f.detail)}</p></div></li>`).join("") || "<li class='info'><div><b>Nothing to report</b></div></li>"}</ul>
  </section>
  <section class="card"><h3>Route <small>${r.hops.length} hop${r.hops.length === 1 ? "" : "s"}, oldest first</small></h3>
    <ol class="route">${r.hops.map(h => `<li class="${h.delay != null && h.delay < -60 ? "back" : ""}">
      <span class="dot"></span><div class="hop"><div class="hl"><b>${esc(h.from_host || "(no from)")}</b>${h.from_ip ? `<span class="ip ${h.kind}">${esc(h.from_ip)} · ${h.kind}</span>` : ""}</div>
      <div class="mono small">→ ${esc(h.by_host || "?")}${h.protocol ? ` · ${esc(h.protocol)}` : ""}${h.ts ? ` · ${esc(h.ts.toISOString().replace("T", " ").slice(0, 19))} UTC` : ""}</div></div>
      <span class="delay">${fmtDelay(h.delay)}</span></li>`).join("") || "<li><div class='hop'>No Received headers found.</div></li>"}</ol>
  </section>
  <section class="card"><h3>Indicators <small>for blocklists and tickets</small></h3>
    <div class="iocs">${Object.entries(r.iocs).map(([k, v]) => `<div><b>${k}</b><p class="mono">${v.map(esc).join("<br>") || "–"}</p></div>`).join("")}</div>
    <div class="row"><button class="btn" id="copyIoc">Copy indicators</button><button class="btn" id="dlMd">Download report (.md)</button></div>
  </section>`;
  $("#out").hidden = false;
  $("#copyIoc").onclick = e => { navigator.clipboard?.writeText(Object.entries(r.iocs).map(([k, v]) => `# ${k}\n${v.join("\n")}`).join("\n\n")).then(() => { e.target.textContent = "Copied ✓"; setTimeout(() => e.target.textContent = "Copy indicators", 1600); }); };
  $("#dlMd").onclick = () => {
    const L = [`# Header analysis: ${r.verdict} (${r.score}/100)`, "", `- **Subject:** ${r.subject}`, `- **From:** ${r.from_name} <${r.from_addr}>`];
    if (r.reply_to) L.push(`- **Reply-To:** ${r.reply_to}`); if (r.return_path) L.push(`- **Return-Path:** ${r.return_path}`);
    L.push(`- **Authentication:** ${Object.entries(r.auth).map(([k, v]) => `${k.toUpperCase()} ${v}`).join(", ") || "none found"}`, `- **Origin IP:** ${r.origin_ip || "unknown"}`, "", "## Findings", "");
    r.findings.forEach(f => L.push(`- **[${f.sev.toUpperCase()}] ${f.title}:** ${f.detail}`));
    L.push("", "## Route", "", "| # | From | IP | By | Delay |", "|---|---|---|---|---|");
    r.hops.forEach(h => L.push(`| ${h.index} | ${h.from_host} | ${h.from_ip} | ${h.by_host} | ${h.delay == null ? "" : (h.delay >= 0 ? "+" : "") + Math.round(h.delay) + "s"} |`));
    L.push("", "## Indicators", "", ...Object.entries(r.iocs).map(([k, v]) => `- **${k}:** ${v.join(", ") || "-"}`));
    const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([L.join("\n") + "\n"], {type: "text/markdown"})); a.download = "header-analysis.md"; a.click();
  };
  $("#out").scrollIntoView({behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start"});
}

const go = () => {
  const raw = $("#raw").value; if (!raw.trim()) { $("#hint").textContent = "Paste headers first."; return; }
  const orgs = $("#org").value.split(/[\s,]+/).filter(Boolean);
  $("#hint").textContent = ""; render(analyze(raw, orgs));
};
$("#run").addEventListener("click", go);
$("#raw").addEventListener("keydown", e => { if ((e.metaKey || e.ctrlKey) && e.key === "Enter") go(); });
document.querySelectorAll("[data-sample]").forEach(b => b.addEventListener("click", async () => {
  $("#raw").value = await (await fetch("samples/" + b.dataset.sample)).text();
  $("#org").value = b.dataset.org || "";
  go();
}));
$("#file").addEventListener("change", async e => { const f = e.target.files[0]; if (f) { $("#raw").value = await f.text(); go(); } e.target.value = ""; });
window.phishHeaders = {analyze, lookalike, orgDomain};
})();
