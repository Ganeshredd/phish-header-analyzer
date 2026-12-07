/* phish-header-analyzer dashboard: a line-for-line port of phishheaders/analyzer.py. Nothing leaves the browser. */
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


/* ---------- dashboard ---------- */
const RM = matchMedia("(prefers-reduced-motion: reduce)").matches;
const tip = $("#tip");
const SEVC = {high: "var(--p1)", medium: "var(--p2)", low: "var(--p3)"};
const SEVL = {high: "High", medium: "Medium", low: "Low", info: "Info"};
const ICON = {
  ok: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m5 12 5 5 9-10"/></svg>`,
  bad: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg>`,
  warn: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l9 16H3z"/><path d="M12 10v4M12 17h.01"/></svg>`,
  na: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 12h12"/></svg>`,
  copy: `<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/></svg>`,
};
function category(t) {
  if (/^(DMARC|SPF|DKIM|No DKIM|No authentication|No DMARC)/.test(t)) return "Authentication";
  if (/^(Timestamps|Long delay|No public origin|Date is in the future)/.test(t)) return "Routing";
  if (/^(Pressure|Bulk-mail)/.test(t)) return "Content";
  return "Identity";
}
let LAST = null, RAW = "", sevFilter = "all";
const fmtDelay = s => s == null ? "–" : Math.abs(s) < 60 ? `${s < 0 ? "−" : "+"}${Math.round(Math.abs(s))}s` : Math.abs(s) < 3600 ? `${s < 0 ? "−" : "+"}${Math.round(Math.abs(s) / 60)}m` : `${s < 0 ? "−" : "+"}${(Math.abs(s) / 3600).toFixed(1)}h`;
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
function showTip(e, html) { tip.innerHTML = html; tip.hidden = false; const r = tip.getBoundingClientRect(); let x = e.clientX + 14, y = e.clientY + 14; if (x + r.width > innerWidth - 8) x = e.clientX - r.width - 14; if (y + r.height > innerHeight - 8) y = e.clientY - r.height - 14; tip.style.left = x + "px"; tip.style.top = y + "px"; }

function gauge(score, cls) {
  // 240° arc gauge with three zones
  const R = 80, cx = 95, cy = 95, a0 = 150, sweep = 240, L = 2 * Math.PI * R * sweep / 360;
  const pt = a => [cx + R * Math.cos(a * Math.PI / 180), cy + R * Math.sin(a * Math.PI / 180)];
  const [x0, y0] = pt(a0), [x1, y1] = pt(a0 + sweep);
  const d = `M${x0.toFixed(1)} ${y0.toFixed(1)} A${R} ${R} 0 1 1 ${x1.toFixed(1)} ${y1.toFixed(1)}`;
  const col = cls === "bad" ? "var(--p1)" : cls === "meh" ? "var(--p3)" : "var(--good)";
  const ticks = [15, 45].map(v => { const [a, b] = pt(a0 + sweep * v / 100), [c, e] = [cx + (R + 10) * Math.cos((a0 + sweep * v / 100) * Math.PI / 180), cy + (R + 10) * Math.sin((a0 + sweep * v / 100) * Math.PI / 180)]; const [f, g] = [cx + (R - 10) * Math.cos((a0 + sweep * v / 100) * Math.PI / 180), cy + (R - 10) * Math.sin((a0 + sweep * v / 100) * Math.PI / 180)]; return `<line class="g-tick" x1="${f.toFixed(1)}" y1="${g.toFixed(1)}" x2="${c.toFixed(1)}" y2="${e.toFixed(1)}"/>`; }).join("");
  return `<div class="gauge" role="img" aria-label="Risk ${score} out of 100"><svg viewBox="0 0 190 165"><path class="g-bg" d="${d}"/><path class="g-fill" d="${d}" stroke="${col}" style="stroke-dasharray:${(L * score / 100).toFixed(1)} ${L.toFixed(1)}"/>${ticks}</svg><div class="g-num"><b>${score}</b><span>risk / 100</span></div></div>`;
}

function render(r) {
  LAST = r; sevFilter = "all";
  const cls = r.verdict === "Likely phishing" ? "bad" : r.verdict === "Suspicious" ? "meh" : "ok";
  const fromDom = domainOf(r.from_addr), fromOrg = orgDomain(fromDom);
  const cnt = s => r.findings.filter(f => f.sev === s).length;
  const passes = ["spf", "dkim", "dmarc"].filter(k => r.auth[k] === "pass").length;
  const timed = r.hops.filter(h => h.ts), transit = timed.length > 1 ? (timed[timed.length - 1].ts - timed[0].ts) / 1000 : null;
  $("#input").hidden = true; $("#out").hidden = false; $("#exports").hidden = false;
  $("#title").textContent = r.verdict;
  $("#status").textContent = r.subject ? `“${r.subject}”` : "No subject";

  $("#vcard").className = "card verdict " + cls;
  $("#vcard").innerHTML = gauge(r.score, cls) + `<div>
    <span class="v-label">${cls === "ok" ? ICON.ok : ICON.warn}${cls === "bad" ? "High risk" : cls === "meh" ? "Needs a closer look" : "Low risk"}</span>
    <h2>${esc(r.verdict)}</h2>
    <div class="v-meta">
      <span><b>From</b> ${esc(r.from_name || "")} <span class="mono">&lt;${esc(r.from_addr || "unknown")}&gt;</span></span>
      ${r.reply_to ? `<span><b>Reply-To</b> <span class="mono">${esc(r.reply_to)}</span></span>` : ""}
      <span><b>Signals</b> ${cnt("high")} high · ${cnt("medium")} medium · ${cnt("low")} low</span>
    </div></div>`;

  $("#kpis").innerHTML = [
    ["Authentication", `${passes}/3`, passes === 3 ? "SPF, DKIM and DMARC pass" : `${3 - passes} not passing`],
    ["Red flags", String(cnt("high") + cnt("medium")), `${cnt("high")} high · ${cnt("medium")} medium`],
    ["Relays", String(r.hops.length), transit == null ? "no timestamps" : transit < 0 ? "timestamps out of order" : `${fmtDelay(transit).replace("+", "")} end to end`],
    ["Origin IP", r.origin_ip || "unknown", r.origin_ip ? "first public sender" : "no public IP found", true],
  ].map(([l, v, s, sm]) => `<div class="kpi"><span class="k-label">${l}</span><b class="${sm ? "sm" : ""}">${esc(v)}</b><span class="k-sub">${esc(s)}</span></div>`).join("");

  // authentication
  const what = {spf: "Sending server allowed?", dkim: "Signed and untampered?", dmarc: "From domain authorised?"};
  $("#authSrc").textContent = r.auth_source ? `As recorded by your mail server (${r.auth_source})` : "No authentication results found in these headers";
  $("#auth").innerHTML = `<div class="auths">${["spf", "dkim", "dmarc"].map(k => {
    const v = r.auth[k], c = v === "pass" ? "ok" : ["fail", "softfail", "permerror"].includes(v) ? "bad" : "meh";
    return `<div class="auth ${c}"><div class="a-top">${k.toUpperCase()}</div><div class="a-res">${ICON[c === "meh" ? "na" : c]}${esc(v || "missing")}</div><div class="a-what">${what[k]}</div></div>`;
  }).join("")}</div><div class="auth-det">${Object.entries(r.auth_detail).map(([k, v]) => `<span>${k}: ${esc(v)}</span>`).join("")}${r.dkim_domains.length ? `<span>DKIM-Signature d=${esc(r.dkim_domains.join(", "))}</span>` : ""}</div>`;

  // breakdown
  const cats = ["Authentication", "Identity", "Routing", "Content"], hint = {Authentication: "SPF · DKIM · DMARC", Identity: "From, Reply-To, domains", Routing: "Relays and timestamps", Content: "Subject and mailer"};
  const pts = {}; for (const c of cats) pts[c] = {high: 0, medium: 0, low: 0};
  for (const f of r.findings) if (POINTS[f.sev]) pts[category(f.title)][f.sev] += POINTS[f.sev];
  const totalRaw = r.findings.reduce((s, f) => s + POINTS[f.sev], 0), maxCat = Math.max(30, ...cats.map(c => pts[c].high + pts[c].medium + pts[c].low));
  $("#breakdown").innerHTML = `<div class="bd">${cats.map(c => { const t = pts[c].high + pts[c].medium + pts[c].low;
    return `<div class="bdrow"><span class="nm">${c}<small>${hint[c]}</small></span><span class="track" role="img" aria-label="${c}: ${t} points">${["high", "medium", "low"].map(s => pts[c][s] ? `<i style="width:${pts[c][s] / maxCat * 100}%;background:${SEVC[s]}" data-c="${c}" data-s="${s}" data-v="${pts[c][s]}"></i>` : "").join("")}</span><span class="pts">${t}</span></div>`; }).join("")}</div>
    <div class="bd-total"><span>Total signal points${totalRaw > 100 ? " (score caps at 100)" : ""}</span><b>${totalRaw}</b></div>`;
  $("#breakdown").querySelectorAll(".track i").forEach(el => { el.addEventListener("pointerenter", e => showTip(e, `<b>${el.dataset.c}</b>${el.dataset.v} points from ${el.dataset.s} signals`)); el.addEventListener("pointermove", e => showTip(e, tip.innerHTML)); el.addEventListener("pointerleave", () => tip.hidden = true); });

  renderFindings();

  // identity
  const row = (k, v, sub, status, anchor) => `<div class="idrow ${anchor ? "anchor" : ""}"><span class="k">${k}</span><span class="v">${esc(v || "–")}${sub ? `<small>${esc(sub)}</small>` : ""}</span>${status}</div>`;
  const st = (c, t) => `<span class="st ${c}">${ICON[c === "warn" ? "warn" : c]}${t}</span>`;
  const align = d => !d ? st("na", "Not present") : orgDomain(d) === fromOrg ? st("ok", "Aligned") : st(FREEMAIL.has(d) ? "bad" : "warn", FREEMAIL.has(d) ? "Free webmail" : "Different domain");
  const la = lookalike(fromDom, Object.fromEntries(currentOrgs().map(d => [orgDomain(d).split(".")[0].replace(/-/g, ""), [orgDomain(d)]])));
  const brand = r.findings.find(f => /^Display name/.test(f.title));
  $("#ident").innerHTML = `<div class="idgrid">
    ${row("From", r.from_addr, la ? `Lookalike: ${la[1]}` : "The address the reader sees", la ? st("bad", "Lookalike") : st("ok", "Anchor"), true)}
    ${row("Display name", r.from_name || "(none)", brand ? brand.detail : "", brand ? st(brand.sev === "high" ? "bad" : "warn", "Impersonation") : st(r.from_name ? "ok" : "na", r.from_name ? "No brand claim" : "Not set"))}
    ${row("Reply-To", r.reply_to, r.reply_to ? "Where replies actually go" : "", align(domainOf(r.reply_to)))}
    ${row("Return-Path", r.return_path, r.return_path ? "Envelope sender (bounces)" : "", r.return_path && orgDomain(domainOf(r.return_path)) !== fromOrg ? st("warn", "Not aligned") : align(domainOf(r.return_path)))}
    ${row("DKIM d=", r.dkim_domains.join(", "), r.dkim_domains.length ? "Domain that signed the message" : "", !r.dkim_domains.length ? st("na", "Unsigned") : r.dkim_domains.some(d => orgDomain(d) === fromOrg) ? st("ok", "Aligned") : st("warn", "Other signer"))}
    ${row("Message-ID", domainOf(r.message_id.replace(/^<|>$/g, "")), r.message_id ? "Host that generated the ID" : "", align(domainOf(r.message_id.replace(/^<|>$/g, ""))).replace("Different domain", "Other host").replace("st bad", "st warn"))}
  </div>`;

  // indicators
  const copyBtn = v => `<button data-copy="${esc(v)}" aria-label="Copy ${esc(v)}" title="Copy">${ICON.copy}</button>`;
  $("#iocList").innerHTML = `<div class="ioc">${[["Public IPs", r.iocs.ips], ["Domains", r.iocs.domains], ["Addresses", r.iocs.addresses]].map(([t, v]) => `<div><h4>${t}<span>${v.length}</span></h4>${v.length ? `<ul>${v.map(x => `<li><span>${esc(x)}</span>${copyBtn(x)}</li>`).join("")}</ul>` : `<p class="none fine">None found</p>`}</div>`).join("")}</div>`;
  $("#iocList").querySelectorAll("[data-copy]").forEach(b => b.addEventListener("click", () => copy(b.dataset.copy, b)));

  // route
  $("#routeSub").textContent = r.hops.length ? `${plural(r.hops.length, "relay")}, oldest first${transit != null && transit >= 0 ? ` · ${fmtDelay(transit).replace("+", "")} in transit` : transit != null ? " · timestamps out of order" : ""}${r.origin_ip ? ` · origin ${r.origin_ip}` : ""}` : "No Received headers found";
  const maxD = Math.max(60, ...r.hops.map(h => Math.abs(h.delay || 0)));
  $("#routeView").innerHTML = r.hops.length ? `<div class="route-head"><span>#</span><span>Relay</span><span>Time since previous hop</span></div><div class="route">${r.hops.map((h, i) => {
    const back = h.delay != null && h.delay < -60, w = h.delay != null ? Math.max(4, Math.abs(h.delay) / maxD * 100) : 0;
    return `<div class="hop ${i === 0 ? "first" : ""} ${i === r.hops.length - 1 ? "last" : ""} ${back ? "back" : ""}">
      <span class="node">${h.index}</span>
      <div><div class="hh"><b>${esc(h.from_host || "(no from)")}</b>${h.from_ip ? `<span class="ipb ${h.kind}">${esc(h.from_ip)} · ${h.kind}</span>` : ""}</div>
      <div class="hs">→ ${esc(h.by_host || "?")}${h.protocol ? ` · ${esc(h.protocol)}` : ""}${h.ts ? ` · ${h.ts.toISOString().replace("T", " ").slice(0, 19)} UTC` : ""}</div></div>
      <div class="dl ${back ? "back" : ""}" title="${h.delay == null ? "No previous timestamp" : back ? "Stamped earlier than the previous hop" : "Delay since previous hop"}"><span class="neg">${h.delay != null && h.delay < 0 ? `<i style="width:${w}%"></i>` : ""}</span><span class="pos">${h.delay != null && h.delay >= 0 ? `<i style="width:${w}%"></i>` : ""}</span><span class="val">${h.delay == null ? "start" : fmtDelay(h.delay)}</span></div>
    </div>`; }).join("")}</div>` : `<p class="fine">No Received headers were found. Copy the full original message source to see the route.</p>`;

  // raw headers
  const head = RAW.replace(/\r\n/g, "\n").replace(/^\s+/, "").split(/\n\s*\n/)[0];
  const KEY = /^(From|Reply-To|Return-Path|Subject|Date|Message-ID|Authentication-Results|Received-SPF|DKIM-Signature|X-Mailer|Received)(:)/i;
  $("#rawView").innerHTML = head.split("\n").map(l => KEY.test(l) ? esc(l).replace(/^([\w-]+):/, `<mark class="k">$1</mark>:`) : esc(l)).join("\n");

  scrollTo({top: 0, behavior: RM ? "auto" : "smooth"});
}

function renderFindings() {
  const r = LAST, list = r.findings.filter(f => sevFilter === "all" || f.sev === sevFilter);
  const counts = {all: r.findings.length}; for (const s of ["high", "medium", "low", "info"]) counts[s] = r.findings.filter(f => f.sev === s).length;
  $("#sevChips").innerHTML = ["all", "high", "medium", "low", "info"].filter(s => s === "all" || counts[s]).map(s => `<button data-s="${s}" class="${sevFilter === s ? "on" : ""}">${s === "all" ? "All" : `<i class="pdot ${s === "info" ? "p4" : s === "high" ? "p1" : s === "medium" ? "p2" : "p3"}"></i>${SEVL[s]}`} <b>${counts[s]}</b></button>`).join("");
  $("#sigCount").textContent = `${plural(r.findings.length, "signal")} · sorted by severity`;
  $("#findings").innerHTML = list.map(f => `<li><span class="sev ${f.sev}"><i class="pdot ${f.sev === "info" ? "p4" : f.sev === "high" ? "p1" : f.sev === "medium" ? "p2" : "p3"}"></i>${SEVL[f.sev]}</span><div><b>${esc(f.title)}</b><p>${esc(f.detail)}</p></div><span class="cat">${category(f.title)}</span></li>`).join("") || `<li><div><b>Nothing to report</b></div></li>`;
}
$("#sevChips").addEventListener("click", e => { const b = e.target.closest("button"); if (!b) return; sevFilter = b.dataset.s; renderFindings(); });

function copy(text, btn) {
  const done = () => { if (!btn) return; const o = btn.innerHTML; btn.innerHTML = ICON.ok; setTimeout(() => btn.innerHTML = o, 1200); };
  if (navigator.clipboard) navigator.clipboard.writeText(text).then(done, () => {}); 
}
$("#copyIoc").addEventListener("click", e => { if (!LAST) return; copy(Object.entries(LAST.iocs).map(([k, v]) => `# ${k}\n${v.join("\n")}`).join("\n\n"), null); const b = e.currentTarget, t = b.lastChild.textContent; b.lastChild.textContent = "Copied"; setTimeout(() => b.lastChild.textContent = t, 1400); });
$("#dlMd").addEventListener("click", () => {
  const r = LAST; if (!r) return;
  const L = [`# Header analysis: ${r.verdict} (${r.score}/100)`, "", `- **Subject:** ${r.subject}`, `- **From:** ${r.from_name} <${r.from_addr}>`];
  if (r.reply_to) L.push(`- **Reply-To:** ${r.reply_to}`); if (r.return_path) L.push(`- **Return-Path:** ${r.return_path}`);
  L.push(`- **Authentication:** ${Object.entries(r.auth).map(([k, v]) => `${k.toUpperCase()} ${v}`).join(", ") || "none found"}`, `- **Origin IP:** ${r.origin_ip || "unknown"}`, "", "## Findings", "");
  r.findings.forEach(f => L.push(`- **[${f.sev.toUpperCase()}] ${f.title}:** ${f.detail}`));
  L.push("", "## Route", "", "| # | From | IP | By | Delay |", "|---|---|---|---|---|");
  r.hops.forEach(h => L.push(`| ${h.index} | ${h.from_host} | ${h.from_ip} | ${h.by_host} | ${h.delay == null ? "" : (h.delay >= 0 ? "+" : "") + Math.round(h.delay) + "s"} |`));
  L.push("", "## Indicators", "", ...Object.entries(r.iocs).map(([k, v]) => `- **${k}:** ${v.join(", ") || "-"}`));
  const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([L.join("\n") + "\n"], {type: "text/markdown"})); a.download = "header-analysis.md"; a.click();
});

/* ---------- input ---------- */
const currentOrgs = () => ($("#org").value || $("#org2").value).split(/[\s,]+/).filter(Boolean);
function go(raw) {
  raw = raw ?? $("#raw").value;
  if (!raw.trim()) { $("#hint").textContent = "Paste headers first."; return; }
  $("#hint").textContent = ""; RAW = raw; $("#raw").value = raw;
  render(analyze(raw, currentOrgs()));
}
const syncOrg = v => { $("#org").value = v; $("#org2").value = v; };
$("#org").addEventListener("input", e => { $("#org2").value = e.target.value; });
$("#org2").addEventListener("input", e => { $("#org").value = e.target.value; if (LAST) go(RAW); });
$("#run").addEventListener("click", () => go());
$("#raw").addEventListener("keydown", e => { if ((e.metaKey || e.ctrlKey) && e.key === "Enter") go(); });
const reset = () => { $("#out").hidden = true; $("#exports").hidden = true; $("#input").hidden = false; $("#title").textContent = "Header analysis"; $("#status").textContent = "Is this email really from who it says?"; $("#raw").value = ""; $("#raw").focus(); };
$("#newBtn").addEventListener("click", reset); $("#newTop").addEventListener("click", reset);
document.querySelectorAll("[data-sample]").forEach(b => b.addEventListener("click", async () => {
  syncOrg(b.dataset.org || "");
  go(await (await fetch("samples/" + b.dataset.sample)).text());
}));
for (const id of ["#file", "#file2"]) $(id).addEventListener("change", async e => { const f = e.target.files[0]; if (f) go(await f.text()); e.target.value = ""; });

/* ---------- nav + theme ---------- */
const navLinks = [...document.querySelectorAll(".nav a")];
const spy = new IntersectionObserver(es => es.forEach(e => { if (e.isIntersecting) navLinks.forEach(a => a.classList.toggle("on", a.getAttribute("href") === "#" + e.target.id)); }), {rootMargin: "-30% 0px -60% 0px"});
["verdict", "signals", "identity", "route", "iocs"].forEach(id => spy.observe(document.getElementById(id)));
$("#theme").addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem("ph-theme", next); } catch (e) {}
  document.querySelector('meta[name="theme-color"]').content = next === "dark" ? "#111016" : "#f6f4ef";
});
window.phishHeaders = {analyze, lookalike, orgDomain};
})();
