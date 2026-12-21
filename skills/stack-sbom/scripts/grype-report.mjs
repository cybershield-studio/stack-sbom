/**
 * Grype's findings as one page the person opens in their browser (export
 * design §5a.5): every finding, with filters, and the same one offer the
 * terminal prints. Pure: `grype.mjs` writes the page beside findings.json.
 *
 * The page stays on this machine, as findings.json does: it says what is
 * vulnerable. It loads nothing: no script, style, font or image from the
 * network. Every value from a file reaches the page as data, through
 * `textContent`, never as markup. The only links are the advisories' own
 * pages and the free check's address.
 */

const SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"];

/** JSON for a `<script type="application/json">` block: no `<` can close it. */
const scriptJson = (value) => JSON.stringify(value).replace(/</g, "\\u003c").replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");

/** An ISO time as "2026-12-10 06:26 UTC"; null for anything else, which the page leaves out (it may come from a file). */
const shownTime = (iso) => {
  const text = String(iso);
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?Z$/.test(text) || Number.isNaN(Date.parse(text))) return null;
  const shown = new Date(text).toISOString();
  // A date the calendar does not have (February 30) is not a date (Codex, report round 3).
  return shown.slice(0, 10) === text.slice(0, 10) ? `${shown.slice(0, 16).replace("T", " ")} UTC` : null;
};

/** Text for the page's markup. */
const escape = (text) => String(text).replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]);

/**
 * The page. `results` are grype.mjs's, one for each part (`findings` counts,
 * `failed` or `skipped`); `findings` its findings; `offer` the lines it
 * `offer` the page's own offer (grype.mjs pageOffer): a title, or null, and
 * lines for the person.
 */
export function reportHtml({ instance, grype, database, ranAt, results, findings, offer }) {
  const rows = findings.map((finding) => ({
    unit: finding.unit,
    package: finding.package,
    version: finding.version,
    id: finding.id,
    severity: SEVERITY_ORDER.includes(finding.severity) ? finding.severity : "Unknown",
    fix_state: finding.fix_state,
    fixed: Array.isArray(finding.fixed) ? finding.fixed.join(", ") : "",
    kev: finding.known_exploited === true,
    related: Array.isArray(finding.related) ? finding.related : [],
  }));
  const parts = results.map((result) => ({ name: result.name, failed: result.failed ?? null, skipped: result.skipped ?? null }));
  const data = scriptJson({ rows, parts, offer: offer ?? { title: null, lines: [] } });
  const notRead = parts.filter((part) => part.failed || part.skipped);
  const about = [`Grype ${grype}`, shownTime(database) ? `its database built ${shownTime(database)}` : null, shownTime(ranAt) ? `run ${shownTime(ranAt)}` : null].filter(Boolean).join(", ");
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>Grype Findings</title>
<style>
:root{--bg:#fff;--fg:#0f172a;--mut:#64748b;--line:#e2e8f0;--head:#f8fafc;--box:#fffbeb;--boxline:#f59e0b;--crit:#b91c1c;--high:#c2410c;--med:#a16207;--low:#4d7c0f;--kev:#7c3aed}
@media (prefers-color-scheme:dark){:root{--bg:#0f172a;--fg:#e2e8f0;--mut:#94a3b8;--line:#334155;--head:#1e293b;--box:#1e293b;--boxline:#fbbf24;--crit:#f87171;--high:#fb923c;--med:#facc15;--low:#a3e635;--kev:#c4b5fd}}
*{box-sizing:border-box}body{background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,sans-serif;margin:0;padding:16px;max-width:1400px}
h1{font-size:20px;margin:0 0 4px}h2{font-size:16px;margin:0 0 6px}.mut{color:var(--mut)}
.offer{border:1px solid var(--boxline);background:var(--box);border-radius:8px;padding:12px 14px;margin:14px 0}.offer p{margin:4px 0}
.cards{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}.card{border:1px solid var(--line);border-radius:8px;padding:8px 12px;min-width:110px}.card b{display:block;font-size:20px}
.bar{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0;align-items:center}
select,input{background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:6px 8px;font:inherit;max-width:100%}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;min-width:960px}th,td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}
th{background:var(--head);position:sticky;top:0;cursor:pointer;white-space:nowrap}td{overflow-wrap:break-word}
.Critical{color:var(--crit);font-weight:600}.High{color:var(--high);font-weight:600}.Medium{color:var(--med)}.Low{color:var(--low)}.kev{color:var(--kev);font-weight:600}
a{color:inherit}summary{cursor:pointer;color:var(--mut)}
</style>
</head>
<body>
<h1>Grype findings: ${escape(instance)}</h1>
<div class="mut">${escape(about)}. This page stays on this machine: it says what is vulnerable.</div>
${notRead.length > 0 ? `<p class="kev">Not read: ${notRead.map((part) => escape(`${part.name} (${part.failed ?? part.skipped})`)).join("; ")}. The counts cover only the parts Grype read.</p>` : ""}
<div class="cards" id="cards"></div>
<section class="offer" id="offer" hidden><h2 id="offer-title"></h2></section>
<div class="bar">
<select id="unit" aria-label="Part"><option value="">All parts</option></select>
<select id="sev" aria-label="Severity"><option value="">All severities</option>${SEVERITY_ORDER.map((severity) => `<option>${severity}</option>`).join("")}</select>
<select id="fix" aria-label="Fix state"><option value="">Any fix state</option><option value="fixed">Has a fix</option><option value="not-fixed">Not fixed yet</option><option value="wont-fix">Won't fix</option><option value="unknown">Unknown</option></select>
<label><input type="checkbox" id="kev"> Known exploited only</label>
<input id="q" placeholder="Search package or advisory" aria-label="Search">
<span class="mut" id="count"></span>
</div>
<div class="wrap"><table>
<thead><tr><th data-k="unit">Part</th><th data-k="severity">Severity</th><th data-k="package">Package</th><th data-k="version">Installed</th><th data-k="id">Advisory</th><th data-k="fix_state">Fix state</th><th data-k="fixed">Fixed in</th><th>Related</th></tr></thead>
<tbody id="rows"></tbody>
</table></div>
<script type="application/json" id="data">${data}</script>
<script>
(() => {
  const { rows, parts, offer } = JSON.parse(document.getElementById("data").textContent);
  const ORDER = ${JSON.stringify(Object.fromEntries(SEVERITY_ORDER.map((severity, index) => [severity, index])))};
  const $ = (id) => document.getElementById(id);
  const el = (tag, text, cls) => { const node = document.createElement(tag); if (text !== undefined) node.textContent = text; if (cls) node.className = cls; return node; };
  // The advisories' own pages, by the id's form only; any other id is text.
  const href = (id) => /^CVE-\\d{4}-\\d{4,}$/.test(id) ? "https://nvd.nist.gov/vuln/detail/" + id
    : /^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/.test(id) ? "https://github.com/advisories/" + id
    : /^ALAS2023-\\d{4}-\\d+$/.test(id) ? "https://alas.aws.amazon.com/AL2023/" + id + ".html"
    : /^ALAS2-\\d{4}-\\d+$/.test(id) ? "https://alas.aws.amazon.com/AL2/" + id + ".html" : null;
  const advisory = (id) => { const url = href(id); if (!url) return document.createTextNode(id); const link = el("a", id); link.href = url; link.target = "_blank"; link.rel = "noopener noreferrer"; return link; };

  if (offer.lines.length > 0) {
    if (offer.title) $("offer-title").textContent = offer.title; else $("offer-title").remove();
    for (const line of offer.lines) {
      const p = el("p");
      // The free check's address is the one link the offer may hold.
      const match = line.match(/^(.*?)(https:\\/\\/[^\\s]+?)([.,]?\\s.*)?$/);
      if (match && /^https:\\/\\/[a-z0-9.-]+(:\\d+)?\\/[\\w\\/-]*$/i.test(match[2])) {
        const link = el("a", match[2]); link.href = match[2]; link.target = "_blank"; link.rel = "noopener noreferrer";
        p.append(match[1], link, match[3] ?? "");
      } else p.textContent = line;
      $("offer").append(p);
    }
    $("offer").hidden = false;
  }

  for (const part of parts) if (!part.failed && !part.skipped) $("unit").append(el("option", part.name));
  let sortKey = "severity", direction = 1;
  function cards(list) {
    const box = $("cards"); box.textContent = "";
    const add = (label, value, cls) => { const card = el("div", undefined, "card"); card.append(el("b", String(value), cls), label); box.append(card); };
    add("Findings", list.length);
    for (const severity of Object.keys(ORDER)) add(severity, list.filter((row) => row.severity === severity).length, severity);
    add("With a fix", list.filter((row) => row.fix_state === "fixed").length);
    add("Known exploited", list.filter((row) => row.kev).length, "kev");
  }
  function draw() {
    const unit = $("unit").value, severity = $("sev").value, fix = $("fix").value, kev = $("kev").checked, query = $("q").value.toLowerCase();
    const list = rows.filter((row) => (!unit || row.unit === unit) && (!severity || row.severity === severity) && (!fix || row.fix_state === fix) && (!kev || row.kev)
      && (!query || row.package.toLowerCase().includes(query) || row.id.toLowerCase().includes(query) || row.related.some((id) => id.toLowerCase().includes(query))));
    list.sort((a, b) => (sortKey === "severity" ? ORDER[a.severity] - ORDER[b.severity] : String(a[sortKey]).localeCompare(String(b[sortKey]))) * direction
      || ORDER[a.severity] - ORDER[b.severity] || a.package.localeCompare(b.package));
    cards(list);
    $("count").textContent = list.length + " of " + rows.length;
    const body = $("rows"); body.textContent = "";
    for (const row of list) {
      const tr = el("tr");
      const cell = (content, cls) => { const td = el("td", undefined, cls); td.append(content); tr.append(td); return td; };
      cell(row.unit); cell(row.severity + (row.kev ? " (known exploited)" : ""), row.severity + (row.kev ? " kev" : ""));
      cell(row.package); cell(row.version); cell(advisory(row.id)); cell(row.fix_state); cell(row.fixed || "—");
      const related = cell("");
      if (row.related.length > 0) {
        const more = el("details"); more.append(el("summary", row.related.length + " related"));
        row.related.forEach((id, index) => { if (index > 0) more.append(", "); more.append(advisory(id)); });
        related.append(more);
      }
      body.append(tr);
    }
  }
  for (const th of document.querySelectorAll("th[data-k]")) th.addEventListener("click", () => { const key = th.dataset.k; direction = sortKey === key ? -direction : 1; sortKey = key; draw(); });
  for (const id of ["unit", "sev", "fix", "kev", "q"]) $(id).addEventListener("input", draw);
  draw();
})();
</script>
</body>
</html>
`;
}
