// The crypto of some targets (the page of a target, or of a fleet): their
// open findings and their certificates, from the Crypto page's API, with
// the same buttons. The crypto_panel macro of _components.html makes:
//
//   <div data-scope-crypto data-targets="dp1 dp2" data-run-on="lab"></div>
//
// It loads each time its tab is shown.
import {api, dataTable, el, onTab, ref, time} from "./api.js";

const ORDER = ["critical", "high", "medium", "low", "info"];
const BADGES = {critical: "text-bg-danger", high: "text-bg-danger", medium: "text-bg-warning",
                low: "text-bg-secondary", info: "text-bg-light"};

function badge(severity) {
    return el("span", {className: "badge " + (BADGES[severity] || "text-bg-secondary")}, severity);
}

function text(value) {
    return value === null || value === undefined ? "" : String(value);
}

async function load(box) {
    const names = new Set((box.dataset.targets || "").split(/\s+/).filter(Boolean));
    const single = names.size === 1;
    box.replaceChildren(el("p", {className: "small text-body-secondary"}, "Loading…"));
    let findings, inventory;
    try {
        [findings, inventory] = await Promise.all([api.get("/crypto/findings"), api.get("/crypto/inventory")]);
    } catch (error) {
        box.replaceChildren(el("div", {className: "alert alert-danger small py-2"}, error.message));
        return;
    }
    const open = findings.findings
        .filter((f) => names.has(f.appliance) && !f.exception)
        .sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));
    const certs = inventory.rows
        .filter((r) => names.has(r.appliance) && r.role === "certificate")
        .sort((a, b) => text(a.not_after).localeCompare(text(b.not_after)));
    const parts = [];
    const first = [...names][0] || "";
    const link = single ? "/crypto?target=" + encodeURIComponent(first) + "#findings" : "/crypto#findings";
    const bar = el("div", {className: "d-flex flex-wrap gap-2 mb-2 align-items-center"});
    if (box.dataset.mayRun !== undefined) {
        const on = (box.dataset.runOn || [...names].join(" "));
        bar.append(el("button", {type: "button", className: "btn btn-sm btn-outline-primary",
                                 dataset: {runCommand: "core.crypto-inventory", runTargets: on, runValues: "{}"}},
                      "Run the crypto inventory"));
    }
    bar.append(el("a", {className: "btn btn-sm btn-outline-secondary", href: link}, "On the Crypto page"));
    parts.push(bar);

    parts.push(el("h3", {className: "h6 small text-body-secondary mt-2"}, "Open findings (" + open.length + ")"));
    const headers = (single ? [] : ["Target"]).concat(["Severity", "Rule", "Domain", "Object", "Why"]);
    const rows = open.map((f) => el("tr", {},
        ...(single ? [] : [el("td", {}, ref("target", f.appliance))]),
        el("td", {dataset: {sort: String(ORDER.indexOf(f.severity))}}, badge(f.severity)),
        el("td", {title: f.rule_id}, f.title),
        el("td", {}, text(f.domain)),
        el("td", {}, text(f.object_class ? f.object_class + " " : ""), text(f.name || f.subject)),
        el("td", {className: "small"}, text(f.message))));
    if (!rows.length) rows.push(el("tr", {}, el("td", {colSpan: headers.length, className: "text-body-secondary"}, "None.")));
    parts.push(dataTable(headers, {filter: open.length > 10, rows}));

    parts.push(el("h3", {className: "h6 small text-body-secondary mt-3"}, "Certificates (" + certs.length + "), the first to expire first"));
    const certHeaders = (single ? [] : ["Target"]).concat(["Domain", "Certificate", "State", "Expires", "Findings", "Used by"]);
    const now = Date.now();
    const certRows = certs.map((c) => {
        const expired = c.not_after && Date.parse(c.not_after) <= now;
        return el("tr", {},
            ...(single ? [] : [el("td", {}, ref("target", c.appliance))]),
            el("td", {}, text(c.domain)),
            el("td", {}, text(c.name)),
            el("td", {}, text(c.state)),
            el("td", {dataset: {sort: text(c.not_after)}}, c.not_after ? time(c.not_after) : "",
               expired ? el("span", {className: "badge text-bg-danger ms-1"}, "expired") : ""),
            el("td", {dataset: {sort: String(c.findings || 0)}}, String(c.findings || 0)),
            el("td", {}, c.used_by === null || c.used_by === undefined ? "?" : String(c.used_by)));
    });
    if (!certRows.length) certRows.push(el("tr", {}, el("td", {colSpan: certHeaders.length, className: "text-body-secondary"},
        "None: no crypto inventory yet, or it found no certificate.")));
    parts.push(dataTable(certHeaders, {filter: certs.length > 10, rows: certRows}));
    box.replaceChildren(...parts);
}

// Each time its tab is shown (an inventory that ran since shows), and
// when the page comes back to the front
for (const box of document.querySelectorAll("[data-scope-crypto]")) {
    const panel = box.closest("[data-tab-panel]");
    let shown = !panel;
    if (panel) onTab((tab) => { shown = tab === panel.dataset.tabPanel; if (shown) load(box); });
    else load(box);
    document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible" && shown) load(box);
    });
}
