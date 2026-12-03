// The Status page: the health of each target whose status the user may
// read, by fleet (/api/v1/status), with a sparkline of a day of its first
// metric that has thresholds (/api/v1/status/<target>/history).
import {api, el, showError} from "./api.js";
import {chart, format} from "./status-chart.js";

const groups = document.querySelector("[data-groups]");
const errorBox = document.querySelector("[data-error]");
const updated = document.querySelector("[data-updated]");
const healthSelect = document.querySelector("[data-health]");
const ORDER = ["critical", "unreachable", "warn", "unknown", "ok"];
let statuses = [];

function badge(health) {
    return el("span", {className: "badge mast-health-" + health}, health);
}

function values(status) {
    return status.metrics.filter((m) => m.value !== null)
        .map((m) => m.title + " " + format(m.value) + m.unit).join(" · ");
}

function chartedMetric(status) {
    return status.metrics.find((m) => m.warn !== null || m.critical !== null) || status.metrics[0];
}

async function sparkline(status, cell) {
    const metric = chartedMetric(status);
    if (!metric || !status.collected_at) return;
    try {
        const answer = await api.get("/status/" + encodeURIComponent(status.target) +
                                     "/history?hours=24&metric=" + encodeURIComponent(metric.name));
        cell.replaceChildren(chart(answer.points, metric.name, {
            width: 120, height: 28, className: "mast-spark", now: Date.now(), hours: 24,
            warn: metric.warn, critical: metric.critical, label: metric.title + ", last day", unit: metric.unit}));
        cell.title = metric.title + ", last day";
    } catch (error) {
        cell.replaceChildren();
    }
}

// The posture score and the certificate that expires first, from the
// crypto inventory (only for the targets whose inventory the user may read)
function crypto(status) {
    const found = status.crypto;
    if (!found) return el("span", {className: "text-body-secondary"}, "—");
    const tone = found.score >= 90 ? "text-bg-success" : found.score >= 60 ? "text-bg-warning" : "text-bg-danger";
    const parts = [el("a", {href: "/crypto#findings", className: "badge text-decoration-none " + tone,
                            title: "Posture score, from the crypto inventory of " + new Date(found.collected_at).toLocaleString()},
                      String(found.score))];
    const expiry = found.nearest_expiry;
    if (expiry) {
        const when = new Date(expiry.not_after);
        parts.push(el("span", {className: "ms-2" + (when < Date.now() ? " text-danger" : ""),
                               title: "The certificate that expires first: " + expiry.name +
                                      (expiry.domain ? " (" + expiry.domain + ")" : "")},
                      "expires " + when.toLocaleDateString()));
    }
    return el("span", {className: "small text-nowrap"}, ...parts);
}

function row(status) {
    const spark = el("td", {});
    sparkline(status, spark);
    return el("tr", {},
        el("td", {}, el("a", {href: "/status/" + encodeURIComponent(status.target)}, status.target)),
        el("td", {}, badge(status.health)),
        el("td", {className: "small"}, status.reasons.join("; ")),
        el("td", {className: "small"}, values(status)),
        spark,
        el("td", {}, crypto(status)),
        el("td", {className: "small text-nowrap"}, status.collected_at ? new Date(status.collected_at).toLocaleString() : "never"));
}

function draw() {
    const wanted = healthSelect.value;
    const shown = statuses.filter((s) => !wanted || (wanted === "problems" ? s.health !== "ok" : s.health === wanted));
    const byFleet = new Map();
    for (const status of shown) {
        const names = status.fleets.length ? status.fleets : ["Not in a fleet"];
        for (const name of names) {
            if (!byFleet.has(name)) byFleet.set(name, []);
            byFleet.get(name).push(status);
        }
    }
    groups.replaceChildren();
    if (!shown.length) {
        groups.append(el("p", {className: "text-body-secondary"},
            statuses.length ? "No target has this health." : "There is no status to show yet: Admin → Monitoring polls a fleet."));
        return;
    }
    for (const [name, found] of [...byFleet.entries()].sort()) {
        found.sort((a, b) => ORDER.indexOf(a.health) - ORDER.indexOf(b.health) || a.target.localeCompare(b.target));
        const counts = ORDER.map((h) => [h, found.filter((s) => s.health === h).length]).filter(([, n]) => n);
        groups.append(el("section", {className: "mb-3"},
            el("h2", {className: "h6"}, name, " ", ...counts.flatMap(([h, n]) => [el("span", {className: "badge ms-1 mast-health-" + h}, n + " " + h)])),
            el("div", {className: "table-responsive"}, el("table", {className: "table table-sm align-middle"},
                el("thead", {}, el("tr", {}, el("th", {}, "Target"), el("th", {}, "Health"), el("th", {}, "Why"),
                    el("th", {}, "Values"), el("th", {}, "Last day"), el("th", {}, "Crypto"), el("th", {}, "Polled"))),
                el("tbody", {}, ...found.map(row))))));
    }
}

async function refresh() {
    try {
        statuses = (await api.get("/status")).statuses;
        showError(errorBox, null);
        updated.textContent = "Updated " + new Date().toLocaleTimeString();
    } catch (error) {
        showError(errorBox, error);
        return;
    }
    draw();
}

healthSelect.addEventListener("change", draw);
refresh();
setInterval(refresh, 60000);
