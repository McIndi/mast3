// The Targets page: the server draws the rows (and draws them again each
// minute, <mast-refresh>); this script adds a sparkline of a day of the
// charted metric of each target (/api/v1/status/<target>/history), and
// the filters by health and by fleet, which it keeps in the URL
// (?health=problems&fleet=lab).
import {api} from "./api.js";
import {chart} from "./status-chart.js";

const table = document.querySelector('mast-table[name="targets"]');
const rows = document.querySelector("[data-target-rows]");
const fleetSelect = document.querySelector("[data-fleet]");
const updated = document.querySelector("[data-updated]");
const params = new URLSearchParams(window.location.search);
let health = params.get("health") || "";

function remember(name, value) {
    const url = new URL(window.location.href);
    if (value) url.searchParams.set(name, value); else url.searchParams.delete(name);
    history.replaceState(history.state, "", url);
}

async function sparkline(cell) {
    const found = JSON.parse(cell.dataset.spark);
    const target = cell.closest("tr").dataset.target;
    try {
        const answer = await api.get("/status/" + encodeURIComponent(target) +
                                     "/history?hours=24&metric=" + encodeURIComponent(found.metric));
        cell.replaceChildren(chart(answer.points, found.metric, {
            width: 120, height: 28, className: "mast-spark", now: Date.now(), hours: 24,
            warn: found.warn, critical: found.critical, label: found.title + ", last day", unit: found.unit}));
        cell.title = found.title + ", last day";
    } catch (error) {
        cell.replaceChildren();
    }
}

function sparklines() {
    if (!rows || !rows.hasAttribute("data-history")) return;
    for (const cell of rows.querySelectorAll("td[data-spark]")) sparkline(cell);
}

function showHealth() {
    for (const button of document.querySelectorAll("[data-health-filter]")) {
        button.setAttribute("aria-pressed", String(button.dataset.healthFilter === health));
        button.classList.toggle("active", button.dataset.healthFilter === health);
    }
    if (!table) return;
    table.setPredicate("health", !health ? null : (row) => health === "problems"
        ? !!row.dataset.health && row.dataset.health !== "ok" : row.dataset.health === health);
}

function showFleet() {
    if (!table || !fleetSelect) return;
    const fleet = fleetSelect.value;
    table.setPredicate("fleet", !fleet ? null : (row) => row.dataset.fleets.split(" ").includes(fleet));
}

// The buttons are drawn again with the counts: a click is caught on the
// document
document.addEventListener("click", (event) => {
    const button = event.target.closest("[data-health-filter]");
    if (!button) return;
    health = button.dataset.healthFilter;
    remember("health", health);
    showHealth();
});
if (fleetSelect) {
    fleetSelect.value = params.get("fleet") || "";
    fleetSelect.addEventListener("change", () => { remember("fleet", fleetSelect.value); showFleet(); });
}
document.addEventListener("mast:refreshed", () => {
    showHealth();
    sparklines();
    if (updated) updated.textContent = "Updated " + new Date().toLocaleTimeString();
});

customElements.whenDefined("mast-table").then(() => {
    showHealth();
    showFleet();
});
sparklines();
