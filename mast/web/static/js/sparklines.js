// The sparklines of the rows of a table of targets (the Targets and the
// Fleets pages): each cell with data-spark (the metric to chart, with its
// thresholds) in a tbody with data-history gets a chart of the last hour
// of that metric of the target of its row (/api/v1/status/<target>/history).
import {api} from "./api.js";
import {chart} from "./status-chart.js";

// The last hour: what matters while watching, and enough points soon
// after the polling starts
const SPARK_HOURS = 1;

async function sparkline(cell) {
    const found = JSON.parse(cell.dataset.spark);
    const target = cell.closest("tr").dataset.target;
    try {
        const answer = await api.get("/status/" + encodeURIComponent(target) +
                                     "/history?hours=" + SPARK_HOURS + "&metric=" + encodeURIComponent(found.metric));
        cell.replaceChildren(chart(answer.points, found.metric, {
            width: 120, height: 28, className: "mast-spark", now: Date.now(), hours: SPARK_HOURS,
            warn: found.warn, critical: found.critical, label: found.title + ", last hour", unit: found.unit}));
        cell.title = found.title + ", last hour";
    } catch (error) {
        cell.replaceChildren();
    }
}

// Draw the sparklines of `rows` (a tbody), if it may show the history
export function sparklines(rows) {
    if (!rows || !rows.hasAttribute("data-history")) return;
    for (const cell of rows.querySelectorAll("td[data-spark]")) sparkline(cell);
}
