// The charts of the page of a target: a chart of each of its metrics over the range
// that is chosen (/api/v1/status/<target>/history).
import {api, el, showError} from "./api.js";
import {chart, format, widen} from "./status-chart.js";

const box = document.querySelector("[data-target]");
const target = box.dataset.target;
const charts = document.querySelector("[data-charts]");
const errorBox = document.querySelector("[data-error]");
const hoursSelect = document.querySelector("[data-hours]");
let metrics = [];
let unmeasured = {};
// The range is widened on the first draw if it holds no poll
const range = {};
const rangeNote = document.querySelector("[data-range-note]");
// Each draw has a number: an answer that a later draw superseded (the
// range changed while it was asked for) is dropped, so that the charts
// are those of the range that is chosen
let latest = 0;

async function draw() {
    const hours = Number(hoursSelect.value);
    const mine = ++latest;
    let answer;
    try {
        if (!metrics.length) {
            const status = await api.get("/status/" + encodeURIComponent(target));
            metrics = status.metrics;
            unmeasured = (status.detail && status.detail.unmeasured) || {};
        }
        answer = await api.get("/status/" + encodeURIComponent(target) + "/history?hours=" + hours);
        if (mine !== latest) return;
        showError(errorBox, null);
    } catch (error) {
        if (mine === latest) showError(errorBox, error);
        return;
    }
    const hasPolls = answer.points.some((p) => answer.metrics.some((m) => p[m.name] !== null && p[m.name] !== undefined));
    if (widen(hoursSelect, hasPolls, range, rangeNote)) return draw();
    const by = answer.period === "sample" ? "each poll" : answer.period === "hour" ? "by hour" : "by day";
    charts.replaceChildren(...answer.metrics.map((metric) => {
        const limits = metrics.find((m) => m.name === metric.name) || {};
        const values = answer.points.map((p) => p[metric.name]).filter((v) => v !== null && v !== undefined);
        const last = values.length ? format(values[values.length - 1]) + metric.unit
            : unmeasured[metric.name] || "no data";
        return el("figure", {},
            el("figcaption", {className: "small text-body-secondary"},
               metric.title + ": " + last + " (" + by + (answer.period === "sample" ? "" : ", " + metric.rollup) + ")"),
            chart(answer.points, metric.name, {
                width: 320, height: 120, pad: 12, className: "mast-chart", axes: true, now: Date.now(), hours: hours,
                warn: limits.warn, critical: limits.critical, label: metric.title, unit: metric.unit}));
    }));
}

hoursSelect.addEventListener("change", () => { range.chosen = true; if (rangeNote) rangeNote.textContent = ""; draw(); });
draw();
