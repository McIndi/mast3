// The charts of the Fleets page: for each metric, one line for each member
// of the fleet (/api/v1/fleets/<fleet>/history), with a legend, the
// thresholds when every member has the same, and a crosshair whose tooltip
// gives the value of every member at the time under the pointer (or the
// arrow keys). Made with the DOM, never with HTML text: member names are
// data.
import {api, el, showError} from "./api.js";
import {format, widen} from "./status-chart.js";

const SVG = "http://www.w3.org/2000/svg";
// The categorical slots of mast-web.css (--mast-series-1 to 8): a member
// keeps its color by its place among the members, sorted by name; past
// eight, the others share a gray line ("other members")
const SLOTS = 8;
const WIDTH = 480;
const HEIGHT = 180;
const PAD = {left: 40, right: 12, top: 10, bottom: 22};

function node(tag, attributes) {
    const found = document.createElementNS(SVG, tag);
    for (const [name, value] of Object.entries(attributes || {})) {
        found.setAttribute(name, String(value));
    }
    return found;
}

function colorOf(index) {
    return index < SLOTS ? "var(--mast-series-" + (index + 1) + ")" : "var(--mast-series-other)";
}

// A line key: a short stroke of the color of a member
function key(color) {
    const svg = node("svg", {width: 16, height: 8, "aria-hidden": "true", class: "mast-line-key"});
    svg.append(node("line", {x1: 0, x2: 16, y1: 4, y2: 4, stroke: color, "stroke-width": 2, "stroke-linecap": "round"}));
    return svg;
}

export function legend(series) {
    const items = series.slice(0, SLOTS).map((s, i) =>
        el("li", {}, key(colorOf(i)), document.createTextNode(s.target)));
    if (series.length > SLOTS) {
        const others = series.slice(SLOTS).map((s) => s.target);
        const item = el("li", {title: others.join(", ")}, key(colorOf(SLOTS)),
                        document.createTextNode(others.length + " other members"));
        items.push(item);
    }
    return el("ul", {className: "mast-legend list-unstyled small mb-2", "aria-label": "Members"}, ...items);
}

// The value of each member at the time nearest to `at`
function valuesAt(series, name, at) {
    return series.map((s, i) => {
        let best = null;
        for (const p of s.points) {
            if (p[name] === null || p[name] === undefined) continue;
            if (best === null || Math.abs(new Date(p.at) - at) < Math.abs(new Date(best.at) - at)) best = p;
        }
        return {target: s.target, color: colorOf(i), value: best ? best[name] : null};
    });
}

export function fleetChart(series, metric, options) {
    const name = metric.name;
    const hours = options.hours;
    const now = options.now;
    const start = now - hours * 3600000;
    const all = [];
    for (const s of series) {
        for (const p of s.points) if (p[name] !== null && p[name] !== undefined) all.push(p[name]);
    }
    const limits = metric.mixed ? [] : [metric.warn, metric.critical].filter((v) => v !== null && v !== undefined);
    let top = Math.max(...all, ...limits, 0);
    let bottom = Math.min(...all, ...limits, 0);
    if (top === bottom) top = bottom + 1;
    const x = (at) => PAD.left + Math.max(0, Math.min(1, (new Date(at) - start) / (hours * 3600000))) *
        (WIDTH - PAD.left - PAD.right);
    const y = (v) => HEIGHT - PAD.bottom - (HEIGHT - PAD.top - PAD.bottom) * (v - bottom) / (top - bottom);
    const svg = node("svg", {viewBox: "0 0 " + WIDTH + " " + HEIGHT, class: "mast-fleet-chart", "aria-hidden": "true"});
    // Recessive axes: the baseline, the highest and lowest values, the range
    svg.append(node("line", {x1: PAD.left, x2: WIDTH - PAD.right, y1: y(bottom), y2: y(bottom),
                             stroke: "currentColor", "stroke-opacity": 0.25}));
    const label = (text, attributes) => {
        const found = node("text", attributes);
        found.textContent = text;
        svg.append(found);
    };
    label(format(top) + (metric.unit || ""), {x: PAD.left - 4, y: PAD.top + 4, "text-anchor": "end"});
    label(format(bottom) + (metric.unit || ""), {x: PAD.left - 4, y: y(bottom), "text-anchor": "end"});
    label(new Date(start).toLocaleString(), {x: PAD.left, y: HEIGHT - 4});
    label(new Date(now).toLocaleString(), {x: WIDTH - PAD.right, y: HEIGHT - 4, "text-anchor": "end"});
    for (const [limit, color] of [[metric.warn, "var(--bs-warning)"], [metric.critical, "var(--bs-danger)"]]) {
        if (metric.mixed || limit === null || limit === undefined) continue;
        svg.append(node("line", {x1: PAD.left, x2: WIDTH - PAD.right, y1: y(limit), y2: y(limit),
                                 stroke: color, "stroke-dasharray": "3 3"}));
    }
    // The members past the eighth first, under the colored lines
    const order = series.map((s, i) => i).sort((a, b) => (b >= SLOTS) - (a >= SLOTS));
    for (const i of order) {
        const color = colorOf(i);
        // A poll without a value breaks the line
        let run = [];
        const runs = [run];
        for (const p of series[i].points) {
            if (p[name] === null || p[name] === undefined) {
                if (run.length) runs.push(run = []);
                continue;
            }
            run.push(x(p.at).toFixed(1) + "," + y(p[name]).toFixed(1));
        }
        for (const points of runs.filter((r) => r.length)) {
            if (points.length === 1) {
                const [cx, cy] = points[0].split(",");
                svg.append(node("circle", {cx: cx, cy: cy, r: 2, fill: color}));
            } else {
                svg.append(node("polyline", {points: points.join(" "), fill: "none", stroke: color,
                                             "stroke-width": i < SLOTS ? 2 : 1, "stroke-linejoin": "round",
                                             "stroke-linecap": "round"}));
            }
        }
    }
    // The crosshair and its tooltip
    const times = [...new Set(series.flatMap((s) => s.points.filter((p) => p[name] !== null && p[name] !== undefined)
        .map((p) => new Date(p.at).getTime())))].sort((a, b) => a - b);
    const hair = node("line", {y1: PAD.top, y2: HEIGHT - PAD.bottom, stroke: "currentColor", "stroke-opacity": 0.5,
                               visibility: "hidden"});
    svg.append(hair);
    const tip = el("div", {className: "mast-chart-tip small d-none", role: "status"});
    const figure = el("figure", {className: "mast-fleet-figure", tabIndex: 0,
                                 "aria-label": metric.title + ": a line for each member. Arrow keys move through the polls."});
    let index = -1;
    const show = (i) => {
        if (!times.length) return;
        index = Math.max(0, Math.min(times.length - 1, i));
        const at = times[index];
        const px = x(at);
        hair.setAttribute("x1", px);
        hair.setAttribute("x2", px);
        hair.setAttribute("visibility", "visible");
        const rows = valuesAt(series, name, at)
            .filter((r) => r.value !== null)
            .sort((a, b) => b.value - a.value);
        tip.replaceChildren(
            el("div", {className: "text-body-secondary"}, new Date(at).toLocaleString()),
            ...rows.map((r) => el("div", {className: "mast-chart-tip-row"}, key(r.color),
                                  el("strong", {}, format(r.value) + (metric.unit || "")),
                                  el("span", {className: "text-body-secondary"}, r.target))));
        tip.classList.remove("d-none");
        const box = svg.getBoundingClientRect();
        const left = box.width * px / WIDTH;
        tip.style.left = (left > box.width / 2 ? left - tip.offsetWidth - 8 : left + 8) + "px";
    };
    const hide = () => {
        hair.setAttribute("visibility", "hidden");
        tip.classList.add("d-none");
    };
    const nearest = (at) => {
        let best = 0;
        for (let i = 1; i < times.length; i++) {
            if (Math.abs(times[i] - at) < Math.abs(times[best] - at)) best = i;
        }
        return best;
    };
    svg.addEventListener("pointermove", (event) => {
        const box = svg.getBoundingClientRect();
        const vx = (event.clientX - box.left) * WIDTH / box.width;
        const at = start + (vx - PAD.left) / (WIDTH - PAD.left - PAD.right) * hours * 3600000;
        show(nearest(at));
    });
    svg.addEventListener("pointerleave", hide);
    figure.addEventListener("keydown", (event) => {
        if (event.key === "ArrowLeft" || event.key === "ArrowRight") {
            event.preventDefault();
            show(index < 0 ? times.length - 1 : index + (event.key === "ArrowRight" ? 1 : -1));
        } else if (event.key === "Escape") {
            hide();
        }
    });
    figure.addEventListener("blur", hide);
    const limitsText = metric.mixed ? " · thresholds differ between members"
        : limits.length ? " · dashed: warn " + (metric.warn ?? "—") + ", critical " + (metric.critical ?? "—") : "";
    figure.append(el("figcaption", {className: "small text-body-secondary"}, metric.title + (options.by ? " (" + options.by + ")" : "") + limitsText),
                  el("div", {className: "mast-fleet-plot"}, svg, tip));
    return figure;
}

// Draw the charts of the fleet of `box` (data-fleet-charts="FLEET") for the
// range of its select; again when the range changes and on each refresh
export function fleetCharts(box) {
    const fleet = box.dataset.fleetCharts;
    const charts = box.querySelector("[data-charts]");
    const legendBox = box.querySelector("[data-legend]");
    const errorBox = box.querySelector("[data-chart-error]");
    const hoursSelect = box.querySelector("[data-hours]");
    const rangeNote = box.querySelector("[data-range-note]");
    // The range is widened on the first draw if it holds no poll
    const range = {};
    let latest = 0;
    async function draw() {
        const hours = Number(hoursSelect.value);
        const mine = ++latest;
        let answer;
        try {
            answer = await api.get("/fleets/" + encodeURIComponent(fleet) + "/history?hours=" + hours);
            if (mine !== latest) return;
            showError(errorBox, null);
        } catch (error) {
            if (mine === latest) showError(errorBox, error);
            return;
        }
        if (!answer.series.length) {
            legendBox.replaceChildren();
            charts.replaceChildren(el("p", {className: "small text-body-secondary"},
                "No member has a status that you may read yet."));
            return;
        }
        if (widen(hoursSelect, answer.series.some((s) => s.points.length), range, rangeNote)) return draw();
        const by = answer.period === "sample" ? "each poll" : answer.period === "hour" ? "by hour" : "by day";
        legendBox.replaceChildren(legend(answer.series));
        const now = Date.now();
        charts.replaceChildren(...answer.metrics.map((metric) => fleetChart(answer.series, metric, {
            hours: hours, now: now, by: by + (answer.period === "sample" ? "" : ", " + metric.rollup)})));
    }
    hoursSelect.addEventListener("change", () => { range.chosen = true; if (rangeNote) rangeNote.textContent = ""; draw(); });
    document.addEventListener("mast:refreshed", draw);
    draw();
}
