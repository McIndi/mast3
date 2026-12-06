// The charts of the Status pages: a line of one metric over time, as SVG,
// with its thresholds. Made with the DOM, never with HTML text.
const SVG = "http://www.w3.org/2000/svg";

function node(tag, attributes) {
    const found = document.createElementNS(SVG, tag);
    for (const [name, value] of Object.entries(attributes || {})) {
        found.setAttribute(name, String(value));
    }
    return found;
}

export function format(value) {
    if (value === null || value === undefined) return "";
    return Number.isInteger(value) ? String(value) : value.toFixed(2);
}

// `points` are {at, [key]}; the line spans the last `hours` before `now`
export function chart(points, key, options) {
    const width = options.width;
    const height = options.height;
    const pad = options.pad || 0;
    const svg = node("svg", {viewBox: "0 0 " + width + " " + height, role: "img",
                             class: options.className + " text-primary"});
    const values = points.filter((p) => p[key] !== null && p[key] !== undefined);
    const limits = [options.warn, options.critical].filter((v) => v !== null && v !== undefined);
    const all = values.map((p) => p[key]).concat(limits);
    let top = Math.max(...all, 0);
    let bottom = Math.min(...all, 0);
    if (top === bottom) top = bottom + 1;
    const start = options.now - options.hours * 3600000;
    const x = (at) => pad + Math.max(0, Math.min(1, (new Date(at) - start) / (options.hours * 3600000))) * (width - 2 * pad);
    const y = (v) => height - pad - 2 - (height - 2 * pad - 4) * (v - bottom) / (top - bottom);
    svg.append(node("line", {x1: pad, x2: width - pad, y1: y(bottom), y2: y(bottom),
                             stroke: "currentColor", "stroke-opacity": 0.25}));
    for (const [limit, color] of [[options.warn, "var(--bs-warning)"], [options.critical, "var(--bs-danger)"]]) {
        if (limit === null || limit === undefined) continue;
        svg.append(node("line", {x1: pad, x2: width - pad, y1: y(limit), y2: y(limit),
                                 stroke: color, "stroke-dasharray": "3 3"}));
    }
    svg.append(node("polyline", {points: values.map((p) => x(p.at).toFixed(1) + "," + y(p[key]).toFixed(1)).join(" "),
                                 fill: "none", stroke: "currentColor", "stroke-width": 1.5}));
    if (values.length) {
        const end = values[values.length - 1];
        svg.append(node("circle", {cx: x(end.at).toFixed(1), cy: y(end[key]).toFixed(1), r: 2.5, fill: "currentColor"}));
    }
    if (options.axes) {
        const label = (text, attributes) => {
            const found = node("text", attributes);
            found.textContent = text;
            svg.append(found);
        };
        label(format(top), {x: 2, y: pad});
        label(format(bottom), {x: 2, y: height - pad});
        label(new Date(start).toLocaleString(), {x: pad, y: height - 2});
        label(new Date(options.now).toLocaleString(), {x: width - pad, y: height - 2, "text-anchor": "end"});
    }
    const latest = values.length ? values[values.length - 1][key] : null;
    svg.setAttribute("aria-label", options.label + ", " + (latest === null ? "no data" : format(latest) + (options.unit || "")));
    return svg;
}

// The range of a chart's select, widened when it holds no poll: on the
// first draw only (a range that the user chooses stays), the next range
// up is tried until one has a poll. Returns true if it chose a wider
// range (draw again); `note` then says why, above the charts.
export function widen(select, hasPolls, state, note) {
    if (hasPolls || state.chosen || select.selectedIndex >= select.options.length - 1) {
        if (state.from && note) {
            note.textContent = hasPolls
                ? "No poll in the last " + state.from + ", so the range is " + select.selectedOptions[0].text + "."
                : "";
        }
        state.chosen = true;
        return false;
    }
    if (!state.from) state.from = select.selectedOptions[0].text;
    select.selectedIndex += 1;
    return true;
}
