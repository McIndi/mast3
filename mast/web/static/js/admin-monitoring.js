// Admin -> Monitoring: how each fleet is polled for its status
// (/api/v1/monitoring, see mast.status.monitoring).
import {api, el, ref, showError, time, conceal, reveal} from "./api.js";

const rows = document.querySelector("[data-setting-rows]");
const form = document.querySelector("[data-setting-form]");
const thresholdsBox = form.querySelector("[data-thresholds]");
const errorBox = document.querySelector("[data-error]");
const notice = document.querySelector("[data-notice]");
let state = {settings: [], intervals: [], monitors: []};
let fleets = [];

function say(message) {
    notice.textContent = message;
    notice.classList.toggle("d-none", !message);
}

async function act(promise, message) {
    showError(errorBox, null);
    say("");
    try {
        await promise;
        say(message);
        return true;
    } catch (error) {
        showError(errorBox, error);
        return false;
    } finally {
        await refresh();
    }
}

function show(value) {
    return value === null || value === undefined ? "" : String(value);
}

// The metrics of the monitor that reads a kind: the server resolves a
// kind that extends another (monitor_of_kind), as the polls do
function metricsOf(kind) {
    const index = (state.monitor_of_kind || {})[kind];
    const found = index === undefined ? null : state.monitors[index];
    return found ? found.metrics : [];
}

function polling(setting) {
    if (!setting.enabled) return el("span", {className: "badge text-bg-secondary"}, "off");
    if (setting.paused) return el("span", {className: "badge text-bg-warning", dataset: {icon: "pause"}}, "paused: " + setting.paused);
    return el("span", {className: "badge text-bg-success"}, "on");
}

function render() {
    rows.replaceChildren();
    if (!state.settings.length) {
        rows.append(el("tr", {}, el("td", {colSpan: 10, className: "text-body-secondary"}, "No fleet is polled yet.")));
    }
    for (const setting of state.settings) {
        const edit = el("button", {className: "btn btn-sm btn-outline-secondary me-1", type: "button"}, "Edit");
        edit.addEventListener("click", () => fill(setting));
        const toggle = el("button", {className: "btn btn-sm btn-outline-secondary me-1", type: "button"},
                          setting.enabled ? "Stop" : "Start");
        toggle.addEventListener("click", () => act(
            api.put("/monitoring/" + encodeURIComponent(setting.fleet), {enabled: !setting.enabled}),
            (setting.enabled ? "Stopped " : "Started ") + "polling " + setting.fleet + "."));
        const remove = el("button", {className: "btn btn-sm btn-outline-danger", type: "button"}, "Remove");
        remove.addEventListener("click", () => {
            if (window.confirm("Stop polling " + setting.fleet + " and forget its settings? Its history stays.")) {
                act(api.del("/monitoring/" + encodeURIComponent(setting.fleet)), "Removed " + setting.fleet + ".");
            }
        });
        const limits = Object.entries(setting.thresholds).sort().map(
            ([name, [warn, critical]]) => name + " " + show(warn) + " / " + show(critical)).join(", ");
        rows.append(el("tr", {},
            el("td", {}, ref("fleet", setting.fleet)), el("td", {}, setting.kind), el("td", {}, polling(setting)),
            el("td", {}, setting.every_minutes + " min"), el("td", {}, ref("credential", setting.credential)),
            el("td", {}, String(setting.targets)), el("td", {className: "small"}, limits || "the plugin's"),
            el("td", {}, ref("user", setting.owner)), el("td", {className: "small"}, time(setting.last_polled_at)),
            el("td", {className: "text-nowrap"}, edit, toggle, remove)));
    }
}

function showThresholds(values) {
    thresholdsBox.replaceChildren();
    const fleet = fleets.find((f) => f.name === form.elements.fleet.value);
    const metrics = fleet ? metricsOf(fleet.kind) : [];
    if (!metrics.length) {
        thresholdsBox.append(el("span", {className: "small text-body-secondary"},
            fleet ? "No installed plugin reads the status of a " + fleet.kind + " target." : "Choose a fleet."));
        return;
    }
    const table = el("table", {className: "table table-sm mb-0 mast-table"},
        el("thead", {}, el("tr", {}, el("th", {}, "Metric"), el("th", {}, "Warning"), el("th", {}, "Critical"),
                              el("th", {title: "Never warn on this metric, whatever the plugin says"}, "None"))));
    const body = el("tbody", {});
    for (const metric of metrics) {
        const given = (values || {})[metric.name] || [null, null];
        const cell = (index, fallback) => el("td", {}, el("input", {
            className: "form-control form-control-sm", type: "number", step: "any",
            name: "t-" + index + "-" + metric.name, value: show(given[index]),
            placeholder: show(fallback), "aria-label": metric.title + (index ? " critical" : " warning")}));
        // [null, null]: this fleet has no thresholds for the metric, which
        // is not the same as the plugin's (no entry)
        const off = given[0] === null && given[1] === null && (values || {})[metric.name] !== undefined;
        const none = el("input", {className: "form-check-input", type: "checkbox", name: "off-" + metric.name,
                                  checked: off, "aria-label": metric.title + ": no thresholds"});
        const row = el("tr", {},
            el("td", {className: "small"}, metric.title + (metric.unit ? " (" + metric.unit + ")" : "")
                + (metric.lower_is_worse ? ", lower is worse" : "")),
            cell(0, metric.warn), cell(1, metric.critical), el("td", {}, none));
        const inputs = row.querySelectorAll("input[type=number]");
        const sync = () => inputs.forEach((input) => { input.disabled = none.checked; });
        none.addEventListener("change", sync);
        sync();
        body.append(row);
    }
    table.append(body);
    const wrap = el("mast-table", {}, el("div", {className: "mast-table-wrap"}, table));
    wrap.setAttribute("nosort", "");
    thresholdsBox.append(wrap);
}

function fill(setting) {
    form.elements.fleet.value = setting.fleet;
    form.elements.every.value = String(setting.every_minutes);
    form.elements.credential.value = setting.credential || "";
    form.elements.enabled.checked = setting.enabled;
    showThresholds(setting.thresholds);
    reveal(form);
}

form.elements.fleet.addEventListener("change", () => {
    const current = state.settings.find((s) => s.fleet === form.elements.fleet.value);
    if (current) fill(current); else showThresholds({});
});

form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const fleet = fleets.find((f) => f.name === form.elements.fleet.value);
    if (!fleet) return;
    const thresholds = {};
    for (const metric of metricsOf(fleet.kind)) {
        if (form.elements["off-" + metric.name].checked) {
            thresholds[metric.name] = [null, null];
            continue;
        }
        const read = (index) => {
            const text = form.elements["t-" + index + "-" + metric.name].value.trim();
            return text === "" ? null : Number(text);
        };
        const warn = read(0);
        const critical = read(1);
        if (warn !== null || critical !== null) thresholds[metric.name] = [warn, critical];
    }
    const done = await act(api.put("/monitoring/" + encodeURIComponent(fleet.name), {
        every: Number(form.elements.every.value), credential: form.elements.credential.value,
        enabled: form.elements.enabled.checked, thresholds: thresholds, clear_thresholds: true,
    }), "Saved the polling of " + fleet.name + ".");
    if (done) conceal(form);
});

function options(select, items, current) {
    select.replaceChildren(...items.map(([value, text]) => el("option", {value: value}, text)));
    if (current !== undefined) select.value = current;
}

async function refresh() {
    try {
        state = await api.get("/monitoring");
    } catch (error) {
        showError(errorBox, error);
        return;
    }
    render();
}

async function start() {
    await refresh();
    try {
        fleets = (await api.get("/fleets")).fleets;
    } catch (error) {
        fleets = [];
    }
    let credentials = [];
    try {
        credentials = (await api.get("/credentials")).credentials;
    } catch (error) {
        credentials = [];
    }
    options(form.elements.fleet, [["", "Choose a fleet"]].concat(fleets.map((f) => [f.name, f.name + " (" + f.kind + ")"])), "");
    options(form.elements.every, state.intervals.map((n) => [String(n), n + (n === 1 ? " minute" : " minutes")]), "5");
    options(form.elements.credential, [["", "Choose a credential"]].concat(credentials.map((c) => [c.name, c.name])), "");
    showThresholds({});
}

start();
