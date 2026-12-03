// The custom elements of the web UI, shared by the pages of core and of the
// plugins. Each one is a plain custom element (no framework, no build
// step): a template writes it (see templates/_components.html), or a
// script makes it with the function next to it.
//
// <mast-time datetime="ISO" empty="never">: a time as people read it
// ("5 min ago", "in 3 h", a date when it is far), with the exact time on
// hover. Every one on the page is redrawn each half minute.

const live = new Set();
let timer = null;

const UNITS = [
    ["year", 365 * 24 * 3600], ["month", 30 * 24 * 3600], ["week", 7 * 24 * 3600],
    ["day", 24 * 3600], ["hour", 3600], ["minute", 60], ["second", 1],
];

let format = null;

// The time from now to `date`, in the largest unit that fits: "5 minutes
// ago", "in 2 hours". Further than a week away, the date itself.
export function relative(date, now = Date.now()) {
    const seconds = (date.getTime() - now) / 1000;
    const away = Math.abs(seconds);
    if (away < 45) return seconds < 0 ? "just now" : "in a moment";
    if (away >= 7 * 24 * 3600) {
        const sameYear = date.getFullYear() === new Date(now).getFullYear();
        return date.toLocaleDateString(undefined, sameYear
            ? {month: "short", day: "numeric"} : {year: "numeric", month: "short", day: "numeric"});
    }
    format = format || new Intl.RelativeTimeFormat(undefined, {numeric: "auto", style: "short"});
    for (const [unit, size] of UNITS) {
        if (away >= size) return format.format(Math.round(seconds / size), unit);
    }
    return format.format(Math.round(seconds), "second");
}

class MastTime extends HTMLElement {
    static observedAttributes = ["datetime", "empty"];

    connectedCallback() {
        this.render();
        live.add(this);
        if (!timer) {
            timer = setInterval(() => { for (const node of live) node.render(); }, 30000);
        }
    }

    disconnectedCallback() {
        live.delete(this);
    }

    attributeChangedCallback() {
        if (this.isConnected) this.render();
    }

    render() {
        const iso = this.getAttribute("datetime");
        const date = iso ? new Date(iso) : null;
        if (!date || isNaN(date)) {
            this.textContent = iso || this.getAttribute("empty") || "—";
            this.classList.toggle("text-body-secondary", !iso);
            this.removeAttribute("title");
            return;
        }
        this.classList.remove("text-body-secondary");
        this.textContent = relative(date);
        this.title = date.toLocaleString();
    }
}

if (!customElements.get("mast-time")) customElements.define("mast-time", MastTime);

// A <mast-time> for a script: time(job.created_at), time(null, "never")
export function time(iso, empty = "never") {
    const node = document.createElement("mast-time");
    if (iso) node.setAttribute("datetime", iso);
    node.setAttribute("empty", empty);
    return node;
}
