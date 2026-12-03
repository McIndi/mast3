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

// <mast-table name="jobs" filter>: the table inside it (from the table
// macro, or made by a script) sorts by a click on a header, shows only the
// rows that hold the text of its filter box (with `filter`), and counts
// its rows. A page script may redraw the rows at any time: the sort and
// the filter are applied again. With a name, the sort and the filter are
// kept in the URL (?jobs.sort=Status&jobs.q=dp1), so that a link or a
// reload shows the same rows.
//
// A cell sorts by its data-sort attribute, else by the time of a
// <mast-time> in it, else by its text. A row of one cell that spans the
// table ("Loading…", "No jobs.") is never sorted or hidden.

const collator = new Intl.Collator(undefined, {numeric: true, sensitivity: "base"});

function sortKey(cell) {
    if (!cell) return "";
    if (cell.dataset.sort !== undefined) return cell.dataset.sort;
    const when = cell.querySelector("mast-time[datetime]");
    if (when) return when.getAttribute("datetime");
    return cell.textContent.trim();
}

class MastTable extends HTMLElement {
    connectedCallback() {
        if (this.ready) return;
        this.table = this.querySelector("table");
        if (!this.table) return;
        this.ready = true;
        this.tbody = this.table.tBodies[0];
        this.sorted = {index: -1, ascending: true};
        // Filters of the page (a health, a fleet): name -> row => shown
        this.predicates = new Map();
        this.headers = [...this.table.tHead.rows[0].cells];
        this.headers.forEach((th, index) => {
            const label = th.textContent.trim();
            if (!label || th.hasAttribute("data-nosort")) return;
            const button = document.createElement("button");
            button.type = "button";
            button.className = "mast-sort";
            button.textContent = label;
            button.addEventListener("click", () => {
                const ascending = this.sorted.index === index ? !this.sorted.ascending : true;
                this.sortBy(index, ascending);
                this.remember();
            });
            th.replaceChildren(button);
        });
        if (this.hasAttribute("filter")) {
            this.box = document.createElement("input");
            this.box.type = "search";
            this.box.className = "form-control form-control-sm mast-table-filter";
            this.box.placeholder = "Filter";
            this.box.setAttribute("aria-label", "Filter the rows");
            this.box.addEventListener("input", () => { this.apply(); this.remember(); });
            this.prepend(this.box);
        }
        this.count = document.createElement("div");
        this.count.className = "mast-table-count";
        this.append(this.count);
        // Apply again whenever a script redraws the rows
        this.observer = new MutationObserver(() => this.apply());
        this.restore();
        this.apply();
    }

    disconnectedCallback() {
        if (this.observer) this.observer.disconnect();
    }

    observe() {
        this.observer.observe(this.tbody, {childList: true});
    }

    dataRows() {
        return [...this.tbody.rows].filter((row) => !(row.cells.length === 1 && row.cells[0].colSpan > 1));
    }

    sortBy(index, ascending) {
        this.sorted = {index, ascending};
        this.headers.forEach((th, n) => {
            if (n === index) th.setAttribute("aria-sort", ascending ? "ascending" : "descending");
            else th.removeAttribute("aria-sort");
        });
        this.apply();
    }

    apply() {
        // Our own moves of rows must not call us again
        this.observer.disconnect();
        const rows = this.dataRows();
        if (this.sorted.index >= 0) {
            const {index, ascending} = this.sorted;
            rows.slice().sort((a, b) => collator.compare(sortKey(a.cells[index]), sortKey(b.cells[index])) * (ascending ? 1 : -1))
                .forEach((row) => this.tbody.append(row));
        }
        const needle = this.box ? this.box.value.trim().toLowerCase() : "";
        let shown = 0;
        for (const row of rows) {
            const hide = (!!needle && !row.textContent.toLowerCase().includes(needle)) ||
                [...this.predicates.values()].some((shows) => !shows(row));
            row.hidden = hide;
            if (!hide) shown += 1;
        }
        this.count.textContent = !rows.length ? "" : shown === rows.length
            ? rows.length + (rows.length === 1 ? " row" : " rows") : shown + " of " + rows.length + " rows";
        this.observe();
    }

    // A filter of the page besides the filter box: setPredicate("health",
    // (row) => row.dataset.health === "ok"), or null to drop it
    setPredicate(name, shows) {
        if (shows) this.predicates.set(name, shows);
        else this.predicates.delete(name);
        if (this.ready) this.apply();
    }

    restore() {
        const name = this.getAttribute("name");
        if (!name) return;
        const params = new URLSearchParams(window.location.search);
        const sort = params.get(name + ".sort");
        if (sort) {
            const descending = sort.startsWith("-");
            const label = descending ? sort.slice(1) : sort;
            const index = this.headers.findIndex((th) => th.textContent.trim() === label);
            if (index >= 0) this.sortBy(index, !descending);
        }
        if (this.box) this.box.value = params.get(name + ".q") || "";
    }

    remember() {
        const name = this.getAttribute("name");
        if (!name) return;
        const url = new URL(window.location.href);
        const {index, ascending} = this.sorted;
        if (index >= 0) url.searchParams.set(name + ".sort", (ascending ? "" : "-") + this.headers[index].textContent.trim());
        else url.searchParams.delete(name + ".sort");
        if (this.box && this.box.value.trim()) url.searchParams.set(name + ".q", this.box.value.trim());
        else url.searchParams.delete(name + ".q");
        history.replaceState(history.state, "", url);
    }
}

if (!customElements.get("mast-table")) customElements.define("mast-table", MastTable);

// A table for a script, the same as the table macro makes: headers (text;
// "" for a column of buttons), and the options of <mast-table>. Fill its
// tbody (table.tBodies[0]) before or after it is on the page.
export function dataTable(headers, {name = "", filter = false, scroll = false, rows = []} = {}) {
    const wrap = document.createElement("mast-table");
    if (name) wrap.setAttribute("name", name);
    if (filter) wrap.setAttribute("filter", "");
    const box = document.createElement("div");
    box.className = "mast-table-wrap" + (scroll ? " mast-scroll" : "");
    const table = document.createElement("table");
    table.className = "table table-sm table-hover align-middle mast-table";
    const head = table.createTHead().insertRow();
    for (const header of headers) {
        const th = document.createElement("th");
        th.scope = "col";
        th.textContent = header;
        head.append(th);
    }
    const body = table.createTBody();
    for (const row of rows) body.append(row);
    box.append(table);
    wrap.append(box);
    return wrap;
}

// The drawers of the drawer macro (Bootstrap offcanvas). reveal(node)
// opens the drawer that holds node (or scrolls to node when it is in no
// drawer); conceal(node) closes it.
function drawerOf(node) {
    const drawer = node && node.closest(".mast-drawer");
    return drawer && window.bootstrap ? window.bootstrap.Offcanvas.getOrCreateInstance(drawer) : null;
}

export function reveal(node) {
    const drawer = drawerOf(node);
    if (drawer) drawer.show();
    else if (node) node.scrollIntoView({behavior: "smooth"});
}

export function conceal(node) {
    const drawer = drawerOf(node);
    if (drawer) drawer.hide();
}

// A notice of the alerts macro goes a few seconds after it is shown; an
// error stays until the next answer (showError) or a click on it.
const NOTICE_SECONDS = 6;
for (const box of document.querySelectorAll(".mast-alerts [data-notice]")) {
    let timer = null;
    new MutationObserver(() => {
        clearTimeout(timer);
        if (!box.classList.contains("d-none")) {
            timer = setTimeout(() => box.classList.add("d-none"), NOTICE_SECONDS * 1000);
        }
    }).observe(box, {attributes: true, attributeFilter: ["class"], childList: true, characterData: true, subtree: true});
}
for (const box of document.querySelectorAll(".mast-alerts [data-error]")) {
    box.title = "Click to close";
    box.addEventListener("click", () => box.classList.add("d-none"));
}

// <mast-refresh every="60">: each `every` seconds (while the page is in
// sight), fetch the page again and take the new content of each element
// with data-refresh="ID" from it. A <mast-table> applies its sort and
// filter to the new rows. Then the document gets a "mast:refreshed" event.
class MastRefresh extends HTMLElement {
    connectedCallback() {
        const seconds = Number(this.getAttribute("every")) || 60;
        this.timer = setInterval(() => { if (!document.hidden) this.refresh(); }, seconds * 1000);
    }

    disconnectedCallback() {
        clearInterval(this.timer);
    }

    async refresh() {
        let text;
        try {
            const response = await fetch(window.location.href, {credentials: "same-origin", headers: {"Accept": "text/html"}});
            if (!response.ok || response.redirected) return;
            text = await response.text();
        } catch (error) {
            return;
        }
        const fresh = new DOMParser().parseFromString(text, "text/html");
        for (const part of document.querySelectorAll("[data-refresh]")) {
            const found = fresh.querySelector('[data-refresh="' + CSS.escape(part.dataset.refresh) + '"]');
            if (found) part.replaceChildren(...[...found.childNodes].map((node) => document.importNode(node, true)));
        }
        document.dispatchEvent(new CustomEvent("mast:refreshed"));
    }
}

if (!customElements.get("mast-refresh")) customElements.define("mast-refresh", MastRefresh);
