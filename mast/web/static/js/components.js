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

// The page of a name, as in ui.ref(kind, name) of _components.html: the
// addresses come from the server (mast.web.refs, in <meta name="mast-refs">),
// only for the pages that the user may open. refUrl(kind, name) is null
// for any other.
let REFS = null;

export function refUrl(kind, name) {
    if (REFS === null) {
        const meta = document.querySelector('meta[name="mast-refs"]');
        try { REFS = meta ? JSON.parse(meta.content) : {}; } catch (error) { REFS = {}; }
    }
    const address = REFS[kind];
    return address && name ? address.replace("{}", encodeURIComponent(name)) : null;
}

// A link to the page of a name (plain text when the user may not open
// it): ref("target", "dp1"), ref("job", id) (its first 8 characters),
// ref("fleet", name, "other text").
export function ref(kind, name, label) {
    if (!name) {
        const none = document.createElement("span");
        none.className = "text-body-secondary";
        none.textContent = "—";
        return none;
    }
    const href = refUrl(kind, name);
    const node = document.createElement(href ? "a" : "span");
    node.className = "mast-ref mast-ref-" + kind;
    node.textContent = label !== undefined ? label : kind === "job" ? String(name).slice(0, 8) : name;
    if (href) node.href = href;
    if (kind === "job") node.title = "Job " + name;
    return node;
}

// Several names of one kind, joined with ", "
export function refs(kind, names, empty = "—") {
    const box = document.createElement("span");
    if (!names || !names.length) {
        box.className = "text-body-secondary";
        box.textContent = empty;
        return box;
    }
    names.forEach((name, index) => {
        if (index) box.append(", ");
        box.append(ref(kind, name));
    });
    return box;
}

// Who submitted a job or runs it: a user, or schedule:NAME (a link to
// the schedule)
export function submitter(name) {
    const text = String(name || "");
    if (!text.startsWith("schedule:")) return ref("user", text);
    const box = document.createElement("span");
    box.append("schedule ", ref("schedule", text.slice("schedule:".length)));
    return box;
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
        // selectable: a first column of checkboxes; the keys (data-key,
        // else data-target, of each row) that are checked stay checked
        // when a script or <mast-refresh> draws the rows again
        this.selection = new Set();
        if (this.hasAttribute("selectable")) this.addSelectColumn();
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
        if (this.selectAll) this.selectCells(rows);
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
        if (this.selectAll) this.selectionChanged();
        this.observe();
    }

    static keyOf(row) {
        return row.dataset.key || row.dataset.target || "";
    }

    addSelectColumn() {
        const th = document.createElement("th");
        th.className = "mast-select";
        th.setAttribute("data-nosort", "");
        this.selectAll = document.createElement("input");
        this.selectAll.type = "checkbox";
        this.selectAll.className = "form-check-input";
        this.selectAll.setAttribute("aria-label", "Select the rows that are shown");
        this.selectAll.addEventListener("change", () => {
            for (const row of this.dataRows()) {
                if (row.hidden) continue;
                if (this.selectAll.checked) this.selection.add(MastTable.keyOf(row));
                else this.selection.delete(MastTable.keyOf(row));
            }
            this.selectCells(this.dataRows());
            this.selectionChanged();
        });
        th.append(this.selectAll);
        this.table.tHead.rows[0].prepend(th);
    }

    // A checkbox in the first cell of each row, checked from the selection
    selectCells(rows) {
        const keys = new Set(rows.map(MastTable.keyOf));
        // A row that is gone is no longer selected
        for (const key of [...this.selection]) if (!keys.has(key)) this.selection.delete(key);
        for (const row of [...this.tbody.rows]) {
            if (!rows.includes(row)) {
                // "Loading…", "No rows": it spans the new column too
                if (row.cells.length === 1) row.cells[0].colSpan = this.table.tHead.rows[0].cells.length;
                continue;
            }
            let box = row.querySelector(":scope > td.mast-select > input");
            if (!box) {
                const td = document.createElement("td");
                td.className = "mast-select";
                box = document.createElement("input");
                box.type = "checkbox";
                box.className = "form-check-input";
                box.setAttribute("aria-label", "Select " + MastTable.keyOf(row));
                box.addEventListener("change", () => {
                    if (box.checked) this.selection.add(MastTable.keyOf(row));
                    else this.selection.delete(MastTable.keyOf(row));
                    this.selectionChanged();
                });
                td.append(box);
                row.prepend(td);
            }
            box.checked = this.selection.has(MastTable.keyOf(row));
            row.classList.toggle("table-active", box.checked);
        }
    }

    selectionChanged() {
        const shown = this.dataRows().filter((row) => !row.hidden);
        const checked = shown.filter((row) => this.selection.has(MastTable.keyOf(row))).length;
        this.selectAll.checked = !!shown.length && checked === shown.length;
        this.selectAll.indeterminate = checked > 0 && checked < shown.length;
        for (const row of this.dataRows()) row.classList.toggle("table-active", this.selection.has(MastTable.keyOf(row)));
        this.dispatchEvent(new CustomEvent("mast:selection", {bubbles: true, detail: {keys: this.selected()}}));
    }

    // The keys of the rows that are selected, in the order of the table
    selected() {
        return this.dataRows().map(MastTable.keyOf).filter((key) => this.selection.has(key));
    }

    // The rows that are selected
    selectedRows() {
        return this.dataRows().filter((row) => this.selection.has(MastTable.keyOf(row)));
    }

    clearSelection() {
        this.selection.clear();
        this.selectCells(this.dataRows());
        this.selectionChanged();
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

// <mast-tabs> (the tabs and tab_panel macros): one view of a page at a
// time. The view is in the hash of the address (#network), so that a
// link, a reload or the Back button shows the same one; a hash that is
// the id of an element inside a panel shows that panel. Without a hash,
// the tab of the attribute `default`, else the first. The arrow keys,
// Home and End move between the tabs. Each time a view is shown, the
// element sends "mast:tab" ({tab, first}: first is true the first time),
// so that a page loads what a view needs when it is first shown.
// setHidden(id, true) takes a tab away (a view with nothing in it), and
// setCount(id, n) shows a count on it.
class MastTabs extends HTMLElement {
    connectedCallback() {
        if (this.ready) return;
        this.ready = true;
        this.links = [...this.querySelectorAll(":scope > .mast-tabs [data-tab]")];
        this.panels = new Map([...this.querySelectorAll(":scope > [data-tab-panel]")]
            .map((panel) => [panel.dataset.tabPanel, panel]));
        this.seen = new Set();
        for (const link of this.links) {
            link.addEventListener("click", (event) => {
                event.preventDefault();
                this.choose(link.dataset.tab);
            });
            link.addEventListener("keydown", (event) => this.key(event, link));
        }
        this.onHash = () => this.fromHash(false);
        window.addEventListener("hashchange", this.onHash);
        // After the page's own scripts have listened for mast:tab
        queueMicrotask(() => this.fromHash(true));
    }

    disconnectedCallback() {
        window.removeEventListener("hashchange", this.onHash);
    }

    shown() {
        return this.links.filter((link) => !link.closest("li").hidden);
    }

    // The tab of the hash, or the one that holds the element it names
    tabOfHash() {
        const hash = decodeURIComponent(window.location.hash.slice(1));
        if (!hash) return null;
        if (this.panels.has(hash)) return hash;
        const node = document.getElementById(hash);
        const panel = node && node.closest("[data-tab-panel]");
        return panel && this.panels.get(panel.dataset.tabPanel) === panel ? panel.dataset.tabPanel : null;
    }

    fromHash(first) {
        const wanted = this.tabOfHash();
        if (wanted) this.show(wanted);
        else if (first || !this.current) this.show(this.getAttribute("default") || (this.shown()[0] || {dataset: {}}).dataset.tab);
    }

    // A click: show it, and put it in the address without a new entry
    // in the history for each click
    choose(id) {
        this.show(id);
        const url = new URL(window.location.href);
        url.hash = id;
        history.replaceState(history.state, "", url);
    }

    key(event, link) {
        const tabs = this.shown();
        const at = tabs.indexOf(link);
        const next = {ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: tabs.length - 1}[event.key];
        if (next === undefined) return;
        event.preventDefault();
        const target = tabs[(next + tabs.length) % tabs.length];
        target.focus();
        this.choose(target.dataset.tab);
    }

    show(id) {
        if (!id || !this.panels.has(id)) return;
        const link = this.links.find((l) => l.dataset.tab === id);
        if (link && link.closest("li").hidden) return;
        this.current = id;
        for (const tab of this.links) {
            const active = tab.dataset.tab === id;
            tab.classList.toggle("active", active);
            tab.setAttribute("aria-selected", String(active));
            tab.tabIndex = active ? 0 : -1;
        }
        for (const [name, panel] of this.panels) panel.hidden = name !== id;
        const first = !this.seen.has(id);
        this.seen.add(id);
        this.dispatchEvent(new CustomEvent("mast:tab", {bubbles: true, detail: {tab: id, first}}));
    }

    setHidden(id, hidden) {
        const link = this.links.find((l) => l.dataset.tab === id);
        if (!link) return;
        link.closest("li").hidden = hidden;
        if (hidden && this.current === id) this.show((this.shown()[0] || {dataset: {}}).dataset.tab);
    }

    setCount(id, count) {
        const link = this.links.find((l) => l.dataset.tab === id);
        if (!link) return;
        let badge = link.querySelector(".mast-tab-count");
        if (!badge) {
            badge = document.createElement("span");
            badge.className = "badge rounded-pill mast-tab-count";
            link.append(" ", badge);
        }
        badge.textContent = count === null || count === undefined ? "" : String(count);
        badge.hidden = badge.textContent === "";
    }
}

if (!customElements.get("mast-tabs")) customElements.define("mast-tabs", MastTabs);

// The <mast-tabs> of the page, if it has one
export function pageTabs() {
    return document.querySelector("mast-tabs");
}

// handler(tab, first) each time a view of the page's tabs is shown,
// also for the one that is shown already: first is true the first time
// that this handler sees that view. Whichever script runs first, no
// view is missed.
export function onTab(handler) {
    const tabs = pageTabs();
    if (!tabs) return;
    const seen = new Set();
    const call = (tab) => {
        const first = !seen.has(tab);
        seen.add(tab);
        handler(tab, first);
    };
    tabs.addEventListener("mast:tab", (event) => call(event.detail.tab));
    if (tabs.current) call(tabs.current);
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

// The action bar of a selectable table (the action_bar macro): shown while
// rows of <mast-table name="NAME"> are selected, with their count.
// Its buttons act on table.selected().
for (const bar of document.querySelectorAll("[data-actions-for]")) {
    const table = document.querySelector('mast-table[name="' + CSS.escape(bar.dataset.actionsFor) + '"]');
    if (!table) continue;
    const count = bar.querySelector("[data-selected-count]");
    table.addEventListener("mast:selection", (event) => {
        const n = event.detail.keys.length;
        bar.hidden = !n;
        if (count) count.textContent = n + " selected";
    });
    const clear = bar.querySelector("[data-clear-selection]");
    if (clear) clear.addEventListener("click", () => table.clearSelection());
}
