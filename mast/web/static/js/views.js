// The views of the plugins (mast/web/views.py): the same table for one
// target, for the members of a fleet and for every target the user sees.
// The views macro of _components.html makes the container:
//
//   <div data-views data-views-targets="dp1" data-views-single>
//     <button data-view="linux/users">Users</button> ...
//     <div data-view-body></div>
//   </div>
//
// data-views-targets: the scope (empty: every target the user sees);
// data-views-single: one target, so no Target column. A view loads when it
// is chosen, and its container is first shown (in a tab of the page). Its
// actions are buttons that open Run a command (command-dialog.js) with the
// command chosen and the values filled in (data-run-values).
import {api, dataTable, el, onTab, ref} from "./api.js";

function runButton(action, targets, values, small) {
    return el("button", {
        type: "button",
        className: "btn btn-sm " + (small ? "btn-outline-secondary py-0" : "btn-outline-primary"),
        dataset: {runCommand: action.command, runTargets: targets.join(" "),
                  runValues: JSON.stringify(values || {})},
        title: action.command,
    }, action.label);
}

// The actions of a row: up to two buttons, or a menu of them
function rowMenu(view, row) {
    const actions = row.actions.map((mine) => [view.actions[mine.index], mine.values]);
    if (actions.length <= 2) {
        return el("div", {className: "d-inline-flex gap-1"},
                  ...actions.map(([action, values]) => runButton(action, [row.target], values, true)));
    }
    const items = actions.map(([action, values]) => {
        const item = runButton(action, [row.target], values, true);
        item.className = "dropdown-item small";
        return el("li", {}, item);
    });
    return el("div", {className: "dropdown"},
              el("button", {type: "button", className: "btn btn-sm btn-outline-secondary py-0 dropdown-toggle",
                            dataset: {bsToggle: "dropdown"}, "aria-expanded": "false"}, "Actions"),
              el("ul", {className: "dropdown-menu dropdown-menu-end"}, ...items));
}

function cell(column, value) {
    const td = el("td", {});
    if (column.key === "target") {
        td.append(ref("target", String(value)));
    } else {
        td.textContent = value === null || value === undefined ? "" : String(value);
        if (typeof value === "number") td.dataset.sort = String(value);
    }
    return td;
}

function draw(box, view, scope, single) {
    const columns = view.columns.filter((c) => !(single && c.key === "target"));
    const rowActions = view.actions.filter((a) => a.row);
    const top = view.actions.filter((a) => !a.row && a.allowed);
    const parts = [];
    if (view.help) parts.push(el("p", {className: "small text-body-secondary mb-2"}, view.help));
    for (const note of view.notes) parts.push(el("p", {className: "small text-warning-emphasis mb-1"}, note));
    if (top.length) {
        // On the targets of the view (those it is about and that the user
        // may see it of; the server checked the action on them), not the
        // whole scope: a fleet may have members of other kinds
        const on = view.targets;
        // The first few as buttons, the others in a menu
        const shown = top.slice(0, 4).map((a) => runButton(a, on, a.values, false));
        const rest = top.slice(4).map((a) => {
            const item = runButton(a, on, a.values, false);
            item.className = "dropdown-item small";
            return el("li", {}, item);
        });
        if (rest.length) {
            shown.push(el("div", {className: "dropdown"},
                el("button", {type: "button", className: "btn btn-sm btn-outline-primary dropdown-toggle",
                              dataset: {bsToggle: "dropdown"}, "aria-expanded": "false"}, "More"),
                el("ul", {className: "dropdown-menu"}, ...rest)));
        }
        parts.push(el("div", {className: "d-flex flex-wrap gap-2 mb-2", dataset: {viewActions: ""}}, ...shown));
    }
    const headers = columns.map((c) => c.title);
    if (rowActions.length) headers.push("");
    const rows = view.rows.map((row) => {
        const tr = el("tr", {dataset: {target: row.target || ""}},
                      ...columns.map((c) => cell(c, row.cells[c.key])));
        if (rowActions.length) tr.append(el("td", {className: "text-nowrap text-end"}, rowMenu(view, row)));
        return tr;
    });
    if (!rows.length) {
        rows.push(el("tr", {}, el("td", {colSpan: headers.length || 1, className: "text-body-secondary"},
                                  view.search && box.dataset.query ? "Nothing matches." : "None.")));
    }
    const table = dataTable(headers, {filter: !view.search, rows: rows});
    parts.push(table);
    box.replaceChildren(...parts);
}

function setUp(container) {
    const scope = (container.dataset.viewsTargets || "").split(/\s+/).filter(Boolean);
    const single = "viewsSingle" in container.dataset;
    const buttons = [...container.querySelectorAll("[data-view]")];
    const body = container.querySelector("[data-view-body]");
    const searchForm = container.querySelector("[data-view-search-form]");
    const searchInput = searchForm && searchForm.querySelector("input");
    const searchHelp = container.querySelector("[data-view-search-help]");
    let current = null;
    let asked = 0;

    async function load() {
        const mine = ++asked;
        const button = buttons.find((b) => b.dataset.view === current);
        const params = new URLSearchParams();
        for (const name of scope) params.append("targets", name);
        const search = button && button.dataset.viewSearch;
        const query = search && searchInput ? searchInput.value.trim() : "";
        if (query) params.set("q", query);
        body.dataset.query = query;
        if (searchForm) {
            searchForm.hidden = !search;
            if (search) {
                searchHelp.textContent = search;
                searchInput.dataset.complete = button.dataset.viewComplete || "";
                searchInput.dataset.completeTargets = scope.join(" ");
            }
        }
        body.replaceChildren(el("p", {className: "small text-body-secondary"}, "Loading…"));
        try {
            const view = await api.get("/views/" + current + "?" + params);
            if (mine !== asked) return;
            draw(body, view, scope, single);
        } catch (error) {
            if (mine !== asked) return;
            body.replaceChildren(el("div", {className: "alert alert-danger small py-2"}, error.message));
        }
    }

    function choose(name, remember = true) {
        current = name;
        for (const button of buttons) {
            const on = button.dataset.view === name;
            button.classList.toggle("active", on);
            button.setAttribute("aria-pressed", on ? "true" : "false");
        }
        if (remember) {
            const url = new URL(window.location.href);
            url.searchParams.set("view", name);
            history.replaceState(history.state, "", url);
        }
        load();
    }

    for (const button of buttons) {
        button.addEventListener("click", () => {
            if (searchInput) searchInput.value = "";
            choose(button.dataset.view);
        });
    }
    if (searchForm) {
        searchForm.addEventListener("submit", (event) => {
            event.preventDefault();
            load();
        });
    }

    function start() {
        if (current || !buttons.length) return;
        const wanted = new URLSearchParams(window.location.search).get("view");
        // ?view=linux/ports, or ?view=ports when the page has one plugin
        const first = buttons.find((b) => b.dataset.view === wanted) ||
            buttons.find((b) => b.dataset.view.split("/")[1] === wanted) || buttons[0];
        if (searchInput) searchInput.value = new URLSearchParams(window.location.search).get("q") || "";
        choose(first.dataset.view, false);
    }

    const panel = container.closest("[data-tab-panel]");
    if (panel) {
        onTab((tab) => { if (tab === panel.dataset.tabPanel) start(); });
    } else {
        start();
    }
}

for (const container of document.querySelectorAll("[data-views]")) setUp(container);

// The actions of the plugins next to a part of a page of core:
//   <div data-near="network.addresses" data-near-targets="dp1"></div>
// gets a button for each that the user may run on those targets.
async function nearActions(box) {
    const targets = (box.dataset.nearTargets || "").split(/\s+/).filter(Boolean);
    const params = new URLSearchParams({near: box.dataset.near});
    for (const name of targets) params.append("targets", name);
    try {
        const answer = await api.get("/actions?" + params);
        box.replaceChildren(...answer.actions.map((a) => runButton(a, targets, a.values, true)));
        box.hidden = !answer.actions.length;
    } catch (error) {
        box.hidden = true;
    }
}

function allNear() {
    for (const box of document.querySelectorAll("[data-near]:not([data-near-loaded])")) {
        box.dataset.nearLoaded = "";
        nearActions(box);
    }
}

allNear();
// A part that <mast-refresh> draws again comes without them
document.addEventListener("mast:refreshed", allNear);
