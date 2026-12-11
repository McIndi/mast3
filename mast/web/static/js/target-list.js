// The Targets page: the server draws the rows (and draws them again each
// minute, <mast-refresh>); this script adds a sparkline of a day of the
// charted metric of each target (/api/v1/status/<target>/history), and
// the filters by health and by fleet, which it keeps in the URL
// (?health=problems&fleet=lab), and the fleets: the selected targets go
// into a fleet or out of one (the action bar), and the Fleets drawer adds,
// changes and removes fleets (/api/v1/fleets), for the users who may.
import {api, el, pageTabs, ref, refs, showError} from "./api.js";
import {sparklines} from "./sparklines.js";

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

// After a refresh the rows are new: draw them again
function drawSparklines() {
    sparklines(document.querySelector("[data-target-rows]"));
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
    drawSparklines();
    if (updated) updated.textContent = "Updated " + new Date().toLocaleTimeString();
});

customElements.whenDefined("mast-table").then(() => {
    showHealth();
    showFleet();
});
drawSparklines();

// --- Fleets ---------------------------------------------------------------

const fleetBox = document.querySelector("[data-fleet-editor]");
const fleetList = document.querySelector("[data-fleet-list]");
const fleetForm = document.querySelector("[data-fleet-form]");
const addMenu = document.querySelector("[data-add-to-fleet]");
const removeMenu = document.querySelector("[data-remove-from-fleet]");
const errorBox = document.querySelector("[data-error]");
const notice = document.querySelector("[data-notice]");
const may = fleetBox ? {add: !!fleetBox.dataset.mayAdd, update: !!fleetBox.dataset.mayUpdate,
                        remove: !!fleetBox.dataset.mayRemove} : {};
let fleets = [];

function say(message) {
    if (!notice) return;
    notice.textContent = message;
    notice.classList.remove("d-none");
}

// Run a change; then the fleets and the rows are drawn again
async function act(promise, message) {
    try {
        await promise;
        showError(errorBox, null);
        say(message);
        if (table && table.clearSelection) table.clearSelection();
        await loadFleets();
        // The fleet filter lists the fleets; the first fleet adds it
        if (!fleetSelect && fleets.length) {
            window.location.reload();
            return true;
        }
        if (fleetSelect) {
            const value = fleetSelect.value;
            fleetSelect.replaceChildren(el("option", {value: ""}, "All fleets"),
                ...fleets.map((fleet) => el("option", {}, fleet.name)));
            fleetSelect.value = fleets.some((fleet) => fleet.name === value) ? value : "";
            showFleet();
        }
        const refresher = document.querySelector("mast-refresh");
        if (refresher) await refresher.refresh(); else window.location.reload();
        return true;
    } catch (error) {
        showError(errorBox, error);
        return false;
    }
}

function selectedRows() {
    return table && table.selectedRows ? table.selectedRows() : [];
}

// The fleets that every selected target may be in (of a kind that each is)
function fitting(rows) {
    return fleets.filter((fleet) => rows.every((row) => row.dataset.isA.split(" ").includes(fleet.kind)));
}

function drawMenus() {
    const rows = selectedRows();
    const names = rows.map((row) => row.dataset.target);
    if (addMenu) {
        const items = fitting(rows).map((fleet) => {
            const missing = names.filter((n) => !fleet.members.includes(n));
            const button = el("button", {type: "button", className: "dropdown-item", disabled: !missing.length || !may.update || fleet.may_change === false},
                fleet.name, el("span", {className: "text-body-secondary small ms-2"},
                    missing.length ? "+" + missing.length : "all in it"));
            button.addEventListener("click", () => act(
                // Only these: the members that the user does not see stay
                api.patch("/fleets/" + encodeURIComponent(fleet.name), {add_members: missing}),
                "Added " + missing.join(", ") + " to the fleet " + fleet.name + "."));
            return el("li", {}, button);
        });
        if (!items.length) items.push(el("li", {}, el("span", {className: "dropdown-item-text small text-body-secondary"},
            "No fleet of a kind that they all are.")));
        if (may.add) {
            const create = el("button", {type: "button", className: "dropdown-item"}, "New fleet with them…");
            create.addEventListener("click", () => newFleet(rows));
            items.push(el("li", {}, el("hr", {className: "dropdown-divider"})), el("li", {}, create));
        }
        addMenu.replaceChildren(...items);
    }
    if (removeMenu) {
        const items = fleets.filter((fleet) => names.some((n) => fleet.members.includes(n))).map((fleet) => {
            const leaving = names.filter((n) => fleet.members.includes(n));
            const button = el("button", {type: "button", className: "dropdown-item", disabled: !may.update || fleet.may_change === false},
                fleet.name, el("span", {className: "text-body-secondary small ms-2"}, "−" + leaving.length));
            button.addEventListener("click", () => act(
                api.patch("/fleets/" + encodeURIComponent(fleet.name), {remove_members: leaving}),
                "Took " + leaving.join(", ") + " out of the fleet " + fleet.name + "."));
            return el("li", {}, button);
        });
        removeMenu.replaceChildren(...(items.length ? items : [el("li", {},
            el("span", {className: "dropdown-item-text small text-body-secondary"}, "They are in no fleet."))]));
    }
    if (fleetForm) {
        const box = fleetForm.querySelector("[data-with-selection]");
        box.classList.toggle("d-none", !names.length);
        box.querySelector("[data-selection-names]").textContent = names.join(", ");
    }
}

// The New fleet form of the Fleets view, with the kind that the selected
// targets all are
function newFleet(rows) {
    const common = rows.length ? rows[0].dataset.isA.split(" ").filter((kind) =>
        rows.every((row) => row.dataset.isA.split(" ").includes(kind))) : [];
    if (common.length) fleetForm.elements.kind.value = common[0];
    fleetForm.elements.with_selection.checked = true;
    pageTabs().choose("fleets");
    fleetForm.elements.name.focus();
}

// A fleet: its kind, its members and its description; Edit opens a form
// for the description and Production, Remove removes it (its targets stay)
function fleetCard(fleet) {
    const id = "fe-" + fleet.name;
    const actions = el("div", {className: "d-flex gap-1 ms-auto"});
    let editor = null;
    // may_change: w on mast/fleets/NAME; the server checks it again
    if (may.update && fleet.may_change !== false) {
        const description = el("input", {className: "form-control form-control-sm", id: id + "-d", value: fleet.description || "",
                                          placeholder: "What the fleet is for"});
        const production = el("input", {className: "form-check-input", type: "checkbox", checked: fleet.production, id: id + "-p"});
        const save = el("button", {type: "submit", className: "btn btn-sm btn-primary"}, "Save");
        const cancel = el("button", {type: "button", className: "btn btn-sm btn-outline-secondary"}, "Cancel");
        editor = el("form", {className: "row g-2 align-items-end mt-1", hidden: true},
            el("div", {className: "col-12 col-md-7"},
               el("label", {className: "form-label small mb-0", for: id + "-d"}, "Description"), description),
            el("div", {className: "col-auto"},
               el("div", {className: "form-check mb-1"}, production,
                  el("label", {className: "form-check-label small", for: id + "-p"}, "Production"),
                  el("div", {className: "form-text mt-0"}, "Its members are marked production."))),
            el("div", {className: "col-auto d-flex gap-1"}, save, cancel));
        const edit = el("button", {type: "button", className: "btn btn-sm btn-outline-primary"}, "Edit");
        edit.addEventListener("click", () => { editor.hidden = false; edit.hidden = true; description.focus(); });
        cancel.addEventListener("click", () => {
            editor.hidden = true;
            edit.hidden = false;
            description.value = fleet.description || "";
            production.checked = fleet.production;
        });
        editor.addEventListener("submit", (event) => {
            event.preventDefault();
            act(api.patch("/fleets/" + encodeURIComponent(fleet.name),
                          {description: description.value, production: production.checked}),
                "Saved the fleet " + fleet.name + ".");
        });
        actions.append(edit);
    }
    if (may.remove && fleet.may_change !== false) {
        const remove = el("button", {type: "button", className: "btn btn-sm btn-outline-danger"}, "Remove");
        remove.addEventListener("click", () => {
            if (window.confirm("Remove the fleet " + fleet.name + "? Its targets stay.")) {
                act(api.del("/fleets/" + encodeURIComponent(fleet.name)), "Removed the fleet " + fleet.name + ".");
            }
        });
        actions.append(remove);
    }
    const show = el("a", {href: "?fleet=" + encodeURIComponent(fleet.name), className: "small"}, "Show its targets");
    show.addEventListener("click", (event) => {
        event.preventDefault();
        if (fleetSelect) {
            fleetSelect.value = fleet.name;
            fleetSelect.dispatchEvent(new Event("change"));
        }
        pageTabs().choose("targets");
    });
    return el("div", {className: "mast-fleet"},
        el("div", {className: "d-flex align-items-baseline gap-2"},
           el("strong", {}, ref("fleet", fleet.name)), el("span", {className: "small text-body-secondary"}, fleet.kind),
           fleet.production ? el("span", {className: "badge text-bg-danger", dataset: {icon: "shield"}}, "production") : null,
           show, actions),
        el("div", {className: "small" + (fleet.description ? "" : " text-body-secondary fst-italic")},
           fleet.description || "No description."),
        el("div", {className: "small mb-1"}, "Members: ", refs("target", fleet.members, "none yet")),
        editor);
}

async function loadFleets() {
    if (!fleetBox) return;
    try {
        fleets = (await api.get("/fleets")).fleets;
    } catch (error) {
        fleetList.textContent = error.message;
        return;
    }
    fleetList.replaceChildren(...(fleets.length ? fleets.map(fleetCard)
        : [el("p", {className: "small text-body-secondary"}, "No fleets yet.")]));
    drawMenus();
}

if (fleetForm) {
    fleetForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        const members = fleetForm.elements.with_selection.checked ? selectedRows().map((row) => row.dataset.target) : [];
        const data = {name: fleetForm.elements.name.value.trim(), kind: fleetForm.elements.kind.value,
                      description: fleetForm.elements.description.value,
                      production: fleetForm.elements.production.checked, members: members};
        if (await act(api.post("/fleets", data), "Added the fleet " + data.name +
                      (members.length ? " with " + members.join(", ") : "") + ".")) {
            fleetForm.reset();
            if (table) table.clearSelection();
        }
    });
}
if (table) table.addEventListener("mast:selection", drawMenus);
loadFleets();
