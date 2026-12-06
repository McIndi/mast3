// Admin -> Configuration: the options of the files of etc/default and
// etc/local, and the settings in the database (/api/v1/config, see
// mast.config.settings).
import {api, el, ref, showError, conceal, reveal} from "./api.js";

const fileRows = document.querySelector("[data-file-rows]");
const databaseRows = document.querySelector("[data-database-rows]");
const form = document.querySelector("[data-config-form]");
const valueBox = form.querySelector("[data-value-box]");
const optionHelp = form.querySelector("[data-option-help]");
const title = document.querySelector("[data-editor-title]");
const addButton = document.querySelector("[data-add-option]");
const errorBox = document.querySelector("[data-error]");
const notice = document.querySelector("[data-notice]");
let state = {entries: [], database: [], files: [], intervals: [], may_change: false};
// What the form changes: an entry, or null for a new option
let editing = null;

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

function source(entry) {
    const tone = {default: "text-bg-secondary", local: "text-bg-primary", "local only": "text-bg-warning"}[entry.source];
    return el("span", {className: "badge " + (tone || "text-bg-light")}, entry.source);
}

function buttons(entry) {
    const cell = el("td", {className: "text-nowrap"});
    if (!state.may_change) return cell;
    if (entry.file === "database" && entry.option === "thresholds") {
        cell.append(el("a", {className: "btn btn-sm btn-outline-secondary", href: "/admin/monitoring"}, "Monitoring"));
        return cell;
    }
    if (entry.protected) {
        cell.append(el("span", {className: "small text-body-secondary",
                                title: "A wrong value would stop MAST or this page: change it with mast config set."},
                       "command line only"));
        return cell;
    }
    const edit = el("button", {className: "btn btn-sm btn-outline-secondary me-1", type: "button"}, "Edit");
    edit.addEventListener("click", () => open(entry));
    cell.append(edit);
    if (entry.file !== "database" && entry.source !== "default") {
        const reset = el("button", {className: "btn btn-sm btn-outline-danger", type: "button"},
                         entry.source === "local only" ? "Remove" : "Reset to default");
        reset.addEventListener("click", () => {
            const what = entry.file + " [" + entry.section + "] " + entry.option;
            if (window.confirm("Remove " + what + " from etc/local" +
                               (entry.source === "local" ? ", so that its default is used again?" : "?"))) {
                act(api.post("/config/unset", {file: entry.file, section: entry.section, option: entry.option}),
                    "Removed " + what + " from etc/local. Restart MAST for it to take effect.");
            }
        });
        cell.append(reset);
    }
    return cell;
}

function valueCell(entry) {
    const cell = el("td", {className: "font-monospace small text-break"}, entry.value || "");
    if (entry.help) cell.title = entry.help;
    return cell;
}

function render() {
    fileRows.replaceChildren();
    for (const entry of state.entries) {
        fileRows.append(el("tr", {},
            el("td", {className: "font-monospace"}, entry.file),
            el("td", {className: "font-monospace"}, entry.section),
            el("td", {className: "font-monospace", title: entry.help || ""}, entry.option),
            valueCell(entry),
            el("td", {className: "font-monospace small text-body-secondary text-break"},
               entry.default === null ? "—" : entry.default),
            el("td", {}, source(entry)), buttons(entry)));
    }
    if (!state.entries.length) {
        fileRows.append(el("tr", {}, el("td", {colSpan: 7, className: "text-body-secondary"},
                                         "No configuration file was found in etc/default or etc/local.")));
    }
    databaseRows.replaceChildren();
    for (const entry of state.database) {
        const fleet = entry.section.replace(/^monitoring /, "");
        databaseRows.append(el("tr", {},
            el("td", {className: "text-nowrap"}, ref("fleet", fleet)), el("td", {className: "font-monospace"}, entry.option),
            valueCell(entry), el("td", {className: "small"}, entry.help), buttons(entry)));
    }
    if (!state.database.length) {
        databaseRows.append(el("tr", {}, el("td", {colSpan: 5, className: "text-body-secondary"},
            "No fleet is polled. Admin → Monitoring polls one.")));
    }
    addButton.hidden = !state.may_change;
}

function input(entry) {
    const kind = entry ? entry.kind : "text";
    const current = entry && !entry.secret ? (entry.value || "") : "";
    let field;
    if (entry && entry.file === "database" && entry.option === "every_minutes") {
        field = el("select", {className: "form-select form-select-sm", id: "c-value", name: "value"},
                   ...state.intervals.map((n) => el("option", {value: String(n)}, n + (n === 1 ? " minute" : " minutes"))));
        field.value = current;
    } else if (kind === "boolean") {
        field = el("select", {className: "form-select form-select-sm", id: "c-value", name: "value"},
                   el("option", {value: "true"}, "true"), el("option", {value: "false"}, "false"));
        field.value = ["on", "true", "t", "yes", "y"].includes(current.toLowerCase()) ? "true" : "false";
    } else {
        field = el("input", {className: "form-control form-control-sm font-monospace", id: "c-value", name: "value",
                             type: entry && entry.secret ? "password" : (kind === "number" ? "number" : "text"),
                             step: "1", value: current, required: true});
        if (entry && entry.secret) field.placeholder = "The new value (the current one is not shown)";
    }
    const parts = [el("label", {className: "form-label small", for: "c-value"}, "Value")];
    parts.push(field);
    if (entry && entry.default !== null && entry.default !== undefined) {
        parts.push(el("div", {className: "form-text"}, "Default: ", el("code", {}, entry.default || "(empty)")));
    }
    valueBox.replaceChildren(...parts);
}

function open(entry) {
    editing = entry;
    const fixed = entry !== null;
    const files = fixed && entry.file === "database" ? ["database"] : state.files;
    form.elements.file.replaceChildren(...files.map((name) => el("option", {value: name}, name)));
    form.elements.file.value = fixed ? entry.file : (state.files[0] || "");
    form.elements.section.value = fixed ? entry.section : "";
    form.elements.option.value = fixed ? entry.option : "";
    for (const name of ["file", "section", "option"]) form.elements[name].disabled = fixed;
    title.textContent = fixed ? "Change an option" : "Add an option";
    optionHelp.textContent = fixed ? (entry.help || "The default file says nothing about this option.")
        : "An option that MAST or a plugin reads but that the default file does not have (one that is only in its comments, for example). It is written to etc/local.";
    input(entry);
    reveal(form);
}

addButton.addEventListener("click", () => open(null));

form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const body = {file: form.elements.file.value, section: form.elements.section.value.trim(),
                  option: form.elements.option.value.trim(), value: form.elements.value.value};
    if (editing === null) body.new = true;
    const what = body.file + " [" + body.section + "] " + body.option;
    const message = body.file === "database" ? "Saved " + what + ". It takes effect at once."
        : "Saved " + what + " in etc/local. Restart MAST for it to take effect.";
    const done = await act(api.post("/config/set", body), message);
    if (done) conceal(form);
});

async function refresh() {
    try {
        state = await api.get("/config");
    } catch (error) {
        showError(errorBox, error);
        return;
    }
    render();
}

refresh();
