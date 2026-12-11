// The dialog that runs a command (the command_dialog macro of
// _components.html): find a command, fill in the form that forms.js makes
// from its options, and run it. Its target bar (targets.js) holds the
// targets and how to log in, so that every form works as it does
// elsewhere: the choices that are configured on the targets, the stored
// credentials that fit them, Test.
//
// A button opens it (see the macro): data-run-command, data-run-targets,
// data-run-selection (the selected rows of a <mast-table>, whose data-is-a
// keeps the list to the commands that fit them all), data-run-category,
// data-run-job ("Edit and run again": the form filled in from a job),
// data-run-values (JSON: the values of the form, from a button next to some
// data, see views.js). So
// does ?run=COMMAND (with ?appliance= and ?from=JOB) when the page loads.
//
// A job that starts stays on this page: the dialog says so, with a link to
// it. A command that runs at once shows its result in the dialog.
//
// It lists only the commands that you may run on all of its targets
// (/api/v1/commands?targets=, mast.permissions.relevant.commands_for).
// "Show" lists the others too, greyed, each with the rule that it needs.
import {api, el, ref, showError} from "./api.js";
import {buildForm, widgetControl} from "./forms.js";
import {renderData} from "./datatable.js";
import * as targets from "./targets.js";

const REDACTED = "********";
const dialog = document.getElementById("mast-command-dialog");

// The section of a command: its provider and its category
function section(command) {
    return command.category ? command.provider + " · " + command.category : command.provider;
}

// The values of `job` for the form of `command`, the target bar set from
// it, and what could not be filled in. Secrets come back from the server as
// ******** and uploads are gone after a day, so those are left empty.
function valuesFrom(command, job) {
    const values = {};
    const notes = [];
    for (const option of command.options) {
        if (!Object.prototype.hasOwnProperty.call(job.params, option.name)) continue;
        const value = job.params[option.name];
        const kind = widgetControl(option.widget);
        const name = option.name.replace(/_/g, " ");
        if (option.widget === "appliances") {
            if (Array.isArray(value) && value.length) targets.setAppliances(value);
        } else if (option.widget === "stored_credential") {
            if (value) targets.setStoredCredential(value);
        } else if (option.widget === "credentials") {
            if (Array.isArray(value) && value.length) {
                notes.push("Type the user name and the password in the target bar again.");
            }
        } else if (kind === "file") {
            if (value && (!Array.isArray(value) || value.length)) {
                notes.push("Choose the files of " + name + " again.");
            }
        } else if (kind === "hidden") {
            continue;
        } else if (option.secret || value === REDACTED) {
            if (value) notes.push("Type " + name + " again: secrets are not kept for the form.");
        } else {
            values[option.name] = value;
        }
    }
    return {values, notes};
}

if (dialog) {
    const q = (selector) => dialog.querySelector(selector);
    const modal = window.bootstrap.Modal.getOrCreateInstance(dialog);
    const title = q("[data-command-title]");
    const back = q("[data-command-back]");
    const errorBox = q("[data-command-error]");
    const picker = q("[data-command-picker]");
    const search = q("[data-command-search]");
    const sectionSelect = q("[data-command-section]");
    const fit = q("[data-command-fit]");
    const list = q("[data-command-list]");
    const formBox = q("[data-command-form]");
    let commands = null;
    // The kinds of each target that the dialog was opened with
    // ({name: [kinds]}), or null when it does not know them
    let kindsOf = null;
    let category = "";
    // Whether the commands that you may not run are listed too
    let showDenied = false;
    // The targets that the list was decided for
    let shownFor = "";
    // {targets: answer of /commands?targets=} for the targets of this page
    const decided = new Map();

    // The commands, each with allowed and the rule it needs, for the
    // targets that the dialog was opened with
    async function load(names) {
        const key = (names || []).join(",");
        if (!decided.has(key)) {
            decided.set(key, (await api.get("/commands" + (key ? "?targets=" + encodeURIComponent(key) : ""))).commands);
        }
        commands = decided.get(key);
        return commands;
    }

    function allowed(command) {
        return command.allowed !== false;
    }

    // Whether `command` runs on the targets that the dialog was opened
    // with: each one is of a kind that it takes
    function fits(command) {
        if (!kindsOf) return true;
        const named = Object.entries(kindsOf);
        if (!named.length) return true;
        if (!command.targets.length) return false;
        return named.every(([, kinds]) => kinds.some((kind) => command.kinds.includes(kind)));
    }

    // A command of the category `name`, of whatever provider (one without
    // a category, by its id: linux.collect-crypto)
    function inCategory(command, name) {
        return command.category === name || (!command.category && command.id.includes(name));
    }

    function drawList() {
        const needle = search.value.trim().toLowerCase();
        const wanted = sectionSelect.value;
        const shown = commands.filter(fits).filter((command) => needle
            ? command.id.includes(needle) || command.name.toLowerCase().includes(needle)
              || command.doc.toLowerCase().includes(needle)
            : !wanted || (wanted.startsWith("category:") ? inCategory(command, wanted.slice(9))
                                                         : section(command) === wanted));
        list.replaceChildren();
        const denied = shown.filter((command) => !allowed(command));
        const listed = showDenied ? shown : shown.filter(allowed);
        if (denied.length) {
            const toggle = el("button", {type: "button", className: "btn btn-sm btn-link p-0"}, showDenied ? "Hide them" : "Show");
            toggle.addEventListener("click", () => { showDenied = !showDenied; drawList(); });
            list.append(el("p", {className: "small text-body-secondary", dataset: {commandDenied: String(denied.length)}},
                denied.length + (denied.length === 1 ? " more command that you may not run" : " more commands that you may not run")
                + (kindsOf && Object.keys(kindsOf).length ? " on these targets" : "") + ": ", toggle));
        }
        if (!listed.length) {
            list.append(el("p", {className: "small text-body-secondary"}, needle
                ? "No command fits “" + search.value.trim() + "”."
                : shown.length ? "You may run none of the commands that fit these targets." : "No command fits these targets."));
            return;
        }
        let heading = null;
        for (const command of listed) {
            const head = needle || !wanted || wanted.startsWith("category:")
                ? section(command) : (command.group || "other");
            if (head !== heading) {
                heading = head;
                list.append(el("h3", {className: "mast-command-group"}, head));
            }
            const summary = command.doc.split("\n")[0];
            if (!allowed(command)) {
                list.append(el("div", {className: "mast-command-item mast-command-denied", dataset: {command: command.id}},
                    el("span", {className: "mast-command-name"}, command.name,
                       el("span", {className: "badge text-bg-secondary ms-2", dataset: {icon: "slash", term: "not allowed"}}, "not allowed")),
                    el("span", {className: "mast-command-doc"}, "It needs: ", el("code", {className: "user-select-all"}, command.command_line || command.path))));
                continue;
            }
            const item = el("button", {type: "button", className: "mast-command-item", dataset: {command: command.id}},
                el("span", {className: "mast-command-name"}, command.name,
                   command.effect === "read" ? null : el("span", {className: "badge text-bg-warning ms-2", dataset: {icon: "pencil"}}, "changes")),
                el("span", {className: "mast-command-doc"}, summary));
            item.addEventListener("click", () => showForm(command));
            list.append(item);
        }
    }

    function showPicker() {
        formBox.hidden = true;
        formBox.replaceChildren();
        picker.hidden = false;
        back.classList.add("d-none");
        title.textContent = "Run a command";
        const fitting = commands.filter(fits).filter(allowed);
        const sections = [...new Set(fitting.map(section))];
        sectionSelect.replaceChildren(el("option", {value: ""}, "All sections"),
            ...(category ? [el("option", {value: "category:" + category}, "Every " + category + " command")] : []),
            ...sections.map((name) => el("option", {value: name}, name)));
        sectionSelect.value = category ? "category:" + category : "";
        const names = kindsOf ? Object.keys(kindsOf) : [];
        fit.textContent = names.length
            ? fitting.length + (fitting.length === 1 ? " command that you may run takes " : " commands that you may run take ") + (names.length === 1 ? names[0] : "all of " + names.join(", ")) + "."
            : "Add the targets in the bar above; the form of each command says what it needs.";
        drawList();
        search.focus();
    }

    function showForm(command, filled, fromJob) {
        picker.hidden = true;
        formBox.hidden = false;
        back.classList.remove("d-none");
        showError(errorBox, null);
        title.replaceChildren(command.name, " ", el("code", {className: "small"}, command.id));
        const form = el("form", {noValidate: true});
        const output = el("div", {className: "mt-3"});
        const button = el("button", {type: "submit", className: "btn btn-primary"},
                          command.queued ? "Run" : "Run now");
        formBox.replaceChildren(
            el("p", {className: "mast-help-text small mb-1"}, command.doc.split("\n\nParameters:")[0]),
            el("p", {className: "small text-body-secondary", dataset: {effect: command.effect}},
               command.effect === "read" ? "It only reads." : "It changes its targets or MAST.",
               " Command line: ", el("code", {}, command.invocation)));
        if (fromJob) {
            formBox.append(el("div", {className: "alert alert-info small py-2"},
                "Filled in from job ", ref("job", fromJob.id),
                ". Check the values before you run it.",
                ...filled.notes.map((note) => el("div", {}, note))));
        }
        formBox.append(form, output);
        const built = buildForm(command, form, filled ? filled.values : undefined);
        // A kept backup goes only to its own target, unless the user ticks
        // this after the server refused it (restore_elsewhere)
        const elsewhere = el("input", {className: "form-check-input", type: "checkbox", id: "cd-restore-elsewhere"});
        const elsewhereBox = el("div", {className: "form-check mt-3", hidden: true}, elsewhere,
            el("label", {className: "form-check-label", for: "cd-restore-elsewhere"}, "Restore this backup to other targets"));
        form.append(elsewhereBox, el("div", {className: "mt-3 d-flex gap-2"}, button));
        form.addEventListener("submit", async (event) => {
            event.preventDefault();
            button.disabled = true;
            showError(errorBox, null);
            output.replaceChildren();
            try {
                const params = await built.collect();
                const body = {command: command.id, params: params};
                if (!elsewhereBox.hidden && elsewhere.checked) body.restore_elsewhere = true;
                const answer = await api.post("/jobs", body);
                built.showProblems({});
                if (answer.job_id) {
                    const again = el("button", {type: "button", className: "btn btn-sm btn-outline-secondary"}, "Run it again");
                    again.addEventListener("click", () => output.replaceChildren());
                    output.append(el("div", {className: "alert alert-success d-flex flex-wrap align-items-center gap-2"},
                        el("span", {}, "Started job ", ref("job", answer.job_id), "."),
                        el("a", {className: "btn btn-sm btn-primary", href: "/jobs/" + answer.job_id}, "Open the job"),
                        again));
                    return;
                }
                const result = answer.result || {};
                output.append(result.data ? renderData(result.data)
                    : el("pre", {className: "mast-pre"}, result.text || "Done."));
            } catch (error) {
                if (error.body && error.body.restore_elsewhere) elsewhereBox.hidden = false;
                const general = built.showProblems(error.fields);
                showError(errorBox, general.length ? new Error(error.message + " " + general.join("; ")) : error);
            } finally {
                button.disabled = false;
            }
        });
    }

    // Open the dialog: {targets, kinds, command, job, category, values}
    async function open(options) {
        showError(errorBox, null);
        kindsOf = options.kinds || null;
        category = options.category || "";
        showDenied = false;
        if (options.targets) targets.setAppliances(options.targets);
        modal.show();
        try {
            // The targets of the bar: those it was opened with, or those
            // that it kept from before (sessionStorage)
            const names = options.targets || targets.appliances();
            await load(names);
            shownFor = names.join(",");
            if (options.job) {
                const job = await api.get("/jobs/" + encodeURIComponent(options.job));
                const command = commands.find((c) => c.id === job.command);
                if (!command) throw new Error("The command " + job.command + " cannot be run from here.");
                showForm(command, valuesFrom(command, job), job);
                return;
            }
            const command = options.command && commands.find((c) => c.id === options.command);
            // A button next to some data fills values in (views.js)
            if (command) showForm(command, options.values ? {values: options.values, notes: []} : undefined);
            else showPicker();
        } catch (error) {
            showError(errorBox, error);
        }
    }

    // Targets added to or taken from the bar while the list shows: decide
    // again for them (the kinds of a target that was added are not known
    // here, so the list keeps the kinds of those it was opened with)
    targets.onChange(async () => {
        const names = targets.appliances();
        const key = names.join(",");
        if (picker.hidden || commands === null || key === shownFor) return;
        shownFor = key;
        if (kindsOf) kindsOf = Object.fromEntries(Object.entries(kindsOf).filter(([name]) => names.includes(name)));
        try {
            await load(names);
            showPicker();
        } catch (error) {
            showError(errorBox, error);
        }
    });

    back.addEventListener("click", showPicker);
    search.addEventListener("input", drawList);
    sectionSelect.addEventListener("change", drawList);

    // The buttons that open it
    document.addEventListener("click", (event) => {
        const button = event.target.closest("[data-run-command], [data-run-job]");
        if (!button || dialog.contains(button)) return;
        event.preventDefault();
        const options = {command: button.dataset.runCommand || null, job: button.dataset.runJob || null,
                         category: button.dataset.runCategory || ""};
        if (button.dataset.runValues) {
            try {
                options.values = JSON.parse(button.dataset.runValues);
            } catch (error) {
                options.values = null;
            }
        }
        if (button.dataset.runTargets) {
            options.targets = button.dataset.runTargets.split(/\s+/).filter(Boolean);
            if (button.dataset.runKinds) {
                const kinds = button.dataset.runKinds.split(/\s+/).filter(Boolean);
                options.kinds = Object.fromEntries(options.targets.map((name) => [name, kinds]));
            }
        }
        if (button.dataset.runSelection) {
            const table = document.querySelector('mast-table[name="' + CSS.escape(button.dataset.runSelection) + '"]');
            const rows = table && table.selectedRows ? table.selectedRows() : [];
            if (rows.length) {
                options.targets = rows.map((row) => row.dataset.target);
                options.kinds = Object.fromEntries(rows.map((row) =>
                    [row.dataset.target, (row.dataset.isA || "").split(" ").filter(Boolean)]));
            }
        }
        open(options);
    });

    // ?run=COMMAND opens it (the old links of the Commands page come here)
    const params = new URLSearchParams(window.location.search);
    if (params.has("run")) {
        const named = params.getAll("appliance").filter(Boolean);
        open({command: params.get("run") || decodeURIComponent(window.location.hash.slice(1)) || null,
              job: params.get("from"), targets: named.length ? named : undefined});
        // A reload does not open it again
        history.replaceState(null, "", window.location.pathname);
    }
}
