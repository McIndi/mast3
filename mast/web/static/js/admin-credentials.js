// Admin -> Credentials: the credential store (/api/v1/credentials). The
// password field is write-only: no answer of the API has a password, so
// there is nothing to show.
import {api, el, ref, showError, when, time, conceal, reveal} from "./api.js";

const rows = document.querySelector("[data-credential-rows]");
const form = document.querySelector("[data-credential-form]");
const bindingsBox = form.querySelector("[data-bindings]");
const errorBox = document.querySelector("[data-error]");
const notice = document.querySelector("[data-notice]");
const title = document.querySelector("[data-editor-title]");
const saveButton = form.querySelector("[data-save]");
const cancelEdit = form.querySelector("[data-cancel-edit]");
const passwordHelp = form.querySelector("[data-password-help]");
const testPanel = document.querySelector("[data-test-panel]");
const testForm = document.querySelector("[data-test-form]");
const testStatus = document.querySelector("[data-test-status]");
const usesPanel = document.querySelector("[data-uses-panel]");
let credentials = [];
let appliances = [];
let environments = [];
let testing = null;

function say(message) {
    notice.textContent = message;
    notice.classList.toggle("d-none", !message);
}

async function act(promise, message) {
    showError(errorBox, null);
    say("");
    try {
        const answer = await promise;
        say(message);
        return answer === undefined ? true : (answer || true);
    } catch (error) {
        showError(errorBox, error);
        return false;
    } finally {
        await refresh();
    }
}

function bindingLabel(binding) {
    return (binding.kind === "fleet" ? "fleet " : "") + binding.name;
}

// The targets and fleets that a credential is bound to, as links
function bindingRefs(bindings) {
    if (!bindings.length) return [el("span", {className: "text-body-secondary"}, "nothing")];
    return bindings.flatMap((binding, n) => [n ? ", " : "", binding.kind === "fleet" ? "fleet " : "",
        ref(binding.kind === "fleet" ? "fleet" : "target", binding.name)]);
}

function renderBindings(selected) {
    const chosen = new Set(selected.map((b) => b.name));
    bindingsBox.replaceChildren();
    const items = environments.map((e) => ({name: e.name, label: "env " + e.name}))
        .concat(appliances.map((a) => ({name: a.name, label: a.name})));
    if (!items.length) {
        bindingsBox.append(el("span", {className: "small text-body-secondary"},
            "There are no targets yet. Add them in Admin → Targets."));
    }
    items.forEach((item, index) => {
        const id = "b-" + index;
        bindingsBox.append(el("div", {className: "form-check form-check-inline me-0"},
            el("input", {className: "form-check-input", type: "checkbox", id: id, value: item.name,
                         checked: chosen.has(item.name)}),
            el("label", {className: "form-check-label small", for: id}, item.label)));
    });
}

// The fields of the secret of the chosen type
function showSecret() {
    const type = form.elements.type.value;
    for (const box of form.querySelectorAll("[data-secret]")) {
        box.classList.toggle("d-none", box.dataset.secret !== type);
    }
}
form.elements.type.addEventListener("change", showSecret);

function edit(credential) {
    form.reset();
    form.elements.original.value = credential ? credential.name : "";
    if (credential) {
        form.elements.name.value = credential.name;
        form.elements.username.value = credential.username;
        form.elements.type.value = credential.type;
        form.elements.purpose.value = credential.purpose;
        form.elements.description.value = credential.description;
    }
    form.elements.name.readOnly = !!credential;
    form.elements.type.disabled = !!credential;
    showSecret();
    form.elements.password.required = !credential && form.elements.type.value === "password";
    passwordHelp.textContent = credential
        ? "Leave it empty to keep the secret. It is never shown."
        : "Never shown again.";
    renderBindings(credential ? credential.bindings : []);
    title.textContent = credential ? "Change " + credential.name : "Add a credential";
    saveButton.textContent = credential ? "Save" : "Add";
    cancelEdit.classList.toggle("d-none", !credential);
    if (credential) reveal(form);
}

form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const original = form.elements.original.value;
    const data = {
        username: form.elements.username.value.trim(),
        purpose: form.elements.purpose.value,
        description: form.elements.description.value,
        bindings: [...bindingsBox.querySelectorAll("input:checked")].map((i) => i.value),
    };
    // The secret of the type: a password, or a private key and its
    // passphrase
    const type = form.elements.type.value;
    const secret = type === "ssh-key"
        ? (form.elements.private_key.value.trim()
            ? {private_key: form.elements.private_key.value, passphrase: form.elements.passphrase.value || null}
            : null)
        : (form.elements.password.value ? {password: form.elements.password.value} : null);
    let done;
    if (original) {
        const before = credentials.find((c) => c.name === original);
        if (secret) {
            Object.assign(data, secret);
        } else if (before && data.username !== before.username) {
            showError(errorBox, new Error("A new user name needs its secret too."));
            return;
        }
        if (!secret) delete data.username;
        done = await act(api.patch("/credentials/" + encodeURIComponent(original), data), "Saved " + original + ".");
    } else {
        data.name = form.elements.name.value.trim();
        data.type = type;
        Object.assign(data, secret || {password: ""});
        done = await act(api.post("/credentials", data), "Stored " + data.name + ".");
    }
    for (const name of ["password", "private_key", "passphrase"]) form.elements[name].value = "";
    if (done) {
        edit(null);
        conceal(form);
    }
});
cancelEdit.addEventListener("click", () => { edit(null); conceal(form); });
document.querySelector("[data-drawer-add]").addEventListener("click", () => { edit(null); reveal(form); });

// The appliances that a credential can be tested on: those it is bound to,
// directly or through an environment
function testTargets(credential) {
    const names = [];
    for (const binding of credential.bindings) {
        const members = binding.kind === "fleet"
            ? ((environments.find((e) => e.name === binding.name) || {}).members || [])
            : [binding.name];
        for (const name of members) if (!names.includes(name)) names.push(name);
    }
    return names;
}

function openTest(credential) {
    testing = credential.name;
    usesPanel.classList.add("d-none");
    auditPanel.classList.add("d-none");
    testPanel.querySelector("[data-test-title]").textContent = "Test " + credential.name;
    const select = testForm.elements.appliance;
    select.replaceChildren(...testTargets(credential).map((name) => el("option", {value: name}, name)));
    testStatus.textContent = select.options.length ? "" : "Bind it to an appliance first.";
    testPanel.classList.remove("d-none");
    reveal(testPanel);
}

async function waitFor(jobId) {
    for (;;) {
        const job = await api.get("/jobs/" + encodeURIComponent(jobId));
        if (job.finished) return job;
        await new Promise((resolve) => setTimeout(resolve, 1000));
    }
}

testForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const name = testing;
    const appliance = testForm.elements.appliance.value;
    showError(errorBox, null);
    try {
        const started = await api.post("/credentials/" + encodeURIComponent(name) + "/tests", {appliance: appliance});
        const link = ref("job", started.job_id, "the job");
        testStatus.replaceChildren("Testing " + name + " on " + appliance + " (", link, ")…");
        await waitFor(started.job_id);
        const answer = await api.post("/credentials/" + encodeURIComponent(name) + "/tests/" +
                                      encodeURIComponent(started.job_id));
        const outcome = answer.outcome;
        const parts = [name + (outcome.ok ? " works on " : " does not work on ") + appliance + "."];
        if (outcome.firmware) parts.push("Firmware " + outcome.firmware + ".");
        if (outcome.problem) parts.push(outcome.problem);
        if (outcome.can_write && answer.credential.purpose === "collect") {
            parts.push("Warning: its user can change the appliance. Give a credential for collecting a user that may only read.");
        }
        testStatus.replaceChildren(parts.join(" "), " See ", ref("job", started.job_id, "the job"), ".");
    } catch (error) {
        showError(errorBox, error);
        testStatus.textContent = "";
    }
    await refresh();
});
testPanel.querySelector("[data-test-close]").addEventListener("click", () => { testPanel.classList.add("d-none"); conceal(testPanel); });

// The panels of the drawer: one at a time
function only(panel) {
    for (const other of [testPanel, usesPanel, auditPanel]) other.classList.toggle("d-none", other !== panel);
    reveal(panel);
}

// The audit trail of a credential (mast credentials audit)
const auditPanel = document.querySelector("[data-audit-panel]");
async function openAudit(credential) {
    auditPanel.querySelector("[data-audit-title]").textContent = "Audit of " + credential.name;
    const body = auditPanel.querySelector("[data-audit-rows]");
    body.replaceChildren(el("tr", {}, el("td", {colSpan: 4, className: "text-body-secondary"}, "Loading…")));
    only(auditPanel);
    try {
        const events = (await api.get("/credentials/" + encodeURIComponent(credential.name) + "/audit")).events;
        body.replaceChildren(...(events.length ? events.map((event) => el("tr", {},
            el("td", {className: "small"}, time(event.at)),
            el("td", {}, ref("user", event.principal)),
            el("td", {}, event.action),
            el("td", {className: "small mast-cell"}, Object.entries(event.detail || {})
                .map(([key, value]) => key + ": " + (Array.isArray(value) ? value.join(", ") : JSON.stringify(value))).join("\n"))))
            : [el("tr", {}, el("td", {colSpan: 4, className: "text-body-secondary"}, "No changes recorded."))]));
    } catch (error) {
        body.replaceChildren();
        showError(errorBox, error);
    }
}
auditPanel.querySelector("[data-audit-close]").addEventListener("click", () => { auditPanel.classList.add("d-none"); conceal(auditPanel); });

async function openUses(credential) {
    testPanel.classList.add("d-none");
    auditPanel.classList.add("d-none");
    usesPanel.querySelector("[data-uses-title]").textContent = "Uses of " + credential.name;
    const body = usesPanel.querySelector("[data-use-rows]");
    body.replaceChildren();
    usesPanel.classList.remove("d-none");
    reveal(usesPanel);
    try {
        const uses = (await api.get("/credentials/" + encodeURIComponent(credential.name) + "/uses")).uses;
        body.replaceChildren(...uses.map((use) => el("tr", {},
            el("td", {}, time(use.used_at)),
            el("td", {}, ref("job", use.job_id)),
            el("td", {}, ref("target", use.appliance)),
            el("td", {}, ref("user", use.principal)))));
        if (!uses.length) body.append(el("tr", {}, el("td", {colSpan: 4, className: "text-body-secondary"}, "Not used yet.")));
    } catch (error) {
        showError(errorBox, error);
    }
}
usesPanel.querySelector("[data-uses-close]").addEventListener("click", () => { usesPanel.classList.add("d-none"); conceal(usesPanel); });

function lastTest(credential) {
    if (!credential.last_tested_at) return "";
    return el("span", {className: "badge " + (credential.last_test_ok ? "text-bg-success" : "text-bg-danger"),
                       title: "Tested " + when(credential.last_tested_at), dataset: {term: "test:" + (credential.last_test_ok ? "works" : "failed")}},
              credential.last_test_ok ? "works" : "failed");
}

function canChange(credential) {
    if (credential.can_write === null) return "";
    const warn = credential.can_write && credential.purpose === "collect";
    return el("span", {className: "badge " + (warn ? "text-bg-warning" : "text-bg-light"),
                       title: warn ? "A credential for collecting should not be able to change the appliance." : "",
                       dataset: {term: "write:" + (credential.can_write ? "yes" : "no")}},
              credential.can_write ? "yes" : "no");
}

function credentialRow(credential) {
    const buttons = [["Edit", "btn-outline-secondary", () => edit(credential)],
                     ["Test", "btn-outline-secondary", () => openTest(credential)],
                     ["Uses", "btn-outline-secondary", () => openUses(credential)],
                     ["Audit", "btn-outline-secondary", () => openAudit(credential)],
                     ["Delete", "btn-outline-danger", () => {
                         if (window.confirm("Delete the credential " + credential.name +
                                            "? Queued jobs that use it will fail.")) {
                             act(api.del("/credentials/" + encodeURIComponent(credential.name)),
                                 "Deleted " + credential.name + ".");
                         }
                     }]].map(([text, style, handler]) => {
        const button = el("button", {type: "button", className: "btn btn-sm " + style}, text);
        button.addEventListener("click", handler);
        return button;
    });
    return el("tr", {},
        el("td", {}, credential.name, credential.description ? el("div", {className: "form-text"}, credential.description) : null),
        el("td", {}, credential.username),
        el("td", {className: "small"}, credential.type),
        el("td", {}, el("span", {className: "badge " + (credential.purpose === "change" ? "text-bg-warning" : "text-bg-light"),
                                dataset: {icon: credential.purpose === "change" ? "pencil" : "eye"}},
                        credential.purpose)),
        el("td", {className: "small"}, ...bindingRefs(credential.bindings)),
        el("td", {className: "small"}, time(credential.last_used_at)),
        el("td", {}, lastTest(credential)),
        el("td", {}, canChange(credential)),
        el("td", {}, el("div", {className: "d-flex flex-wrap gap-1"}, ...buttons)));
}

async function refresh() {
    try {
        credentials = (await api.get("/credentials")).credentials;
        appliances = (await api.get("/targets")).targets;
        environments = (await api.get("/fleets")).fleets;
        rows.replaceChildren(...credentials.map(credentialRow));
        if (!credentials.length) {
            rows.append(el("tr", {}, el("td", {colSpan: 9, className: "text-body-secondary"},
                "No credentials yet. Add one below, or with mast credentials add.")));
        }
        if (!form.elements.original.value) {
            const checked = [...bindingsBox.querySelectorAll("input:checked")].map((i) => ({name: i.value}));
            renderBindings(checked);
        }
    } catch (error) {
        showError(errorBox, error);
    }
}

edit(null);
refresh();
