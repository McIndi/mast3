// The wizard Add a target (/add-target): add a target, then set up what
// MAST needs to fully work with it, one step at a time. Each step is
// saved when it is done; the checklist of the target
// (/api/v1/targets/NAME/setup, mast.onboarding) says what is done, what a
// schedule of its fleet covers, and what is left.
import {api, el, ref, showError, statusBadge, when} from "./api.js";
import {attributeFields, attributeValues} from "./target-fields.js";

const root = document.querySelector("[data-wizard]");
const errorBox = document.querySelector("[data-error]");
const notice = document.querySelector("[data-notice]");
const ORDER = [...root.querySelectorAll("[data-goto]")].map((b) => b.dataset.goto);
const STATE_TEXT = {done: "done", todo: "to do", covered: "covered", optional: "optional",
                    "not-needed": "not needed", info: ""};
const FINISHED = ["done", "covered", "not-needed"];

let kinds = {};
let name = root.dataset.targetName || "";
let target = null;
let setup = null;
let fleets = [];
let credentials = [];
let current = "target";

function say(message) {
    notice.textContent = message;
    notice.classList.toggle("d-none", !message);
}

// Run `promise`, show its error or `message`, then read the target again
async function act(promise, message) {
    showError(errorBox, null);
    say("");
    try {
        const answer = await promise;
        if (message) say(message);
        await refresh();
        return answer || true;
    } catch (error) {
        showError(errorBox, error);
        return false;
    }
}

const section = (id) => root.querySelector('[data-step="' + id + '"]');
const step = (id) => (setup ? setup.steps.find((s) => s.id === id) : null);
const path = (suffix) => "/targets/" + encodeURIComponent(name) + suffix;

// The kind and every kind that it extends
function lineage(kind) {
    const chain = [];
    while (kind && kinds[kind] && !chain.includes(kind)) {
        chain.push(kind);
        kind = kinds[kind].extends;
    }
    return chain;
}

// Show one step, and mark it in the list
function show(id) {
    if (!target && id !== "target") id = "target";
    current = id;
    for (const part of root.querySelectorAll("[data-step]")) part.hidden = part.dataset.step !== id;
    for (const button of root.querySelectorAll("[data-goto]")) {
        const here = button.dataset.goto === id;
        button.toggleAttribute("aria-current", here);
        if (here) button.setAttribute("aria-current", "step");
        button.disabled = !target && button.dataset.goto !== "target";
    }
    const index = ORDER.indexOf(id);
    root.querySelector("[data-back]").disabled = index <= 0;
    const next = root.querySelector("[data-next]");
    next.disabled = !target || index >= ORDER.length - 1;
    next.textContent = step(id) && step(id).state === "todo" ? "Skip for now" : "Next";
    const url = new URL(window.location);
    if (name) url.searchParams.set("target", name);
    url.hash = id;
    window.history.replaceState(null, "", url);
    section(id).querySelector("h2").focus({preventScroll: true});
    // The steps that ask the server each time they show
    if (id === "identity" && target) showIdentity();
    if (id === "access" && target) showAccess();
}

function go(offset) {
    const index = ORDER.indexOf(current) + offset;
    if (index >= 0 && index < ORDER.length) show(ORDER[index]);
}

// What a step that is not to be done by this user, or not for this kind,
// shows in place of its forms
function blocked(id, forms) {
    const found = step(id);
    const box = section(id);
    let note = box.querySelector("[data-blocked]");
    if (!note) {
        note = el("p", {className: "small", dataset: {blocked: ""}});
        box.querySelector("h2").after(note);
    }
    let text = "";
    if (found && found.state === "not-needed") text = "Not needed: " + found.detail;
    else if (found && !found.may) text = "You may not do this step. Ask an admin, or go on with the others.";
    note.textContent = text;
    note.hidden = !text;
    for (const form of forms) form.hidden = !!text;
}

// "Covered by" or "done" with what does it, and the last job of each
// task of the step
function covered(id) {
    const box = section(id).querySelector('[data-covered="' + id + '"]');
    const found = step(id);
    if (!box || !found) return;
    const done = ["covered", "done"].includes(found.state);
    const jobs = (found.tasks || []).filter((t) => t.job).map((t) =>
        el("div", {className: "small"}, (found.tasks.length > 1 ? t.title + ": " : ""), lastJob(t.job)));
    if (found.job) jobs.push(el("div", {className: "small"}, lastJob(found.job)));
    box.replaceChildren(...(done ? [el("div", {className: "alert alert-success small py-2"}, found.detail, ...jobs)] : jobs));
}

// The tasks of a step in the select of its form, shown when there is
// more than one
function fillTasks(form, found) {
    const holder = form.querySelector("[data-task-choice]");
    const select = form.elements.command;
    const tasks = (found && found.tasks) || [];
    const was = select.value;
    select.replaceChildren(...tasks.map((t) => el("option", {value: t.command}, t.title)));
    if (tasks.some((t) => t.command === was)) select.value = was;
    holder.hidden = tasks.length < 2;
}

function lastJob(job) {
    return el("span", {className: "ms-2 text-body-secondary"}, "Last job ",
        el("a", {href: "/jobs/" + job.id}, job.id.slice(0, 8)), " ", statusBadge(job.status), " " + when(job.at));
}

// Follow a job in `box` until it ends; return its status
async function follow(jobId, box) {
    const line = el("div", {className: "small"}, "Job ", el("a", {href: "/jobs/" + jobId}, jobId.slice(0, 8)), " ");
    const badge = el("span", {}, statusBadge("queued"));
    line.append(badge);
    box.replaceChildren(line);
    let job;
    for (;;) {
        job = await api.get("/jobs/" + encodeURIComponent(jobId));
        badge.replaceChildren(statusBadge(job.status));
        if (job.finished) break;
        await new Promise((resolve) => setTimeout(resolve, 1500));
    }
    let text = "";
    try {
        text = (await api.get("/jobs/" + encodeURIComponent(jobId) + "/result")).text;
    } catch (error) {
        text = "";
    }
    if (text) box.append(el("pre", {className: "small mast-wizard-result"}, text));
    if (job.error) box.append(el("pre", {className: "small mast-wizard-result text-danger"}, job.error));
    return job.status;
}

// The stored credentials that can be used on the target, in each select
// that chooses one
function fillCredentialChoices() {
    const usable = credentials.filter((c) => c.usable);
    const preferred = (step("credential") || {credentials: []}).credentials || [];
    // A kind that takes no credential (an endpoint) is read without one
    const none = (step("credential") || {}).state === "not-needed";
    for (const select of root.querySelectorAll("[data-credential-choice]")) {
        select.parentElement.hidden = none;
        if (none) {
            select.replaceChildren(el("option", {value: ""}, "none"));
            const submit = select.form && select.form.querySelector("[type=submit]");
            if (submit) submit.disabled = false;
            continue;
        }
        const was = select.value;
        select.replaceChildren(...usable.map((c) => el("option", {value: c.name},
            c.name + " (" + c.username + ", " + c.purpose + ")")));
        if (!usable.length) select.append(el("option", {value: ""}, "bind one first"));
        const submit = select.form && select.form.querySelector("[type=submit]");
        if (submit) submit.disabled = !usable.length;
        select.value = usable.some((c) => c.name === was) ? was : (preferred[0] || (usable[0] || {}).name || "");
    }
}

function fillFleetChoices() {
    for (const select of root.querySelectorAll("[data-fleet-choice]")) {
        const was = select.value;
        select.replaceChildren(...target.fleets.map((f) => el("option", {value: f}, f)));
        if (!target.fleets.length) select.append(el("option", {value: ""}, "put it in a fleet first"));
        if (target.fleets.includes(was)) select.value = was;
    }
}

// The steps
// =========

function showTarget() {
    const form = section("target").querySelector("[data-target-form]");
    const summary = section("target").querySelector("[data-target-summary]");
    form.hidden = !!target;
    summary.classList.toggle("d-none", !target);
    if (target) {
        summary.replaceChildren(el("dl", {className: "mast-facts"},
            ...[["Name", ref("target", target.name)], ["Kind", target.kinds.join(" + ")],
                ["Address", target.address]].map(([label, value]) =>
                el("div", {}, el("dt", {}, label), el("dd", {}, value)))),
            el("p", {className: "small"}, "Admin → Targets changes it: ",
               el("a", {href: "/admin/targets?targets.q=" + encodeURIComponent(target.name)}, "Edit")));
    }
}

const targetForm = section("target").querySelector("[data-target-form]");
const attributesBox = targetForm.querySelector("[data-attributes]");
targetForm.elements.kind.addEventListener("change", () =>
    attributeFields(attributesBox, kinds, targetForm.elements.kind.value, {}, "wa"));
targetForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const attributes = attributeValues(attributesBox);
    // An attribute that is not given takes its default
    for (const key of Object.keys(attributes)) if (attributes[key] === null) delete attributes[key];
    const wanted = targetForm.elements.name.value.trim();
    showError(errorBox, null);
    try {
        await api.post("/targets", {name: wanted, kind: targetForm.elements.kind.value,
                                    address: targetForm.elements.address.value.trim() || null,
                                    notes: targetForm.elements.notes.value, attributes: attributes});
    } catch (error) {
        showError(errorBox, error);
        return;
    }
    name = wanted;
    say("Added " + name + ".");
    await refresh();
    show("identity");
});

// What the preview found for one endpoint, to pin it
function trustCard(trust, found) {
    const label = trust.scope ? trust.scope + "/" + trust.endpoint : trust.endpoint;
    const box = el("div", {className: "border rounded p-2 small"},
        el("strong", {}, label + " · " + (trust.title || trust.protocol.toUpperCase())),
        el("div", {className: "text-body-secondary"}, "Checked by: " + trust.mode +
           (trust.review ? " · must be reviewed: " + trust.review : "")));
    if (!found || found.error) {
        box.append(el("div", {className: "text-danger"}, found ? found.error : "Not read."));
        return el("div", {className: "col-12 col-lg-6"}, box);
    }
    const details = trust.protocol === "ssh"
        ? [["Type", found.type], ["Fingerprint", found.fingerprint]]
        : [["Subject", found.subject], ["Issuer", found.issuer + (found.self_signed ? " (self-signed)" : "")],
           ["Valid", when(found.not_before) + " – " + when(found.not_after)], ["SHA-256", found.sha256]];
    box.append(el("dl", {className: "row mb-1"}, ...[["Port", found.port], ...details].flatMap(([key, value]) => [
        el("dt", {className: "col-4 col-sm-3 fw-normal text-body-secondary"}, key),
        el("dd", {className: "col-8 col-sm-9 mb-0 text-break font-monospace"}, String(value))])));
    const value = trust.protocol === "ssh" ? found.key : found.sha256;
    const same = !!trust.pin && (trust.pin === value || trust.pin === found.fingerprint) && !trust.review;
    if (same) {
        box.append(el("div", {className: "text-success"}, "This is pinned."));
    } else if (trust.protocol === "tls" && trust.mode === "ca" && !trust.review) {
        box.append(el("div", {className: "text-body-secondary"}, "A certificate authority checks it. Pin it to check this certificate only."));
    }
    const id = "pin-" + label.replace(/[^A-Za-z0-9]/g, "-");
    box.append(el("div", {className: "form-check"},
        el("input", {className: "form-check-input", type: "checkbox", id: id,
                     checked: !same && !(trust.protocol === "tls" && trust.mode === "ca" && !trust.review),
                     dataset: {endpoint: trust.endpoint, scope: trust.scope, value: value}}),
        el("label", {className: "form-check-label", for: id},
           "It is the one the target shows: pin this " + (trust.protocol === "ssh" ? "host key" : "certificate"))));
    return el("div", {className: "col-12 col-lg-6"}, box);
}

async function showIdentity() {
    const box = section("identity");
    blocked("identity", [box.querySelector("[data-pin]").parentElement]);
    const cards = box.querySelector("[data-trust-cards]");
    if (!target.trust.length || !step("identity").may) {
        cards.replaceChildren();
        return;
    }
    cards.replaceChildren(el("div", {className: "col-12 small text-body-secondary"}, "Connecting…"));
    try {
        const found = await api.post(path("/pin/preview"), {});
        cards.replaceChildren(...target.trust.map((trust) =>
            trustCard(trust, found[trust.scope ? trust.scope + "/" + trust.endpoint : trust.endpoint])));
    } catch (error) {
        cards.replaceChildren(el("div", {className: "col-12 text-danger small"}, error.message));
    }
}

section("identity").querySelector("[data-trust-again]").addEventListener("click", showIdentity);
section("identity").querySelector("[data-pin]").addEventListener("click", async () => {
    const pins = [...section("identity").querySelectorAll("input[data-value]:checked")].map((box) =>
        ({endpoint: box.dataset.endpoint, scope: box.dataset.scope, value: box.dataset.value}));
    if (!pins.length) {
        showError(errorBox, new Error("Check what to pin."));
        return;
    }
    // act reads the target again, and shows the step with its new pins
    await act(api.post(path("/pin"), {pins: pins}), "Pinned " + pins.map((p) => p.endpoint).join(", ") + ".");
});

function showCredential() {
    const box = section("credential");
    const bindForm = box.querySelector("[data-bind-form]");
    blocked("credential", [bindForm, box.querySelector("[data-new-credential]")]);
    const bound = credentials.filter((c) => c.usable);
    box.querySelector("[data-bound]").replaceChildren(bound.length
        ? el("p", {className: "alert alert-success small py-2"}, "Bound to it: ",
             ...bound.flatMap((c, i) => [i ? ", " : "", ref("credential", c.name), " (" + c.username + ", " + c.purpose + ")"]))
        : el("p", {className: "small"}, "No stored credential is bound to it yet."));
    const takes = target.takes || [];
    // Those used on targets of its kind, and those not bound yet; those
    // only of other kinds (a DataPower login for a Linux host) on request
    const family = lineage(target.kind).concat(target.kinds);
    const fits = (c) => !c.bindings.length || c.bindings.some((b) => family.includes(b.target_kind));
    const unbound = credentials.filter((c) => !c.usable && takes.includes(c.type));
    const showAll = bindForm.elements.all;
    const others = unbound.filter((c) => showAll.checked || fits(c));
    const hidden = unbound.length - unbound.filter(fits).length;
    showAll.closest("[data-all]").hidden = !hidden;
    bindForm.querySelector("[data-all-count]").textContent = hidden;
    bindForm.elements.credential.replaceChildren(...others.map((c) =>
        el("option", {value: c.name}, c.name + " (" + c.username + ", " + c.type + ", " + c.purpose +
           (c.bindings.length ? ", used on " + c.bindings.map((b) => b.name).join(", ") : ", not bound yet") + ")")));
    bindForm.querySelector("[type=submit]").disabled = !others.length;
    bindForm.hidden = bindForm.hidden || !unbound.length;
    const typeSelect = box.querySelector("[data-credential-form]").elements.type;
    for (const option of typeSelect.options) option.disabled = !takes.includes(option.value);
    if (typeSelect.selectedOptions[0] && typeSelect.selectedOptions[0].disabled) {
        typeSelect.value = takes[0] || typeSelect.value;
        secretFields();
    }
}

const bindForm = section("credential").querySelector("[data-bind-form]");
bindForm.elements.all.addEventListener("change", showCredential);
bindForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const chosen = credentials.find((c) => c.name === bindForm.elements.credential.value);
    if (!chosen) return;
    const bindings = chosen.bindings.map((b) => b.name).concat([name]);
    await act(api.patch("/credentials/" + encodeURIComponent(chosen.name), {bindings: bindings}),
              "Bound " + chosen.name + " to " + name + ".");
});

const credentialForm = section("credential").querySelector("[data-credential-form]");
function secretFields() {
    for (const part of credentialForm.querySelectorAll("[data-secret]")) {
        part.classList.toggle("d-none", part.dataset.secret !== credentialForm.elements.type.value);
    }
}
credentialForm.elements.type.addEventListener("change", secretFields);
credentialForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const data = {name: credentialForm.elements.name.value.trim(), username: credentialForm.elements.username.value.trim(),
                  type: credentialForm.elements.type.value, purpose: credentialForm.elements.purpose.value,
                  bindings: [name]};
    if (data.type === "ssh-key") {
        data.private_key = credentialForm.elements.private_key.value;
        data.passphrase = credentialForm.elements.passphrase.value || null;
    } else {
        data.password = credentialForm.elements.password.value;
    }
    if (await act(api.post("/credentials", data), "Stored the credential " + data.name + " for " + name + ".")) {
        credentialForm.reset();
        secretFields();
    }
});

function showTest() {
    const box = section("test");
    blocked("test", [box.querySelector("[data-test-form]")]);
    const found = step("test");
    const jobBox = box.querySelector('[data-job-box="test"]');
    if (found && found.job && !jobBox.childElementCount) {
        jobBox.replaceChildren(el("p", {className: "small"}, found.detail, lastJob(found.job)));
    }
}

section("test").querySelector("[data-test-form]").addEventListener("submit", async (event) => {
    event.preventDefault();
    const credential = event.target.elements.credential.value;
    const jobBox = section("test").querySelector('[data-job-box="test"]');
    if (!credential) {
        showError(errorBox, new Error("Bind a credential to it first."));
        return;
    }
    showError(errorBox, null);
    try {
        const started = await api.post("/credentials/" + encodeURIComponent(credential) + "/tests", {appliance: name});
        await follow(started.job_id, jobBox);
        const recorded = await api.post("/credentials/" + encodeURIComponent(credential) + "/tests/" + started.job_id, {});
        const outcome = recorded.outcome;
        jobBox.prepend(el("p", {className: "alert small py-2 " + (outcome.ok ? "alert-success" : "alert-danger")},
            outcome.ok ? credential + " logged in" + (outcome.can_write === true ? ", and may change it." :
                         outcome.can_write === false ? ", and may only read it." : ".")
                       : "It did not log in: " + (outcome.problem || "see the job.")));
        await refresh();
    } catch (error) {
        showError(errorBox, error);
    }
});

function showSetup() {
    const box = section("setup");
    const found = step("setup");
    const form = box.querySelector("[data-setup-form]");
    blocked("setup", [form]);
    fillTasks(form, found);
    box.querySelector("[data-setup-about]").textContent = found && found.tasks && found.tasks.length
        ? "It runs " + found.tasks.map((t) => t.title).join(" and ") + " on the target once, with a login that may change it. Commands that change the target need it; reading does not. The login is used for this job only."
        : "";
    const chosen = credentials.find((c) => c.usable);
    if (chosen && !form.elements.user.value) form.elements.user.value = chosen.username;
    const jobBox = box.querySelector('[data-job-box="setup"]');
    const jobs = ((found && found.tasks) || []).filter((t) => t.job);
    if (jobs.length && !jobBox.childElementCount) {
        jobBox.replaceChildren(...jobs.map((t) => el("p", {className: "small mb-1"}, t.title + ": ", lastJob(t.job))));
    }
}

section("setup").querySelector("[data-setup-form]").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.target;
    const jobBox = section("setup").querySelector('[data-job-box="setup"]');
    showError(errorBox, null);
    try {
        const started = await api.post(path("/setup/run"), {
            step: "setup", credentials: form.elements.username.value.trim() + ":" + form.elements.password.value,
            user: form.elements.user.value.trim(), command: form.elements.command.value});
        form.elements.password.value = "";
        const status = await follow(started.job_id, jobBox);
        say(status === "succeeded" ? "Prepared " + name + "." : "");
        await refresh();
    } catch (error) {
        showError(errorBox, error);
    }
});

function showFleet() {
    const box = section("fleet");
    blocked("fleet", [box.querySelector("[data-fleet-form]")]);
    const family = lineage(target.kind);
    const fitting = fleets.filter((f) => family.includes(f.kind) || target.kinds.includes(f.kind));
    const list = box.querySelector("[data-fleet-choices]");
    list.replaceChildren(...fitting.map((fleet) => {
        const inIt = target.fleets.includes(fleet.name);
        const button = el("button", {type: "button", className: "btn btn-sm " + (inIt ? "btn-outline-danger" : "btn-outline-primary")},
                          inIt ? "Take it out" : "Put it in");
        button.disabled = !step("fleet").may;
        button.addEventListener("click", () => act(
            api.patch("/fleets/" + encodeURIComponent(fleet.name), inIt ? {remove_members: [name]} : {add_members: [name]}),
            (inIt ? "Took " + name + " out of " : "Put " + name + " in ") + fleet.name + "."));
        return el("div", {className: "d-flex align-items-center gap-2 mb-1"}, button, ref("fleet", fleet.name),
                  el("span", {className: "small text-body-secondary"},
                     fleet.kind + (fleet.production ? " · production" : "") + " · " + fleet.members.length + " targets" +
                     (fleet.description ? " · " + fleet.description : "")));
    }));
    if (!fitting.length) list.append(el("p", {className: "small"}, "No fleet of its kind yet: add one below."));
}

section("fleet").querySelector("[data-fleet-form]").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.target;
    const data = {name: form.elements.name.value.trim(), kind: target.kind, description: form.elements.description.value,
                  production: form.elements.production.checked, members: [name]};
    if (await act(api.post("/fleets", data), "Added the fleet " + data.name + " with " + name + ".")) form.reset();
});

function showMonitoring() {
    const box = section("monitoring");
    const form = box.querySelector("[data-monitoring-form]");
    blocked("monitoring", [form]);
    covered("monitoring");
    if (step("monitoring").state === "covered") form.hidden = true;
}

section("monitoring").querySelector("[data-monitoring-form]").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.target;
    const fleet = form.elements.fleet.value;
    if (!fleet) {
        showError(errorBox, new Error("Put it in a fleet first."));
        return;
    }
    await act(api.put("/monitoring/" + encodeURIComponent(fleet),
                      {every: parseInt(form.elements.every.value, 10), credential: form.elements.credential.value,
                       enabled: true}),
              "The fleet " + fleet + " is polled every " + form.elements.every.value + " minutes.");
});

// What a schedule of the chosen fleet covers: each member, not only
// this target
function showReach(form, id) {
    const box = form.querySelector("[data-fleet-reach]");
    const fleet = fleets.find((f) => f.name === form.elements.fleet.value);
    if (!fleet) {
        box.replaceChildren();
        return;
    }
    const others = fleet.members.filter((m) => m !== name);
    const what = id === "backup" ? "backs up" : "collects the index of";
    box.replaceChildren(el("span", {className: others.length ? "text-warning-emphasis" : "text-body-secondary"},
        others.length
            ? "This schedule " + what + " every target of " + fleet.name + ", not only " + name + ": " +
              fleet.members.join(", ") + ", and each target added to it later. "
            : "This schedule " + what + " each target of " + fleet.name + ", and each one added to it later. ",
        id === "backup" ? "One job backs them up one after the other." : ""));
}

function showScheduled(id) {
    const box = section(id);
    const form = box.querySelector('[data-schedule-form="' + id + '"]');
    blocked(id, [form]);
    covered(id);
    const found = step(id);
    if (found.state === "covered") form.hidden = true;
    fillTasks(form, found);
    if (!form.elements.cron.value) form.elements.cron.value = setup.defaults[id] || "";
    showReach(form, id);
    if (id === "backup" && found.tasks.length) {
        box.querySelector("[data-backup-about]").textContent = "A schedule on its fleet backs up each target of the fleet (" +
            found.tasks.map((t) => t.title).join(", ") + "). MAST keeps each backup with its job, under var/backups/jobs.";
    }
}

for (const id of ["index", "backup"]) {
    section(id).querySelector('[data-schedule-form="' + id + '"]').addEventListener("submit", async (event) => {
        event.preventDefault();
        const form = event.target;
        const data = {step: id, fleet: form.elements.fleet.value, cron: form.elements.cron.value.trim(),
                      credential: form.elements.credential.value, command: form.elements.command.value};
        if (!data.fleet) {
            showError(errorBox, new Error("Put it in a fleet first."));
            return;
        }
        const made = await act(api.post(path("/setup/schedule"), data), "");
        if (made) say("The schedule " + made.name + " runs it at " + made.cron + " (UTC).");
    });
}

function showCrypto() {
    const box = section("crypto");
    const form = box.querySelector("[data-crypto-form]");
    blocked("crypto", [form]);
    covered("crypto");
    if (step("crypto").state === "covered") form.hidden = true;
    const endpoints = step("endpoints");
    const endpointsForm = box.querySelector("[data-endpoints-form]");
    endpointsForm.hidden = endpoints.state === "not-needed" || !endpoints.may;
    box.querySelector("[data-endpoints]").replaceChildren(endpoints.endpoints && endpoints.endpoints.length
        ? el("p", {className: "small"}, "Its endpoint targets: ", ...endpoints.endpoints.flatMap((n, i) => [i ? ", " : "", ref("target", n)]))
        : el("span"));
}

for (const id of ["index", "backup"]) {
    const form = section(id).querySelector('[data-schedule-form="' + id + '"]');
    form.elements.fleet.addEventListener("change", () => showReach(form, id));
}

section("crypto").querySelector("[data-crypto-form]").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.target;
    const made = await act(api.post(path("/setup/crypto"), {credential: form.elements.credential.value,
                                                            hour: parseInt(form.elements.hour.value, 10)}), "");
    if (made) say("The schedule " + made.name + " reads it each day.");
});

section("crypto").querySelector("[data-endpoints-form]").addEventListener("submit", async (event) => {
    event.preventDefault();
    const ports = event.target.elements.ports.value.split(/[\s,]+/).filter(Boolean).map((p) => parseInt(p, 10));
    const made = await act(api.post(path("/setup/endpoints"), {ports: ports}), "");
    if (made) {
        say("Added " + made.targets.join(", ") + ".");
        event.target.reset();
    }
});

async function showAccess() {
    const box = section("access").querySelector("[data-access]");
    box.replaceChildren(el("p", {className: "small text-body-secondary"}, "Reading the permissions…"));
    try {
        const found = await api.get(path("/permissions"));
        // Who sees and reads it; its commands are on the Permissions
        // view of its page
        const reads = found.permissions.filter((item) => !item.command);
        const commands = found.permissions.length - reads.length;
        const rows = reads.map((item) => el("tr", {},
            el("td", {}, item.action, item.command ? el("div", {className: "form-text font-monospace"}, item.command) : null),
            el("td", {className: "small"}, (item.groups || []).join(", ") || el("span", {className: "text-body-secondary"}, "no group")),
            el("td", {}, item.allowed === undefined ? "" : item.allowed ? "yes" : "no")));
        box.replaceChildren(el("div", {className: "mast-table-wrap"}, el("table", {className: "table table-sm mb-0"},
            el("thead", {}, el("tr", {}, el("th", {}, "What"), el("th", {}, "Granted by"), el("th", {}, "You may"))),
            el("tbody", {}, ...rows))),
            el("p", {className: "small"}, commands + " commands can run on it. ",
               el("a", {href: "/targets/" + encodeURIComponent(name) + "#permissions"}, "The Permissions view of the target"),
               " says which rule and which groups give each."));
    } catch (error) {
        box.replaceChildren(el("p", {className: "small text-body-secondary"}, error.message));
    }
}

function showReview() {
    const list = section("review").querySelector("[data-review]");
    list.replaceChildren(...setup.steps.filter((s) => s.state !== "info").map((s) => {
        const goto = el("button", {type: "button", className: "btn btn-link btn-sm p-0 ms-2"}, s.state === "todo" ? "Do it" : "Open");
        goto.addEventListener("click", () => show(s.id === "endpoints" ? "crypto" : s.id));
        return el("li", {className: "mb-1"}, el("span", {className: "mast-wizard-state", dataset: {state: s.state}},
                  STATE_TEXT[s.state]), " ", el("strong", {}, s.title), " ",
                  el("span", {className: "small text-body-secondary"}, s.detail), goto);
    }));
}

section("review").querySelector("[data-run-form]").addEventListener("submit", async (event) => {
    event.preventDefault();
    const credential = event.target.elements.credential.value;
    const runs = section("review").querySelector("[data-runs]");
    runs.replaceChildren();
    showError(errorBox, null);
    const wanted = [["status", "monitoring", "The first status poll"], ["index", "index", "The index"],
                    ["crypto", "crypto", "The crypto inventory"]];
    for (const [what, id, title] of wanted) {
        if (!step(id) || step(id).state === "not-needed") continue;
        const box = el("li", {className: "mb-2"}, el("strong", {className: "small"}, title));
        const jobBox = el("div");
        box.append(jobBox);
        runs.append(box);
        try {
            const started = await api.post(path("/setup/run"), credential ? {step: what, credential: credential} : {step: what});
            follow(started.job_id, jobBox).then(refresh);
        } catch (error) {
            jobBox.replaceChildren(el("div", {className: "small text-danger"}, error.message));
        }
    }
});

// The checklist
// =============

function markSteps() {
    for (const button of root.querySelectorAll("[data-goto]")) {
        const id = button.dataset.goto;
        const mark = button.querySelector("[data-state-of]");
        let state = "";
        if (id === "target") state = target ? "done" : "todo";
        else if (id === "crypto") {
            const crypto = step("crypto");
            state = crypto ? crypto.state : "";
        } else if (id === "review") state = setup && setup.left.length ? "" : "done";
        else if (step(id)) state = step(id).state;
        mark.textContent = STATE_TEXT[state] || "";
        button.dataset.state = state;
    }
}

const SHOW = {target: showTarget, identity: showIdentity, credential: showCredential, test: showTest,
              setup: showSetup, fleet: showFleet, monitoring: showMonitoring,
              index: () => showScheduled("index"), crypto: showCrypto,
              backup: () => showScheduled("backup"), access: showAccess, review: showReview};

async function refresh(first = false) {
    if (!name) {
        markSteps();
        return;
    }
    try {
        const all = (await api.get("/targets")).targets;
        target = all.find((t) => t.name === name) || null;
        if (!target) throw new Error("There is no target " + name + " that you may see.");
        setup = await api.get(path("/setup"));
        try {
            fleets = (await api.get("/fleets")).fleets;
        } catch (error) {
            fleets = [];
        }
        let usable = [];
        try {
            usable = (await api.get("/credentials?appliances=" + encodeURIComponent(name))).credentials.map((c) => c.name);
            credentials = (await api.get("/credentials")).credentials;
        } catch (error) {
            credentials = [];
        }
        credentials = credentials.map((c) => Object.assign(c, {usable: usable.includes(c.name)}));
        const link = document.querySelector("[data-target-link]");
        link.href = "/targets/" + encodeURIComponent(name);
        link.classList.remove("d-none");
    } catch (error) {
        showError(errorBox, error);
        return;
    }
    markSteps();
    fillCredentialChoices();
    fillFleetChoices();
    for (const [id, fill] of Object.entries(SHOW)) {
        if (id === "identity" || id === "access") continue;
        fill();
    }
    if (!first) show(current);
}

root.querySelector("[data-back]").addEventListener("click", () => go(-1));
root.querySelector("[data-next]").addEventListener("click", () => go(1));
for (const button of root.querySelectorAll("[data-goto]")) {
    button.addEventListener("click", () => show(button.dataset.goto));
}

async function start() {
    // The step in the link, read before anything changes the address
    const wanted = window.location.hash.slice(1);
    try {
        kinds = Object.fromEntries((await api.get("/kinds")).kinds.map((k) => [k.name, k]));
    } catch (error) {
        showError(errorBox, error);
    }
    const bases = Object.values(kinds).filter((k) => !k.extends);
    targetForm.elements.kind.replaceChildren(...bases.map((k) => el("option", {value: k.name}, k.name + " · " + k.title)));
    attributeFields(attributesBox, kinds, targetForm.elements.kind.value, {}, "wa");
    secretFields();
    for (const part of root.querySelectorAll("[data-step] h2")) part.tabIndex = -1;
    await refresh(true);
    // Go on where it was, else at the first step that is left
    let first = setup && setup.left.length ? setup.left[0] : (target ? "review" : "target");
    if (first === "endpoints") first = "crypto";
    show(ORDER.includes(wanted) ? wanted : first);
}

start();
