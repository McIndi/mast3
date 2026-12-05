// Admin -> Permissions: the groups and the permission sets
// (/api/v1/groups, /api/v1/permission-sets), and why a user may or may
// not do something (/api/v1/permissions/check), with the rules that
// decide.
import {api, dataTable, el, ref, refs, showError, conceal, reveal} from "./api.js";

const errorBox = document.querySelector("[data-error]");
const notice = document.querySelector("[data-notice]");
const groupRows = document.querySelector("[data-group-rows]");
const setRows = document.querySelector("[data-set-rows]");
const groupForm = document.querySelector("[data-group-form]");
const setForm = document.querySelector("[data-set-form]");
const checkForm = document.querySelector("[data-check-form]");
const answerBox = document.querySelector("[data-check-answer]");

function say(message) {
    notice.textContent = message;
    notice.classList.toggle("d-none", !message);
}

function names(text) {
    return text.split(/[\s,]+/).filter(Boolean);
}

async function act(promise, message) {
    showError(errorBox, null);
    say("");
    try {
        await promise;
        say(message);
        await load();
        return true;
    } catch (error) {
        showError(errorBox, error);
        return false;
    }
}

function button(label, onClick, danger) {
    const node = el("button", {type: "button", className: "btn btn-sm " + (danger ? "btn-outline-danger" : "btn-outline-secondary")}, label);
    node.addEventListener("click", onClick);
    return node;
}

function ruleText(rule) {
    const parts = [rule.path];
    if (rule.allow) parts.push("allow " + rule.allow.join(""));
    if (rule.deny) parts.push("deny " + rule.deny.join(""));
    if (rule.scope) {
        const [key, value] = Object.entries(rule.scope)[0];
        parts.push(key === "all" ? "on all targets" : "on " + key + " " + value.join(", "));
    }
    return parts.join(" ");
}

function drawGroups(groups) {
    groupRows.replaceChildren(...groups.map((group) => el("tr", {dataset: {group: group.name}},
        el("td", {className: "font-monospace"}, group.name),
        el("td", {className: "small"}, group.description || ""),
        el("td", {}, refs("set", group.sets)),
        el("td", {}, refs("user", group.members)),
        el("td", {className: "text-end text-nowrap"},
           button("Edit", () => {
               groupForm.elements.original.value = group.name;
               groupForm.elements.name.value = group.name;
               groupForm.elements.name.readOnly = true;
               groupForm.elements.description.value = group.description || "";
               groupForm.elements.sets.value = group.sets.join(", ");
               groupForm.elements.members.value = group.members.join(", ");
               groupForm.querySelector("[data-group-save]").textContent = "Save";
               reveal(groupForm);
           }), " ",
           button("Delete", () => {
               if (window.confirm("Delete the group " + group.name + "? Its members lose what it gives them.")) {
                   act(api.del("/groups/" + encodeURIComponent(group.name)), "The group " + group.name + " was deleted.");
               }
           }, true)))));
}

function drawSets(sets) {
    setRows.replaceChildren(...sets.map((set) => el("tr", {dataset: {set: set.name}},
        el("td", {className: "font-monospace"}, set.name),
        el("td", {className: "small"}, set.description || ""),
        el("td", {className: "small font-monospace"}, ...set.rules.map((rule) => el("div", {}, ruleText(rule)))),
        el("td", {}, refs("group", set.groups)),
        el("td", {className: "text-end text-nowrap"},
           button("Edit", () => {
               setForm.elements.original.value = set.name;
               setForm.elements.name.value = set.name;
               setForm.elements.name.readOnly = true;
               setForm.elements.description.value = set.description || "";
               setForm.elements.rules.value = JSON.stringify(set.rules, null, 2);
               setForm.querySelector("[data-set-save]").textContent = "Save";
               reveal(setForm);
           }), " ",
           button("Delete", () => {
               if (window.confirm("Delete the permission set " + set.name + "?")) {
                   act(api.del("/permission-sets/" + encodeURIComponent(set.name)), "The permission set " + set.name + " was deleted.");
               }
           }, true)))));
}

async function load() {
    try {
        const [groups, sets] = await Promise.all([api.get("/groups"), api.get("/permission-sets")]);
        drawGroups(groups.groups);
        drawSets(sets.permission_sets);
    } catch (error) {
        showError(errorBox, error);
    }
}

function resetForm(form, save) {
    form.elements.original.value = "";
    form.elements.name.readOnly = false;
    form.querySelector(save).textContent = "Add";
}

groupForm.addEventListener("reset", () => resetForm(groupForm, "[data-group-save]"));
document.querySelector("[data-group-add]").addEventListener("click", () => { groupForm.reset(); reveal(groupForm); });
document.querySelector("[data-set-add]").addEventListener("click", () => { setForm.reset(); reveal(setForm); });
setForm.addEventListener("reset", () => resetForm(setForm, "[data-set-save]"));

groupForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const f = groupForm.elements;
    const body = {description: f.description.value, sets: names(f.sets.value), members: names(f.members.value)};
    const original = f.original.value;
    const done = original
        ? await act(api.patch("/groups/" + encodeURIComponent(original), body), "The group " + original + " was saved.")
        : await act(api.post("/groups", Object.assign({name: f.name.value.trim()}, body)), "The group " + f.name.value.trim() + " was added.");
    if (done) {
        groupForm.reset();
        conceal(groupForm);
    }
});

setForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const f = setForm.elements;
    let rules;
    try {
        rules = f.rules.value.trim() ? JSON.parse(f.rules.value) : [];
    } catch (error) {
        showError(errorBox, new Error("The rules are not JSON: " + error.message));
        return;
    }
    const body = {description: f.description.value, rules};
    const original = f.original.value;
    const done = original
        ? await act(api.patch("/permission-sets/" + encodeURIComponent(original), body), "The permission set " + original + " was saved.")
        : await act(api.post("/permission-sets", Object.assign({name: f.name.value.trim()}, body)), "The permission set " + f.name.value.trim() + " was added.");
    if (done) {
        setForm.reset();
        conceal(setForm);
    }
});

checkForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const f = checkForm.elements;
    const body = {user: f.user.value.trim(), targets: names(f.targets.value)};
    if (f.command.value.trim()) body.command = f.command.value.trim();
    else {
        body.path = f.path.value.trim();
        body.capability = f.capability.value;
    }
    showError(errorBox, null);
    try {
        const answer = await api.post("/permissions/check", body);
        answerBox.replaceChildren(
            el("div", {className: "fw-semibold " + (answer.allowed ? "text-success" : "text-danger")},
               answer.allowed ? "Allowed" : "Not allowed"),
            el("ul", {className: "small mb-0", dataset: {decisions: ""}},
               ...answer.decisions.map((d) => el("li", {className: d.allowed ? "" : "text-danger"}, d.reason))));
    } catch (error) {
        answerBox.replaceChildren();
        showError(errorBox, error);
    }
});

load();

// The rules of a user (mast permissions effective): of each set of each
// of their groups. ?user=NAME#effective opens it for that user.
const effectiveForm = document.querySelector("[data-effective-form]");
const effectiveAnswer = document.querySelector("[data-effective-answer]");

async function showEffective(user) {
    effectiveAnswer.replaceChildren(el("p", {className: "small text-body-secondary"}, "Loading…"));
    try {
        const answer = await api.get("/users/" + encodeURIComponent(user) + "/permissions");
        const head = el("p", {className: "small mb-2"}, ref("user", answer.user), " is in ",
            answer.groups.length ? refs("group", answer.groups) : "no group", ".");
        if (!answer.rules.length) {
            effectiveAnswer.replaceChildren(head, el("p", {className: "small text-body-secondary"},
                "No rule applies: they may do nothing that needs a permission."));
            return;
        }
        const table = dataTable(["Set", "Groups", "Rule", "What"], {name: "effective", filter: true});
        table.querySelector("tbody").append(...answer.rules.map((match) => el("tr", {},
            el("td", {}, ref("set", match.set)), el("td", {}, refs("group", match.groups)),
            el("td", {}, String(match.index + 1)),
            el("td", {className: "small font-monospace"}, ruleText(match.rule)))));
        effectiveAnswer.replaceChildren(head, table);
    } catch (error) {
        effectiveAnswer.replaceChildren();
        showError(errorBox, error);
    }
}

effectiveForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const user = effectiveForm.elements.user.value.trim();
    if (!user) return;
    const url = new URL(window.location.href);
    url.searchParams.set("user", user);
    history.replaceState(history.state, "", url);
    showEffective(user);
});
const askedFor = new URLSearchParams(window.location.search).get("user");
if (askedFor) {
    effectiveForm.elements.user.value = askedFor;
    showEffective(askedFor);
}
