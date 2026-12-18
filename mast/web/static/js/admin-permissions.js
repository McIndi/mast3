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

// "mast-operator (fleets lab; plugins linux)" of a binding
function bindingText(binding) {
    const parts = [];
    if (binding.providers !== null) parts.push("plugins " + (binding.providers.join(" ") || "none"));
    if (binding.scope && !binding.scope.all) {
        const key = Object.keys(binding.scope)[0];
        parts.push(key + " " + binding.scope[key].join(" "));
    }
    return parts.length ? binding.set + " (" + parts.join("; ") + ")" : binding.set;
}

// "mast-operator fleets=lab providers=linux; ..." as the bindings of the API.
// It throws for what it does not know: a key with a typo would give a
// binding with no scope and no plugins, the widest one.
function parseBindings(text) {
    return text.split(";").map((part) => part.trim()).filter(Boolean).map((part) => {
        const [set, ...pairs] = part.split(/\s+/);
        // The text is the whole binding: what it leaves out is every
        // target and every plugin, said so (null would keep what the
        // group has)
        const binding = {set: set, scope: {all: true}, providers: "all"};
        for (const pair of pairs) {
            const at = pair.indexOf("=");
            const key = at < 0 ? pair : pair.slice(0, at);
            const value = at < 0 ? "" : pair.slice(at + 1);
            const list = names(value);
            if (key !== "fleets" && key !== "targets" && key !== "providers") {
                throw new Error("In the binding of " + set + ", " + JSON.stringify(pair) + " is not known. Use fleets=, targets= or providers=.");
            }
            if (!list.length) {
                throw new Error("In the binding of " + set + ", " + key + "= has no value." + (key === "providers" ? " Write providers=none for the core alone." : ""));
            }
            if (key === "providers") {
                binding.providers = value.trim() === "none" ? [] : list;
            } else {
                if (!binding.scope.all) throw new Error("The binding of " + set + " has a scope already: use fleets= or targets=, not both.");
                binding.scope = {[key]: list};
            }
        }
        return binding;
    });
}

function bindingField(binding) {
    const pairs = [binding.set];
    if (binding.scope && !binding.scope.all) {
        const key = Object.keys(binding.scope)[0];
        pairs.push(key + "=" + binding.scope[key].join(","));
    }
    if (binding.providers !== null && binding.providers !== "all") pairs.push("providers=" + (binding.providers.join(",") || "none"));
    return pairs.join(" ");
}

function drawGroups(groups) {
    groupRows.replaceChildren(...groups.map((group) => el("tr", {dataset: {group: group.name}},
        el("td", {className: "font-monospace"}, group.name),
        el("td", {className: "small"}, group.description || ""),
        el("td", {}, refs("set", group.sets), group.bindings.length ? el("div", {className: "small text-body-secondary"}, group.bindings.map(bindingText).join("; ")) : ""),
        el("td", {}, refs("user", group.members)),
        el("td", {className: "text-end text-nowrap"},
           button("Edit", () => {
               groupForm.elements.original.value = group.name;
               groupForm.elements.name.value = group.name;
               groupForm.elements.name.readOnly = true;
               groupForm.elements.description.value = group.description || "";
               groupForm.elements.sets.value = group.sets.join(", ");
               groupForm.elements.bindings.value = group.bindings.map(bindingField).join("; ");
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

// The first rules of a set, and "+N more" that shows the others
const SHOWN_RULES = 5;

function ruleList(rules) {
    const lines = rules.map((rule) => el("div", {}, ruleText(rule)));
    if (rules.length <= SHOWN_RULES) return lines;
    const rest = lines.slice(SHOWN_RULES);
    for (const line of rest) line.hidden = true;
    const more = el("button", {type: "button", className: "btn btn-sm btn-link p-0"}, "+" + rest.length + " more");
    more.addEventListener("click", () => {
        const open = rest[0].hidden;
        for (const line of rest) line.hidden = !open;
        more.textContent = open ? "Fewer" : "+" + rest.length + " more";
    });
    return [...lines, more];
}

function drawSets(sets) {
    setRows.replaceChildren(...sets.map((set) => el("tr", {dataset: {set: set.name}},
        el("td", {className: "font-monospace"}, set.name),
        el("td", {className: "small"}, set.description || ""),
        el("td", {className: "small font-monospace"}, ...ruleList(set.rules)),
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
    let bindings;
    try {
        bindings = parseBindings(f.bindings.value);
    } catch (error) {
        showError(errorBox, error);
        return;
    }
    // The bindings of the form are all the bindings of the group: one that is
    // not in them is removed, and the group has that set for every target
    const body = {description: f.description.value, sets: names(f.sets.value), bindings, members: names(f.members.value)};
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

// Add a rule: the fields of a rule, added to the end of the JSON of the
// set. A rule (JSON) pasted into the path field fills in the fields.
const builder = document.querySelector("[data-rule-builder]");
if (builder) {
    const q = (selector) => builder.querySelector(selector);
    const path = q("[data-rule-path]");
    const scope = q("[data-rule-scope]");
    const namesInput = q("[data-rule-names]");
    const caps = [...builder.querySelectorAll("[data-rule-cap]")];
    const sync = () => { namesInput.disabled = !scope.value || scope.value === "all"; };
    scope.addEventListener("change", sync);
    path.addEventListener("input", () => {
        const text = path.value.trim();
        if (!text.startsWith("{")) return;
        let rule;
        try { rule = JSON.parse(text); } catch { return; }
        if (!rule || typeof rule.path !== "string") return;
        path.value = rule.path;
        const effect = rule.deny && rule.deny.length && !(rule.allow && rule.allow.length) ? "deny" : "allow";
        q("[data-rule-effect]").value = effect;
        const given = rule[effect] || [];
        for (const box of caps) box.checked = given.includes(box.value);
        const [key, value] = rule.scope ? Object.entries(rule.scope)[0] : ["", null];
        scope.value = key || "";
        namesInput.value = Array.isArray(value) ? value.join(", ") : "";
        sync();
    });
    q("[data-rule-add]").addEventListener("click", () => {
        showError(errorBox, null);
        const chosen = caps.filter((box) => box.checked).map((box) => box.value);
        if (!path.value.trim() || !chosen.length) {
            showError(errorBox, new Error("A rule has a path and at least one of r, w and x."));
            return;
        }
        const rule = {path: path.value.trim()};
        rule[q("[data-rule-effect]").value] = chosen;
        if (scope.value === "all") rule.scope = {all: true};
        else if (scope.value) {
            const given = names(namesInput.value);
            if (!given.length) {
                showError(errorBox, new Error("Name the " + scope.value + " of the scope, or choose another scope."));
                return;
            }
            rule.scope = {[scope.value]: given};
        }
        const box = setForm.elements.rules;
        let rules;
        try {
            rules = box.value.trim() ? JSON.parse(box.value) : [];
        } catch (error) {
            showError(errorBox, new Error("The rules below are not JSON: " + error.message));
            return;
        }
        rules.push(rule);
        box.value = JSON.stringify(rules, null, 2);
        path.value = "";
        say("Added the rule " + ruleText(rule) + ". Save stores it.");
    });
}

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
const query = new URLSearchParams(window.location.search);
const askedFor = query.get("user");
// The Why? of the Permissions view of a target or a fleet: the checker,
// filled in and asked (?user=&command= or &path=&capability=, &targets=)
if (window.location.hash === "#check" && askedFor && (query.get("command") || query.get("path"))) {
    const f = checkForm.elements;
    f.user.value = askedFor;
    f.command.value = query.get("command") || "";
    f.path.value = query.get("command") ? "" : query.get("path") || "";
    if (query.get("capability")) f.capability.value = query.get("capability");
    f.targets.value = query.get("targets") || "";
    checkForm.requestSubmit();
} else if (askedFor) {
    effectiveForm.elements.user.value = askedFor;
    showEffective(askedFor);
}
