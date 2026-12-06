// The Permissions view of a target or a fleet (the relevant_permissions
// macro of _components.html): what one can do with it, and for each thing
// the most specific rule that allows it, the groups that grant it today
// and whether you may (/api/v1/targets/<name>/permissions,
// mast.permissions.relevant). Each rule can be copied as JSON (for the
// editor of a permission set) or as a line of mast permissions add-rule.
// An admin (who may use the checker) can ask about another user, and open
// the checker of Admin -> Permissions with the question filled in.
import {api, el, onTab, ref, refs, showError} from "./api.js";

const box = document.querySelector("[data-relevant]");

function copyButton(label, text, title) {
    const button = el("button", {type: "button", className: "btn btn-sm btn-outline-secondary", title}, label);
    button.addEventListener("click", async () => {
        try {
            await navigator.clipboard.writeText(text);
            button.textContent = "Copied";
        } catch {
            // No clipboard (a page that is not https): show the text to copy
            button.replaceWith(el("code", {className: "small user-select-all"}, text));
            return;
        }
        setTimeout(() => { button.textContent = label; }, 1500);
    });
    return button;
}

function capabilities(need) {
    return need.capabilities.join("");
}

// The scope of a rule for people: {"targets": [dp1]}, {"fleets": [lab]},
// {"all": true}, or none
function scopeText(scope) {
    if (!scope) return "scope: none (a rule that names no target)";
    if (scope.all) return "scope: every target";
    const parts = [];
    if (scope.targets && scope.targets.length) parts.push((scope.targets.length > 1 ? "targets " : "target ") + scope.targets.join(", "));
    if (scope.fleets && scope.fleets.length) parts.push((scope.fleets.length > 1 ? "fleets " : "fleet ") + scope.fleets.join(", "));
    return "scope: " + (parts.join("; ") || "none");
}

function verdict(need) {
    if (need.allowed === undefined) return null;
    return el("span", {className: "badge " + (need.allowed ? "text-bg-success" : "text-bg-secondary"),
                       dataset: {term: need.allowed ? "perm:allowed" : "perm:denied",
                                 icon: need.allowed ? "check" : "slash"},
                       title: need.reason}, need.allowed ? "yes" : "no");
}

function checkerLink(what, name, user, need) {
    const query = new URLSearchParams({user, capability: need.capabilities[need.capabilities.length - 1],
                                       targets: name});
    if (need.command) query.set("command", need.command);
    else query.set("path", need.path);
    return el("a", {className: "btn btn-sm btn-link", href: "/admin/permissions?" + query + "#check",
                    title: "Open the checker of Admin → Permissions with this question"}, "Why?");
}

function row(what, name, user, need, mayCheck) {
    const rule = JSON.stringify(need.rule);
    return el("tr", {},
        el("td", {}, need.action),
        el("td", {}, el("code", {className: "small"}, need.path), " ",
           el("span", {className: "badge text-bg-light border font-monospace", title: "r reads, w changes, x runs or uses"}, capabilities(need)),
           el("div", {className: "small text-body-secondary"}, scopeText(need.rule.scope))),
        el("td", {}, need.groups.length ? refs("group", need.groups)
            : el("span", {className: "text-body-secondary small"}, "no group")),
        el("td", {}, verdict(need)),
        el("td", {className: "text-nowrap"},
           el("div", {className: "btn-group btn-group-sm"},
              copyButton("JSON", rule, "Copy the rule as JSON, for the editor of a permission set"),
              copyButton("Command", need.command_line, "Copy the line of mast permissions add-rule (replace SET)")),
           mayCheck && user ? checkerLink(what, name, user, need) : null));
}

async function draw() {
    const what = box.dataset.what;
    const name = box.dataset.name;
    const mayCheck = box.dataset.mayCheck === "1";
    const errorBox = box.querySelector("[data-relevant-error]");
    const body = box.querySelector("[data-relevant-rows]");
    const userInput = box.querySelector("[data-relevant-user]");
    const user = userInput && userInput.value.trim();
    showError(errorBox, null);
    try {
        const answer = await api.get("/" + what + "s/" + encodeURIComponent(name) + "/permissions"
                                     + (user ? "?user=" + encodeURIComponent(user) : ""));
        const who = box.querySelector("[data-relevant-who]");
        if (who) who.replaceChildren(ref("user", answer.user));
        body.replaceChildren(...answer.permissions.map((need) => row(what, name, answer.user, need, mayCheck)));
    } catch (error) {
        showError(errorBox, error);
    }
}

if (box) {
    const form = box.querySelector("[data-relevant-form]");
    if (form) form.addEventListener("submit", (event) => { event.preventDefault(); draw(); });
    let drawn = false;
    const tab = box.closest("[data-tab-panel]");
    if (tab) {
        onTab((shown) => {
            if (shown === tab.dataset.tabPanel && !drawn) {
                drawn = true;
                draw();
            }
        });
    } else {
        draw();
    }
}
