// My tokens (/tokens): the API tokens of the user, to revoke them; the
// drawer of token-maker.js makes one (/api/v1/me/tokens).
import {api, el, showError, time} from "./api.js";

const rows = document.querySelector("[data-token-rows]");
const all = document.querySelector("[data-tokens-all]");
const errorBox = document.querySelector("[data-error]");
const notice = document.querySelector("[data-notice]");

function say(message) {
    notice.textContent = message;
    notice.classList.toggle("d-none", !message);
}

function state(token) {
    if (token.active) return el("span", {className: "badge text-bg-success"}, "active");
    return el("span", {className: "badge text-bg-secondary", dataset: {icon: token.revoked_at ? "slash" : "clock"}},
              token.revoked_at ? "revoked" : "expired");
}

function row(token) {
    const revoke = el("button", {type: "button", className: "btn btn-sm btn-outline-danger", disabled: !token.active}, "Revoke");
    revoke.addEventListener("click", async () => {
        if (!window.confirm("Revoke the token for " + JSON.stringify(token.name) + "? Whoever uses it is refused from now on.")) return;
        showError(errorBox, null);
        try {
            await api.del("/me/tokens/" + token.id);
            say("Revoked the token for " + token.name + ".");
        } catch (error) {
            showError(errorBox, error);
        }
        draw();
    });
    return el("tr", {dataset: {key: String(token.id)}},
        el("td", {}, token.name), el("td", {className: "small"}, time(token.created_at)),
        el("td", {className: "small"}, time(token.last_used_at)), el("td", {className: "small"}, time(token.expires_at, "never")),
        el("td", {}, state(token)), el("td", {}, revoke));
}

async function draw() {
    try {
        const answer = await api.get("/me/tokens" + (all.checked ? "?all=1" : ""));
        rows.replaceChildren(...(answer.tokens.length ? answer.tokens.map(row)
            : [el("tr", {}, el("td", {colSpan: 6, className: "text-body-secondary"}, "No tokens yet: Make a token."))]));
    } catch (error) {
        showError(errorBox, error);
    }
}

all.addEventListener("change", draw);
document.addEventListener("mast:token-made", draw);
draw();
