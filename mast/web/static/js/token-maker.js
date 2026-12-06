// The drawer that makes an API token (the token_drawer macro of
// _components.html): POST to its data-path (/me/tokens, or /tokens for an
// admin), then show the token once, with a button to copy it. The page
// hears "mast:token-made" to draw its list again.
import {api, showError} from "./api.js";

const drawer = document.getElementById("token-maker");
if (drawer) {
    const form = drawer.querySelector("[data-token-form]");
    const made = drawer.querySelector("[data-token-made]");
    const value = drawer.querySelector("[data-token-value]");
    const copy = drawer.querySelector("[data-token-copy]");
    const errorBox = form.querySelector("[data-error]");
    // A new drawer each time it opens: no token of before stays on screen
    drawer.addEventListener("show.bs.offcanvas", () => {
        form.reset();
        form.hidden = false;
        made.classList.add("d-none");
        value.value = "";
        showError(errorBox, null);
    });
    drawer.addEventListener("hidden.bs.offcanvas", () => { value.value = ""; });
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        showError(errorBox, null);
        const body = {name: form.elements.name.value.trim(), days: Number(form.elements.days.value)};
        if (form.elements.user) body.user = form.elements.user.value.trim();
        try {
            const answer = await api.post(form.dataset.path, body);
            value.value = answer.token;
            form.hidden = true;
            made.classList.remove("d-none");
            value.focus();
            value.select();
            document.dispatchEvent(new CustomEvent("mast:token-made", {detail: answer}));
        } catch (error) {
            showError(errorBox, error);
        }
    });
    copy.addEventListener("click", async () => {
        try {
            await navigator.clipboard.writeText(value.value);
            copy.textContent = "Copied";
            setTimeout(() => { copy.textContent = "Copy"; }, 1500);
        } catch {
            // No clipboard (not https): the token is selected to copy by hand
            value.select();
        }
    });
}
