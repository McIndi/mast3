// The page of a target: what is left of its setup (the checklist of
// /api/v1/targets/NAME/setup, mast.onboarding), with a link to the wizard
// Add a target, which goes on where it stopped. Nothing shows when the
// setup is done, or when the user may not read it.
import {api, el} from "./api.js";

const box = document.querySelector("[data-setup-left]");

async function show() {
    let setup;
    try {
        setup = await api.get("/targets/" + encodeURIComponent(box.dataset.name) + "/setup");
    } catch (error) {
        return;
    }
    const left = setup.steps.filter((step) => step.state === "todo");
    if (!left.length) return;
    box.replaceChildren(
        el("strong", {}, left.length === 1 ? "One step of its setup is left: " : left.length + " steps of its setup are left: "),
        left.map((step) => step.title.toLowerCase()).join(", ") + ". ",
        el("a", {href: "/add-target?target=" + encodeURIComponent(box.dataset.name) + "#" + left[0].id},
           "Go on with the setup"));
    box.classList.remove("d-none");
}

show();
