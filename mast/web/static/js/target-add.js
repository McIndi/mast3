// Add a target, on the Targets page: the drawer target-adder, made from
// the kinds of the plugins (/api/v1/kinds); POST /api/v1/targets, then the
// page of the new target.
import {api, el, showError} from "./api.js";
import {attributeFields, attributeValues} from "./target-fields.js";

const form = document.querySelector("[data-add-target]");
if (form) {
    const box = form.querySelector("[data-attributes]");
    const errorBox = form.querySelector("[data-error]");
    let kinds = {};
    const fields = () => attributeFields(box, kinds, form.elements.kind.value, {}, "at");
    document.getElementById("target-adder").addEventListener("show.bs.offcanvas", async () => {
        if (Object.keys(kinds).length) return;
        try {
            kinds = Object.fromEntries((await api.get("/kinds")).kinds.map((k) => [k.name, k]));
        } catch (error) {
            showError(errorBox, error);
            return;
        }
        const bases = Object.values(kinds).filter((k) => !k.extends);
        form.elements.kind.replaceChildren(...bases.map((k) => el("option", {value: k.name}, k.name + " · " + k.title)));
        fields();
    });
    form.elements.kind.addEventListener("change", fields);
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        showError(errorBox, null);
        const name = form.elements.name.value.trim();
        const attributes = attributeValues(box);
        // An attribute that is not given takes its default
        for (const key of Object.keys(attributes)) {
            if (attributes[key] === null) delete attributes[key];
        }
        try {
            await api.post("/targets", {name, kind: form.elements.kind.value,
                                        address: form.elements.address.value.trim() || null,
                                        notes: form.elements.notes.value, attributes});
            window.location.assign("/targets/" + encodeURIComponent(name));
        } catch (error) {
            showError(errorBox, error);
        }
    });
}
