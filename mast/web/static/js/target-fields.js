// The fields of the attributes of a kind of target (/api/v1/kinds), for
// the forms that add or change a target: Admin -> Targets and Add a
// target on the Targets page.
import {el} from "./api.js";

// One input for each attribute of `kind` (of the map `kinds`), filled from
// `values`; the ids start with `prefix`
export function attributeFields(box, kinds, kind, values, prefix) {
    box.replaceChildren();
    for (const attribute of (kinds[kind] || {attributes: []}).attributes) {
        const id = prefix + "-" + attribute.name;
        const value = values[attribute.name];
        const shown = value === undefined || value === null ? "" : String(value);
        const placeholder = attribute.default === null ? "default" : "default: " + attribute.default;
        let input;
        if (attribute.type === "bool" || attribute.choices.length) {
            const choices = attribute.type === "bool" ? ["true", "false"] : attribute.choices.map(String);
            input = el("select", {className: "form-select form-select-sm", id: id},
                el("option", {value: ""}, attribute.required ? "choose" : placeholder),
                ...choices.map((c) => el("option", {value: c, selected: c === shown},
                    attribute.type === "bool" ? (c === "true" ? "yes" : "no") : c)));
        } else if (attribute.type === "text") {
            input = el("textarea", {className: "form-control form-control-sm", id: id, rows: 2, placeholder: placeholder});
            input.value = shown;
        } else {
            input = el("input", {className: "form-control form-control-sm", id: id, value: shown, placeholder: placeholder,
                                 type: attribute.type === "port" || attribute.type === "int" ? "number" : "text"});
            if (attribute.type === "port") Object.assign(input, {min: 1, max: 65535});
        }
        input.dataset.attribute = attribute.name;
        input.dataset.type = attribute.type;
        input.required = attribute.required;
        box.append(el("div", {className: "col-6 col-lg-3"},
            el("label", {className: "form-label small", for: id}, attribute.name),
            input, attribute.help ? el("div", {className: "form-text"}, attribute.help) : null));
    }
}

// The values of the fields: null for an empty one (its default)
export function attributeValues(box) {
    const values = {};
    for (const input of box.querySelectorAll("[data-attribute]")) {
        const raw = input.value.trim();
        let value = raw === "" ? null : raw;
        if (value !== null && (input.dataset.type === "int" || input.dataset.type === "port")) value = parseInt(value, 10);
        if (value !== null && input.dataset.type === "bool") value = value === "true";
        values[input.dataset.attribute] = value;
    }
    return values;
}
