// Autocomplete: any input with data-complete="source" offers the names of
// that source as one types (GET /api/v1/complete/<source>, see
// mast/web/complete.py), in a <datalist> of its own. The names come from
// MAST's database, never from a target, so they come at once.
//
//   data-complete="target"            the source
//   data-complete-many                a list: complete the last value
//                                     (separated by a space or a comma)
//   data-complete-targets="bar"       about the targets of the target bar
//   data-complete-targets="dp1 lab"   about these targets and fleets
//   data-complete-targets="#field"    about the targets typed in #field
//
// Inputs added later (the forms of Run a command) work too: it listens on
// the document. A shell.js import makes it run on every page.
import {api} from "./api.js";
import * as targetBar from "./targets.js";

const WAIT_MS = 120;
const cache = new Map();
let count = 0;

function about(input) {
    const spec = (input.dataset.completeTargets || "").trim();
    if (!spec) return [];
    if (spec === "bar") return targetBar.appliances();
    if (spec.startsWith("#")) {
        const field = document.querySelector(spec);
        return field ? field.value.split(/[\s,]+/).filter(Boolean) : [];
    }
    return spec.split(/\s+/).filter(Boolean);
}

// The value typed so far, split into what stays and the last value
function split(input) {
    const value = input.value;
    if (!("completeMany" in input.dataset)) return ["", value];
    const at = Math.max(value.lastIndexOf(" "), value.lastIndexOf(","));
    return [value.slice(0, at + 1), value.slice(at + 1)];
}

function listOf(input) {
    if (input.completeList) return input.completeList;
    const list = document.createElement("datalist");
    list.id = "mast-complete-" + (++count);
    input.after(list);
    input.setAttribute("list", list.id);
    input.setAttribute("autocomplete", "off");
    input.completeList = list;
    return list;
}

async function names(source, query, targets) {
    const key = source + "\n" + query + "\n" + targets.join(" ");
    if (!cache.has(key)) {
        const params = new URLSearchParams({q: query});
        for (const name of targets) params.append("targets", name);
        cache.set(key, api.get("/complete/" + encodeURIComponent(source) + "?" + params)
            .then((answer) => answer.names)
            .catch(() => { cache.delete(key); return []; }));
    }
    return cache.get(key);
}

async function fill(input) {
    const list = listOf(input);
    const [kept, query] = split(input);
    const asked = (input.completeAsked || 0) + 1;
    input.completeAsked = asked;
    const found = await names(input.dataset.complete, query, about(input));
    // Only the newest answer counts
    if (input.completeAsked !== asked) return;
    const chosen = new Set(kept.split(/[\s,]+/).filter(Boolean));
    list.replaceChildren(...found.filter((name) => !chosen.has(name)).map((name) => {
        const option = document.createElement("option");
        option.value = kept + name;
        return option;
    }));
}

function wanted(event) {
    const input = event.target;
    return input instanceof HTMLInputElement && input.dataset.complete ? input : null;
}

document.addEventListener("focusin", (event) => {
    const input = wanted(event);
    if (input) fill(input);
});

document.addEventListener("input", (event) => {
    const input = wanted(event);
    if (!input) return;
    clearTimeout(input.completeTimer);
    input.completeTimer = setTimeout(() => fill(input), WAIT_MS);
});

// Names change (a target added on this page): ask again
export function forget() {
    cache.clear();
}
