// What every page of the web UI does: the theme menu, and the shared
// custom elements (components.js), for the pages without a script.
import "./components.js";

// Autocomplete of the inputs with data-complete (complete.js), on the
// pages of a user who is logged in (they have the CSRF token of the API)
if (document.querySelector('meta[name="csrf-token"]')) import("./complete.js");

const ORDER = ["auto", "light", "dark"];

function apply(choice) {
    const dark = choice === "dark" || (choice === "auto" &&
        window.matchMedia("(prefers-color-scheme: dark)").matches);
    document.documentElement.setAttribute("data-bs-theme", dark ? "dark" : "light");
    document.documentElement.setAttribute("data-mast-theme", choice);
    for (const name of document.querySelectorAll("[data-theme-name]")) {
        name.textContent = choice;
    }
}

function current() {
    return document.documentElement.getAttribute("data-mast-theme") || "auto";
}

apply(current());
for (const button of document.querySelectorAll("[data-theme-cycle]")) {
    button.addEventListener("click", (event) => {
        event.stopPropagation();
        const next = ORDER[(ORDER.indexOf(current()) + 1) % ORDER.length];
        try { localStorage.setItem("mast.theme", next); } catch (e) { /* no storage */ }
        apply(next);
    });
}
window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => apply(current()));

// "Back" of the error page: the page before, or the home page when there
// is none (a link opened in a new tab)
for (const button of document.querySelectorAll("[data-history-back]")) {
    button.addEventListener("click", () => {
        if (window.history.length > 1) window.history.back();
        else window.location.href = "/";
    });
}

// The box over the sidebar (base.html): show only the links whose text
// holds what is typed, and open the sections that have one (a section
// whose title matches shows all its links). Enter opens the first link
// shown; Escape, or an empty box, puts the sidebar back as it was.
const navSearch = document.querySelector("[data-nav-search]");
const navLinks = document.querySelector("[data-nav-links]");
if (navSearch && navLinks) {
    const none = document.querySelector("[data-nav-none]");
    const groups = [...navLinks.querySelectorAll("[data-nav-group] details")];
    for (const details of groups) details.dataset.wasOpen = details.open ? "1" : "";
    // A section that the user opens or closes keeps that when the box is cleared
    for (const details of groups) {
        details.addEventListener("toggle", () => {
            if (!navSearch.value.trim()) details.dataset.wasOpen = details.open ? "1" : "";
        });
    }
    const has = (node, text) => node.textContent.toLowerCase().includes(text);

    function find() {
        const text = navSearch.value.trim().toLowerCase();
        let shown = 0;
        for (const item of navLinks.children) {
            const details = item.querySelector(":scope > details");
            if (!details) {
                item.hidden = Boolean(text) && !has(item, text);
                if (!item.hidden) shown += 1;
                continue;
            }
            const whole = text && has(details.querySelector("summary"), text);
            let found = 0;
            for (const link of details.querySelectorAll("li")) {
                link.hidden = Boolean(text) && !whole && !has(link, text);
                if (!link.hidden) found += 1;
            }
            item.hidden = Boolean(text) && !found;
            details.open = text ? found > 0 : Boolean(details.dataset.wasOpen);
            shown += found;
        }
        if (none) none.hidden = !text || shown > 0;
    }

    navSearch.addEventListener("input", find);
    navSearch.addEventListener("keydown", (event) => {
        if (event.key === "Enter") {
            const first = [...navLinks.querySelectorAll("a.nav-link")].find((a) => !a.closest("[hidden]"));
            if (first && navSearch.value.trim()) {
                event.preventDefault();
                window.location.assign(first.href);
            }
        } else if (event.key === "Escape" && navSearch.value) {
            event.preventDefault();
            navSearch.value = "";
            find();
        }
    });
}
