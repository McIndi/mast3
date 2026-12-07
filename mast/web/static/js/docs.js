// The contents of a document: the box shows only the headings with its text
const find = document.querySelector("[data-docs-find]");
const items = [...document.querySelectorAll("[data-docs-toc] > li")];
const none = document.querySelector("[data-docs-none]");

find.addEventListener("input", () => {
    const text = find.value.trim().toLowerCase();
    const has = (node) => node.textContent.toLowerCase().includes(text);
    for (const item of items) {
        const details = item.querySelector("details");
        const section = has(item.querySelector("a"));
        const children = [...item.querySelectorAll("li")];
        let found = false;
        for (const child of children) {
            const shown = has(child);
            // A section that matches shows all of its headings
            child.hidden = !(shown || section);
            found = found || shown;
        }
        item.hidden = !(section || found);
        if (details) details.open = text !== "" && found;
    }
    none.hidden = items.some((item) => !item.hidden);
});
