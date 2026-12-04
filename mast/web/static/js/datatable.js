// Show the data of a result (mast.cli.Result.data): a table that can be
// sorted and filtered, or several parts. Every value is text.
import {el} from "./api.js";
import {dataTable} from "./components.js";

function table(data) {
    const rows = data.rows.map((row) => el("tr", {}, ...row.map((cell) => el("td", {className: "mast-cell"}, cell))));
    return dataTable(data.columns, {filter: true, rows});
}

export function renderData(data) {
    if (!data) return el("div");
    if (data.kind === "table") return table(data);
    if (data.kind === "items") return el("div", {}, ...(data.items || []).map(renderData));
    if (data.kind === "text") return el("pre", {className: "mast-pre"}, data.text);
    return el("pre", {className: "mast-pre"}, JSON.stringify(data, null, 2));
}
