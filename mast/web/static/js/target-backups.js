// The Backups tab of the page of a target: the backups that MAST keeps of
// it (GET /api/v1/targets/NAME/backups, mast.backups), each with Download
// and, for a user who may run the restore command of its kind, Restore:
// it opens Run with that command, the target, the backup (backup:ID in its
// upload option) and the values that the backup recorded filled in.
import {api, el, onTab, ref, showError, time} from "./api.js";

const box = document.querySelector("[data-backups]");

function size(bytes) {
    if (bytes < 1024) return bytes + " B";
    const units = ["KB", "MB", "GB"];
    let value = bytes / 1024, unit = 0;
    while (value >= 1024 && unit < units.length - 1) {
        value /= 1024;
        unit += 1;
    }
    return value.toFixed(value < 10 ? 1 : 0) + " " + units[unit];
}

function row(backup) {
    const actions = el("td", {className: "text-end text-nowrap"},
        el("a", {className: "btn btn-sm btn-outline-secondary py-0", href: "/api/v1/backups/" + backup.id + "/file"}, "Download"));
    if (backup.restore) {
        actions.append(" ", el("button", {type: "button", className: "btn btn-sm btn-outline-danger py-0",
            dataset: {runCommand: backup.restore.command, runTargets: backup.target,
                      runValues: JSON.stringify(backup.restore.values)}}, "Restore"));
    }
    return el("tr", {},
        el("td", {}, time(backup.taken_at)),
        el("td", {}, el("div", {}, backup.label || ""),
           el("div", {className: "small text-body-secondary font-monospace text-break"}, backup.name)),
        el("td", {className: "text-nowrap"}, size(backup.size)),
        el("td", {}, backup.job ? ref("job", backup.job) : el("span", {className: "text-body-secondary"}, "command line")),
        actions);
}

async function show() {
    let answer;
    try {
        answer = await api.get("/targets/" + encodeURIComponent(box.dataset.name) + "/backups");
    } catch (error) {
        box.replaceChildren();
        showError(box, error);
        return;
    }
    if (!answer.backups.length) {
        box.replaceChildren(el("p", {className: "small text-body-secondary mb-0"},
            "No backup of this target is kept yet, or none that you may see. A backup that a job takes from now on shows here."));
        return;
    }
    const body = el("tbody", {}, ...answer.backups.map(row));
    const table = el("table", {className: "table table-sm align-middle small"},
        el("thead", {}, el("tr", {},
            el("th", {}, "Taken"), el("th", {}, "Contents"), el("th", {}, "Size"),
            el("th", {}, "Job"), el("th", {}, ""))),
        body);
    const notes = [];
    if (!answer.restore) {
        notes.push(el("p", {className: "small text-body-secondary"}, "This kind of target has no restore command: download a backup to put it back by hand."));
    } else if (!answer.backups.some((backup) => backup.restore)) {
        notes.push(el("p", {className: "small text-body-secondary"},
            "You may not run " + answer.restore + " on this target, so there is no Restore. The Permissions tab shows who may."));
    }
    box.replaceChildren(...notes, el("div", {className: "table-responsive"}, table));
}

// Each time the tab is shown: a backup that a job took meanwhile shows
if (box) onTab((tab) => { if (tab === "backups") show(); });
