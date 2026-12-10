// One job: its parameters, its progress (polled with events?after=N), its
// result, its child jobs and its downloads. This is also where an
// inventory is watched while it runs.
import {api, el, pageTabs, ref, refs, showError, statusBadge, submitter, when} from "./api.js";
import {renderData} from "./datatable.js";

const root = document.querySelector("[data-job-id]");
const jobId = root.dataset.jobId;
const $ = (name) => root.querySelector("[data-" + name + "]");
let lastEvent = 0;
let me = null;
let shownResult = false;

async function events() {
    const answer = await api.get("/jobs/" + jobId + "/events?after=" + lastEvent);
    const box = $("events");
    for (const event of answer.events) {
        const line = event.kind === "say" ? event.message : "[" + event.message + "]";
        box.append(el("span", {className: event.kind === "say" ? "" : "text-body-secondary"},
                      when(event.created_at) + "  " + line + "\n"));
    }
    if (answer.events.length) box.scrollTop = box.scrollHeight;
    lastEvent = answer.last_event;
}

function summary(job) {
    const box = $("summary");
    box.replaceChildren();
    const items = [["Command", ref("command", job.command)],
                   ["Submitted", el("span", {}, when(job.created_at) + " by ", submitter(job.submitted_by))],
                   ["Runs as", submitter(job.run_as || job.submitted_by)],
                   ["Started", when(job.started_at)], ["Finished", when(job.finished_at)],
                   ["Targets", refs("target", job.targets)], ["Worker", job.worker_id || ""]];
    if (job.ref) items.push(["Ref", job.ref]);
    if (job.parent_id) items.push(["Parent", ref("job", job.parent_id)]);
    if (job.error) items.push(["Error", job.error]);
    for (const [name, value] of items) {
        box.append(el("dt", {className: "col-sm-3 col-lg-2"}, name), el("dd", {className: "col-sm-9 col-lg-10 mb-1"}, value));
    }
}

// The parameters that name a thing with a page of its own
const PARAM_KINDS = {appliances: "target", credential: "credential", fleet: "fleet", schedule: "schedule"};

function params(job) {
    const body = $("params");
    body.replaceChildren();
    for (const [name, value] of Object.entries(job.params)) {
        const text = Array.isArray(value) ? value.join("\n") : (value === null ? "" : String(value));
        // The names of things link to their pages
        const kind = PARAM_KINDS[name];
        const cell = kind && value ? (Array.isArray(value) ? refs(kind, value) : ref(kind, String(value))) : text;
        body.append(el("tr", {}, el("th", {className: "fw-normal text-body-secondary"}, name.replace(/_/g, " ")),
                        el("td", {className: "mast-cell"}, cell)));
    }
}

function children(job) {
    pageTabs().setHidden("children", !job.children.length);
    pageTabs().setCount("children", job.children.length || null);
    const list = $("children");
    list.replaceChildren();
    const done = job.children.filter((child) => child.finished).length;
    if (job.children.length) {
        const bar = el("div", {className: "progress-bar"});
        bar.style.width = Math.round(100 * done / job.children.length) + "%";
        list.append(el("li", {className: "list-group-item px-0"},
            el("div", {className: "progress", role: "progressbar", "aria-label": "Child jobs done",
                       "aria-valuenow": String(done), "aria-valuemin": "0",
                       "aria-valuemax": String(job.children.length)}, bar),
            el("div", {className: "form-text"}, done + " of " + job.children.length + " done")));
    }
    for (const child of job.children) {
        list.append(el("li", {className: "list-group-item px-0 d-flex gap-2 align-items-center"},
            statusBadge(child.status), ref("job", child.id),
            el("span", {className: "text-truncate"}, refs("target", child.targets))));
    }
}

// The backups that the job took, which MAST keeps (GET .../files): asked
// for once, when the job has finished
let keptBackups = null;

async function files(job) {
    if (job.finished && keptBackups === null) {
        try {
            keptBackups = (await api.get("/jobs/" + jobId + "/files")).backups || [];
        } catch (error) {
            keptBackups = [];
        }
    }
    const kept = keptBackups || [];
    const count = job.files.length + kept.length;
    pageTabs().setHidden("files", !count);
    pageTabs().setCount("files", count || null);
    const list = $("files");
    list.replaceChildren();
    for (const file of job.files) {
        list.append(el("li", {}, el("a", {href: "/api/v1/jobs/" + jobId + "/files/" + encodeURIComponent(file.name)}, file.name)));
    }
    for (const backup of kept) {
        list.append(backupItem(backup));
    }
}

// A backup: its file, its target, and Restore if the user may run it
function backupItem(backup) {
    const item = el("li", {className: "d-flex flex-wrap gap-2 align-items-center"},
        el("a", {href: "/api/v1/backups/" + backup.id + "/file"}, backup.name),
        el("span", {className: "text-body-secondary"}, backup.target + (backup.label ? " · " + backup.label : "")));
    if (backup.restore) {
        item.append(el("button", {type: "button", className: "btn btn-sm btn-outline-danger py-0",
                                  dataset: {runCommand: backup.restore.command, runTargets: backup.target,
                                            runValues: JSON.stringify(backup.restore.values)}}, "Restore"));
    }
    return item;
}

async function result() {
    const answer = await api.get("/jobs/" + jobId + "/result");
    const box = $("result");
    box.replaceChildren();
    if (answer.data) {
        box.append(renderData(answer.data));
    } else if (answer.html) {
        // The html of a result is made on the server, which escapes every
        // value from an appliance (mast.cli.Table.html)
        const html = el("div", {className: "mast-result"});
        html.innerHTML = answer.html;
        box.append(html);
    } else {
        box.append(el("pre", {className: "mast-pre"}, answer.text || "No result."));
    }
    $("history").href = "/api/v1/jobs/" + jobId + "/history";
    $("history").classList.remove("d-none");
    $("result-wait").classList.add("d-none");
    // A finished job opens on its result, unless a view was asked for
    if (!window.location.hash) pageTabs().choose("result");
}

function mayCancel(job) {
    if (!me || job.finished) return false;
    return me.may["cancel-any"] || (me.may["cancel-own"] && job.submitted_by === me.name);
}

async function refresh() {
    try {
        const job = await api.get("/jobs/" + jobId);
        const status = $("status");
        const badge = statusBadge(job.status);
        status.className = badge.className;
        status.dataset.icon = badge.dataset.icon;
        status.textContent = job.status;
        summary(job);
        params(job);
        children(job);
        await files(job);
        $("cancel").classList.toggle("d-none", !mayCancel(job));
        await events();
        if (job.finished && !shownResult) {
            if (job.status !== "cancelled" && job.status !== "lost") {
                try {
                    await result();
                } catch (e) {
                    $("result-wait").textContent = "This job has no result.";
                }
            } else {
                $("result-wait").textContent = "No result: the job was " + job.status + ".";
            }
            shownResult = true;
        }
        showError($("error"), null);
        return job;
    } catch (error) {
        showError($("error"), error);
        return null;
    }
}

$("cancel").addEventListener("click", async () => {
    try {
        await api.post("/jobs/" + jobId + "/cancel");
        await refresh();
    } catch (error) {
        showError($("error"), error);
    }
});

// "Edit and run again" opens the form of the command, filled in with the
// parameters of this job, in the command dialog (command-dialog.js,
// data-run-job). Only for a user who may submit, and a command that can be
// run from the web UI.
async function offerRerun(job) {
    if (!job || !me.may.submit) return;
    try {
        await api.get("/commands/" + encodeURIComponent(job.command));
    } catch (error) {
        return;
    }
    const link = $("rerun");
    link.dataset.runJob = jobId;
    link.classList.remove("d-none");
}

async function follow() {
    me = await api.get("/me");
    let job = await refresh();
    offerRerun(job);
    while (!job || !job.finished || job.children.some((child) => !child.finished)) {
        await new Promise((resolve) => setTimeout(resolve, document.hidden ? 5000 : 1000));
        job = await refresh();
    }
}
follow();
