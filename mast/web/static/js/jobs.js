// The Jobs page: the newest jobs, with filters, refreshed every few
// seconds; and the workers.
import {api, dataTable, el, onTab, pageTabs, ref, refs, showError, statusBadge, submitter, time} from "./api.js";

const rows = document.querySelector("[data-job-rows]");
const filters = document.querySelector("[data-job-filters]");
const errorBox = document.querySelector("[data-error]");
const more = document.querySelector("[data-more]");
const workersBox = document.querySelector("[data-workers]");
const hiddenBox = document.querySelector("[data-hidden-scheduled]");
const scheduleSelect = filters.querySelector("[data-schedule-filter]");
const PAGE = 50;
let limit = PAGE;

function query() {
    const form = new FormData(filters);
    const params = new URLSearchParams();
    for (const [name, value] of form.entries()) {
        if (value && name !== "schedule") params.append(name, value);
    }
    // The jobs of schedules (a status poll each minute) would fill the
    // page, so it shows by default only the jobs that people submitted.
    // Schedule names cannot start with "*".
    const schedule = form.get("schedule") || "";
    if (schedule === "") params.set("scheduled", "no");
    else if (schedule === "*scheduled") params.set("scheduled", "yes");
    else if (schedule !== "*any") params.set("schedule", schedule);
    params.set("limit", String(limit));
    return params;
}

// ?target=NAME (the Jobs link of a target) and ?fleet=NAME (of a fleet):
// exact names, shown as a chip that takes the filter off
function exactChips() {
    const box = filters.querySelector("[data-exact-filters]");
    box.replaceChildren();
    for (const [field, label] of [["target", "Target"], ["fleet", "Fleet"]]) {
        const input = filters.elements.namedItem(field);
        if (!input.value) continue;
        const clear = el("button", {type: "button", className: "btn-close btn-close-sm ms-1",
                                    "aria-label": "Show the jobs of every " + field});
        clear.addEventListener("click", () => {
            input.value = "";
            rememberFilters();
            exactChips();
            limit = PAGE;
            refresh();
        });
        box.append(el("span", {className: "badge rounded-pill text-bg-light border d-inline-flex align-items-center mast-chip"},
                      label + " ", ref(field, input.value), clear));
    }
}

async function refresh() {
    try {
        const answer = await api.get("/jobs?" + query().toString());
        rows.replaceChildren();
        if (!answer.jobs.length) {
            rows.append(el("tr", {}, el("td", {colSpan: 6, className: "text-body-secondary"}, "No jobs.")));
        }
        for (const job of answer.jobs) {
            rows.append(el("tr", {},
                el("td", {}, ref("job", job.id), job.parent_id ? el("span", {className: "badge text-bg-light ms-1"}, "child") : null),
                el("td", {}, statusBadge(job.status), job.cancel_requested && !job.finished
                    ? el("span", {className: "small ms-1"}, "cancelling") : null),
                el("td", {}, ref("command", job.command)),
                el("td", {className: "small"}, refs("target", job.targets)),
                el("td", {className: "small"}, submitter(job.submitted_by)),
                el("td", {className: "small"}, time(job.created_at))));
        }
        more.classList.toggle("d-none", answer.jobs.length < limit);
        const hidden = answer.hidden_scheduled || 0;
        hiddenBox.classList.toggle("d-none", !hidden);
        hiddenBox.querySelector("[data-hidden-count]").textContent = hidden === 1
            ? "1 job of a schedule is not shown."
            : hidden.toLocaleString() + " jobs of schedules are not shown.";
        showError(errorBox, null);
    } catch (error) {
        showError(errorBox, error);
    }
}

async function refreshWorkers() {
    try {
        const answer = await api.get("/workers");
        workersBox.replaceChildren();
        if (!answer.workers.length) {
            workersBox.append("No worker is running. The web server does the jobs itself.");
            return;
        }
        const table = dataTable(["Worker", "Host", "At a time", "Last seen"]);
        table.querySelector("tbody").append(...answer.workers.map((worker) => el("tr", {},
            el("td", {}, el("code", {}, worker.id)), el("td", {}, worker.hostname),
            el("td", {}, String(worker.concurrency)), el("td", {}, time(worker.last_seen_at)))));
        workersBox.append(table);
        workersBox.classList.remove("text-body-secondary", "small");
        pageTabs().setCount("workers", answer.workers.length);
    } catch (error) {
        workersBox.textContent = error.message;
    }
}

// The schedules, for the filter. ?schedule=NAME (the Jobs link of
// Admin -> Schedules) chooses one.
async function loadSchedules() {
    const select = scheduleSelect;
    const wanted = new URLSearchParams(window.location.search).get("schedule") || "";
    try {
        // Only a user who may list the schedules asks for their names; the
        // others keep "People and schedules" and "Every schedule"
        const found = select.hasAttribute("data-list-schedules") ? (await api.get("/schedules")).schedules : [];
        for (const schedule of found) {
            select.append(el("option", {value: schedule.name}, "Schedule " + schedule.name));
        }
    } catch (error) {
        // The filter is a help; the page works without it
    }
    if (wanted && !select.querySelector("option[value='" + CSS.escape(wanted) + "']")) {
        select.append(el("option", {value: wanted}, "Schedule " + wanted));
    }
    select.value = wanted;
}

// The filters are in the address (?status=failed&target=dp1&mine=1), so
// that a link, a reload or a bookmark shows the same jobs: they are read
// when the page loads and written each time that they change.
function restoreFilters() {
    const params = new URLSearchParams(window.location.search);
    for (const field of filters.elements) {
        if (!field.name || field.name === "schedule") continue;
        if (field.type === "checkbox") field.checked = params.get(field.name) === field.value;
        else if (params.has(field.name)) field.value = params.get(field.name);
    }
}

function rememberFilters() {
    const url = new URL(window.location.href);
    for (const field of filters.elements) {
        if (!field.name) continue;
        const value = field.type === "checkbox" ? (field.checked ? field.value : "") : field.value.trim();
        if (value) url.searchParams.set(field.name, value);
        else url.searchParams.delete(field.name);
    }
    history.replaceState(history.state, "", url);
}

restoreFilters();
exactChips();

filters.addEventListener("change", () => { limit = PAGE; rememberFilters(); refresh(); });
filters.addEventListener("submit", (event) => { event.preventDefault(); rememberFilters(); refresh(); });
more.addEventListener("click", () => { limit += PAGE; refresh(); });
hiddenBox.querySelector("[data-show-scheduled]").addEventListener("click", () => {
    scheduleSelect.value = "*any";
    rememberFilters();
    limit = PAGE;
    refresh();
});
loadSchedules().then(refresh);
refreshWorkers();
setInterval(() => { if (!document.hidden) refresh(); }, 3000);
setInterval(() => { if (!document.hidden) refreshWorkers(); }, 15000);

// Maintenance: delete what is older than [retention] keeps (mast jobs
// prune), or only count it first
const PRUNED = {
    jobs_days: "Jobs", scheduled_jobs_days: "Scheduled jobs that succeeded",
    scheduled_failed_days: "Other scheduled jobs", credential_uses_days: "Uses of credentials",
    audit_events_days: "Audit events", uploads_days: "Uploads", logs_days: "Log files",
    tmp_days: "Files in tmp", status_samples_days: "Status samples", status_hourly_days: "Hourly status",
    status_daily_days: "Daily status", crypto_snapshots_days: "Crypto inventory snapshots",
};
const pruneBox = document.querySelector("[data-prune]");
if (pruneBox) {
    const answerBox = pruneBox.querySelector("[data-prune-answer]");
    const prune = async (dryRun) => {
        if (!dryRun && !window.confirm("Delete everything that is older than the retention of jobs.conf? It cannot be undone.")) return;
        answerBox.replaceChildren(el("p", {className: "small text-body-secondary"}, dryRun ? "Counting…" : "Deleting…"));
        try {
            const answer = await api.post("/jobs/prune", {dry_run: dryRun});
            const table = dataTable(["What", dryRun ? "Would delete" : "Deleted"]);
            table.querySelector("tbody").append(...Object.entries(answer.counts).map(([rule, count]) =>
                el("tr", {}, el("td", {}, PRUNED[rule] || rule), el("td", {}, count.toLocaleString()))));
            answerBox.replaceChildren(table);
        } catch (error) {
            answerBox.replaceChildren();
            showError(errorBox, error);
        }
    };
    pruneBox.querySelector("[data-prune-count]").addEventListener("click", () => prune(true));
    pruneBox.querySelector("[data-prune-now]").addEventListener("click", () => prune(false));
}

// The filters choose jobs: shown only with the view of the jobs
const filterForm = document.querySelector("[data-job-filters]");
onTab((tab) => filterForm.classList.toggle("d-none", tab !== "jobs"));
