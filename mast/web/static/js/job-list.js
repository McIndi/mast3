// <mast-job-list query="target=dp1" limit="25"> (the job_list macro): the
// newest jobs of a filter of /api/v1/jobs (target=, fleet=, command=...),
// with jobs of schedules too, as a table with links. It loads when it is
// first shown (in a view of tabs, when that view is chosen), and again
// each half minute while it is in sight; "All of them" opens the Jobs
// page with the same filter.
import {api, dataTable, el, ref, refs, statusBadge, submitter, time} from "./api.js";

class MastJobList extends HTMLElement {
    connectedCallback() {
        if (this.ready) return;
        this.ready = true;
        this.table = dataTable(["Job", "Status", "Command", "Targets", "By", "Submitted"]);
        this.body = this.table.querySelector("tbody");
        this.body.append(el("tr", {}, el("td", {colSpan: 6, className: "text-body-secondary"}, "Loading…")));
        const query = this.getAttribute("query") || "";
        this.more = el("a", {className: "small", href: "/jobs?" + query + "&schedule=*any"}, "All of them on the Jobs page");
        this.append(this.table, this.more);
        // Load when it is in sight, not before: it may be in a view that
        // is never opened
        this.observer = new IntersectionObserver((entries) => {
            if (entries.some((entry) => entry.isIntersecting)) this.load();
        });
        this.observer.observe(this);
        this.timer = setInterval(() => { if (!document.hidden && this.offsetParent) this.load(); }, 30000);
    }

    disconnectedCallback() {
        if (this.observer) this.observer.disconnect();
        clearInterval(this.timer);
    }

    async load() {
        const params = new URLSearchParams(this.getAttribute("query") || "");
        params.set("limit", this.getAttribute("limit") || "25");
        try {
            const answer = await api.get("/jobs?" + params.toString());
            const rows = answer.jobs.map((job) => el("tr", {},
                el("td", {}, ref("job", job.id)),
                el("td", {}, statusBadge(job.status)),
                el("td", {}, ref("command", job.command)),
                el("td", {className: "small"}, refs("target", job.targets)),
                el("td", {className: "small"}, submitter(job.submitted_by)),
                el("td", {className: "small"}, time(job.created_at))));
            this.body.replaceChildren(...(rows.length ? rows
                : [el("tr", {}, el("td", {colSpan: 6, className: "text-body-secondary"}, "No jobs yet."))]));
        } catch (error) {
            this.body.replaceChildren(el("tr", {}, el("td", {colSpan: 6, className: "text-danger"}, error.message)));
        }
    }
}

if (!customElements.get("mast-job-list")) customElements.define("mast-job-list", MastJobList);
