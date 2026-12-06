// The Fleets page: the server draws the fleet (and draws its parts again
// each minute, <mast-refresh>); this script goes to the fleet chosen at the
// top, draws the sparklines of the members and the charts of the fleet.
import {api, showError} from "./api.js";
import {fleetCharts} from "./fleet-chart.js";
import {sparklines} from "./sparklines.js";

const choice = document.querySelector("[data-fleet-choice]");
const updated = document.querySelector("[data-updated]");

if (choice) {
    choice.addEventListener("change", () => {
        window.location.assign("/fleets/" + encodeURIComponent(choice.value));
    });
}

function draw() {
    sparklines(document.querySelector("[data-target-rows]"));
}

document.addEventListener("mast:refreshed", () => {
    draw();
const chartBox = document.querySelector("[data-fleet-charts]");
if (chartBox) fleetCharts(chartBox);
    if (updated) updated.textContent = "Updated " + new Date().toLocaleTimeString();
});
draw();
const chartBox = document.querySelector("[data-fleet-charts]");
if (chartBox) fleetCharts(chartBox);

// Add a fleet (the drawer of the page), then open it
const newFleet = document.querySelector("[data-new-fleet]");
if (newFleet) {
    newFleet.addEventListener("submit", async (event) => {
        event.preventDefault();
        const form = newFleet.elements;
        const data = {name: form.name.value.trim(), kind: form.kind.value,
                      description: form.description.value, production: form.production.checked,
                      members: form.members.value.split(/[\s,]+/).filter(Boolean)};
        try {
            await api.post("/fleets", data);
            window.location.assign("/fleets/" + encodeURIComponent(data.name));
        } catch (error) {
            showError(document.querySelector("[data-error]"), error);
        }
    });
}
