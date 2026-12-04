// The Fleets page: the server draws the fleet (and draws its parts again
// each minute, <mast-refresh>); this script goes to the fleet chosen at the
// top, draws the sparklines of the members and the charts of the fleet.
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
