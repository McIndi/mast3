// The Fleets page: the server draws the fleet (and draws its parts again
// each minute, <mast-refresh>); this script goes to the fleet chosen at the
// top and draws the sparklines of the members.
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
    if (updated) updated.textContent = "Updated " + new Date().toLocaleTimeString();
});
draw();
