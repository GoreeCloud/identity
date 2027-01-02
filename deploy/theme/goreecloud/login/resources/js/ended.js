// SPDX-License-Identifier: Apache-2.0
// Writes when somebody's time with an app was over, in this browser's own time zone. Without it, the page says the rest.
const place = document.getElementById("ended"), at = new Date(Number(place.dataset.at) * 1000), year = at.getFullYear() === new Date().getFullYear() ? undefined : "numeric";
if (at > 0) place.textContent = place.dataset.words.replace("@DAY@", new Intl.DateTimeFormat("en", { weekday: "long", month: "long", day: "numeric", year }).format(at)).replace("@TIME@", new Intl.DateTimeFormat("en", { hour: "numeric", minute: "2-digit" }).format(at)) + " ";
