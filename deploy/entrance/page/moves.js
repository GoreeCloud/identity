// SPDX-License-Identifier: Apache-2.0
// Identity's own movements. Each plays once and holds nothing up: the page is complete from the start.
import { make, draw } from "./parts.js";
import { initials } from "./photo.js";

const line = (d, kind) => draw("path", { d, class: kind, pathLength: "1" });
const OUTER = "M24.5 84V60A39.5 39.5 0 0 1 103.5 60V92", MIDDLE = "M40 104V60A24 24 0 0 1 88 60V98";
// The break in every line of the print, between its arch and its lower part.
const gap = () => draw("clipPath", { id: "gap" }, draw("path", { d: "M-20-20H148V68H-20zM-20 74H148V148H-20z" }));
const broken = (kind, ...inside) => draw("g", { class: kind, "clip-path": "url(#gap)" }, ...inside);
const LINES = [["M24.5 84V60", "leg a"], ["M103.5 92V60", "leg a"], ["M40 104V60", "leg b"], ["M88 98V60", "leg b"], ["M64 106V60", "leg c"],
    ["M24.5 60A39.5 39.5 0 0 1 66 20.55", "arc a"], ["M103.5 60A39.5 39.5 0 0 0 62 20.55", "arc a"], ["M40 60A24 24 0 0 1 65.5 36.05", "arc b"], ["M88 60A24 24 0 0 0 62.5 36.05", "arc b"]];

// Somebody is recognized: a line of light goes up the print, its lines light up, and they close
// into a ring around that person's picture. Then the print itself comes back and says what it always says.
export function meeting(print, name, photo) {
    const face = photo ? make("canvas", { class: "face", width: 256, height: 256 }) : make("span", { class: "face" }, initials(name));
    if (photo) face.getContext("2d").drawImage(photo, 0, 0, 256, 256);
    print.classList.add("still");
    const all = make("div", { class: "print meet", "aria-hidden": "true" }, print, make("div", { class: "moving" },
        draw("svg", { viewBox: "16 14 96 100" }, gap(),
            broken("broken rest", line(OUTER, ""), line(MIDDLE, ""), line("M64 106V60", "")),
            broken("broken", ...LINES.map(one => line(...one))),
            line("M24.54 58.2A39.5 39.5 0 0 0 66 99.45", "ring"), line("M103.46 58.2A39.5 39.5 0 0 1 62 99.45", "ring"),
            draw("path", { d: "M14 60H114", class: "beam" })), face));
    print.addEventListener("animationend", event => {
        if (event.target !== print) return;
        print.classList.remove("still");
        all.replaceWith(print);
    });
    return all;
}
// Somebody has signed out: the lines go to rest, from the outside in.
export const resting = () => draw("svg", { viewBox: "16 14 96 100", class: "print resting", "aria-hidden": "true" }, gap(),
    broken("broken rest", line(OUTER, ""), line(MIDDLE, ""), line("M64 60V106", "")), broken("broken", line(OUTER, "a"), line(MIDDLE, "b"), line("M64 60V106", "c")));
