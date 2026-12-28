// SPDX-License-Identifier: Apache-2.0
// This app's own movements, in the doorway of its icon. Each plays once and holds nothing up: the page is
// complete from the start. Every shape stands here as it ends; admin.css moves it there.
import { draw } from "/parts.js";

const figure = (head, body) => [draw("circle", head), draw("path", { d: body })];
const middle = () => figure({ cx: 64, cy: 57.5, r: 10.5 }, "M47.5 98V85.86A16.5 13.86 0 0 1 80.5 85.86V98A5 5 0 0 1 75.5 103H52.5A5 5 0 0 1 47.5 98z");
const left = () => figure({ cx: 42.5, cy: 69.6, r: 7.6 }, "M30 98V91.7A12.5 10.5 0 0 1 55 91.7V98A5 5 0 0 1 50 103H35A5 5 0 0 1 30 98z");
const right = () => figure({ cx: 85.5, cy: 69.6, r: 7.6 }, "M73 98V91.7A12.5 10.5 0 0 1 98 91.7V98A5 5 0 0 1 93 103H78A5 5 0 0 1 73 98z");
const ARCH = "M23 103V62A41 41 0 0 1 105 62V103";
const arch = () => draw("path", { class: "arch", d: ARCH, "stroke-linecap": "round" });
const light = () => draw("path", { class: "inside", d: "M27.5 107V62A36.5 36.5 0 0 1 100.5 62V107z" });
const group = (kind, ...inside) => draw("g", { class: kind }, ...inside);
const doorway = (kind, moves, ...inside) => draw("svg", { viewBox: "12 10 104 102", class: `print doorway ${kind}${moves ? " moves" : ""}`, "aria-hidden": "true" }, light(), ...inside);

// Somebody new comes in, and the others make room. At the end it is the icon.
export const coming = moves => doorway("coming", moves, group("beside l", ...left()), group("beside r", ...right()),
    group("comes", group("walks", group("halo", ...middle()), group("new", ...middle()))), arch(), draw("path", { class: "run", d: ARCH, pathLength: 1 }));
// The stranger leaves, and the doorway closes. Only the new password opens it.
export const closing = moves => doorway("closing", moves, group("goes", group("walks", ...middle())),
    group("leaves", draw("path", { class: "l", d: "M62.7 103.5V29.53A32.5 32.5 0 0 0 31.5 62V103.5z" }), draw("path", { class: "r", d: "M65.3 103.5V29.53A32.5 32.5 0 0 1 96.5 62V103.5z" })),
    draw("circle", { class: "wave", cx: 64, cy: 73, r: 10 }),
    group("lock", draw("circle", { cx: 64, cy: 73, r: 11 }), group("hole", draw("circle", { cx: 64, cy: 70.4, r: 3.4 }), draw("path", { d: "M62.6 71.5H65.4L66.5 79H61.5z" }))), arch());

// GoreeCloud Labs: a place is still open. With ideas to try, somebody is half drawn there.
export function room(some) {
    const [head, body] = middle();
    head.setAttribute("class", "dots");
    body.setAttribute("class", some ? "you" : "dots");
    return draw("svg", { viewBox: "12 10 104 102", class: "print lab room", "aria-hidden": "true" },
        draw("g", { class: "beside" }, ...left(), ...right()), draw("g", { class: "around" }, ...middle()), body, head,
        ...(some ? [7, 3.6].map((r, n) => draw("circle", { cx: 64, cy: 57.5, r, class: n ? "spark" : "glow" })) : []), draw("path", { d: ARCH, class: "line" }));
}
