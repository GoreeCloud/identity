// SPDX-License-Identifier: Apache-2.0
// The person's photo: how it looks inside the print, and how a new one is placed.
import { make, draw } from "./parts.js";

export const SIDE = 512; // What the server keeps.
const RINGS = ["M46.7 146.7A78 78 0 1 1 193.3 146.7", "M68.6 178.7A78 78 0 0 0 171.4 178.7", "M38.6 73A94 94 0 0 1 201.4 73", "M210.4 94.1A94 94 0 0 1 157 206.3", "M83 206.3A94 94 0 0 1 29.6 94.1",
    "M65 24.7A110 110 0 0 1 175 24.7", "M203.5 48.2A110 110 0 0 1 224.7 154.5", "M15.3 154.5A110 110 0 0 1 36.5 48.2"];
const first = word => [...word].find(letter => /[\p{L}\p{N}]/u.test(letter)) ?? "";
export function initials(name) {
    const words = name.split(/[\s.@_-]+/).filter(first);
    return (words.length > 1 ? [words[0], words.at(-1)] : words).map(first).join("").toLocaleUpperCase() || "?";
}
// The photo in the middle of a print. Without one, the initials stand in and the lines are dark.
export function portrait(name, photo) {
    const inside = photo ? make("canvas", { width: SIDE, height: SIDE }) : make("span", {}, initials(name));
    if (photo) inside.getContext("2d").drawImage(photo, 0, 0, SIDE, SIDE);
    return make("div", { class: photo ? "portrait" : "portrait none", role: "img", "aria-label": photo ? `Profile photo of ${name}` : `No photo yet. The initials ${initials(name)} stand in` },
        draw("svg", { viewBox: "0 0 240 240", "aria-hidden": "true" }, ...RINGS.map(d => draw("path", { d }))), inside);
}

const FRAME = 0.83; // How much of the shown square the round frame takes.
// Moves, sizes and turns a picture under a round frame. result() gives the square around that frame.
export function placing(picture) {
    let x = 0, y = 0, zoom = 1, turn = 0;
    const canvas = make("canvas", { width: 780, height: 780, tabindex: "0", role: "img", "aria-label": "Your photo in a round frame. Move it with the arrow keys" });
    const size = make("input", { type: "range", id: "size", min: "1", max: "4", step: "0.05", value: "1" });
    const across = () => (turn % 2 ? [picture.height, picture.width] : [picture.width, picture.height]);
    // In frame widths: 1 is as wide as the round frame. The photo always fills the frame.
    const scale = () => zoom / Math.min(picture.width, picture.height);
    const paint = (to, whole, frame) => {
        const pen = to.getContext("2d");
        pen.setTransform(1, 0, 0, 1, 0, 0);
        pen.fillStyle = "#0c1222";
        pen.fillRect(0, 0, whole, whole);
        pen.imageSmoothingQuality = "high";
        pen.translate(whole / 2 + x * frame, whole / 2 + y * frame);
        pen.rotate(turn * Math.PI / 2);
        pen.scale(scale() * frame, scale() * frame);
        pen.drawImage(picture, -picture.width / 2, -picture.height / 2);
    };
    const show = () => {
        const [wide, high] = across(), far = (length, at) => { const most = Math.max(0, (length * scale() - 1) / 2); return Math.min(most, Math.max(-most, at)); };
        x = far(wide, x); y = far(high, y);
        paint(canvas, canvas.width, canvas.width * FRAME);
    };
    const resize = to => { const old = zoom; zoom = Math.min(4, Math.max(1, to)); x *= zoom / old; y *= zoom / old; size.value = zoom; show(); };
    size.addEventListener("input", () => resize(Number(size.value)));
    const fingers = new Map(), apart = () => { const [a, b] = [...fingers.values()]; return Math.hypot(a.x - b.x, a.y - b.y); };
    canvas.addEventListener("pointerdown", event => { canvas.setPointerCapture(event.pointerId); fingers.set(event.pointerId, { x: event.clientX, y: event.clientY }); });
    canvas.addEventListener("pointermove", event => {
        const before = fingers.get(event.pointerId);
        if (!before) return;
        const was = fingers.size === 2 && apart(), frame = canvas.clientWidth * FRAME;
        if (fingers.size === 1) { x += (event.clientX - before.x) / frame; y += (event.clientY - before.y) / frame; }
        fingers.set(event.pointerId, { x: event.clientX, y: event.clientY });
        if (was) resize(zoom * apart() / was); else show();
    });
    for (const end of ["pointerup", "pointercancel"]) canvas.addEventListener(end, event => fingers.delete(event.pointerId));
    canvas.addEventListener("keydown", event => {
        const [dx, dy] = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[event.key] ?? [0, 0];
        if (!dx && !dy) return;
        event.preventDefault();
        x += dx * 0.04; y += dy * 0.04;
        show();
    });
    show();
    return {
        frame: make("div", { class: "frame" }, canvas), size,
        turn: () => { turn = (turn + 1) % 4; [x, y] = [-y, x]; show(); },
        result: () => new Promise((done, wrong) => {
            const cut = make("canvas", { width: SIDE, height: SIDE });
            paint(cut, SIDE, SIDE);
            cut.toBlob(blob => blob ? done(blob) : wrong(Error("photo")), "image/jpeg", 0.92);
        }),
    };
}
