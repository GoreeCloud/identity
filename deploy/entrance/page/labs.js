// SPDX-License-Identifier: Apache-2.0
// GoreeCloud Labs: ideas that somebody can try before they are finished. This browser alone keeps the choices.
import { root, make, draw, row, button, announce, show } from "./parts.js";

// ideas: [{ id, name, does, risk }]. "risk" says what may go wrong and what is sent to anyone.
// Each one stays off until the person turns it on. Nothing that makes an account less safe belongs here.
export function choices(place, ideas) {
    const state = { tell: true, known: [], on: [] }, ids = ideas.map(one => one.id);
    try { Object.assign(state, JSON.parse(localStorage.getItem(place))); } catch { }
    const keep = more => { Object.assign(state, more); try { localStorage.setItem(place, JSON.stringify(state)); } catch { } };
    return {
        ideas,
        get tell() { return state.tell; },
        set tell(yes) { keep({ tell: yes }); },
        fresh: () => state.tell ? ids.filter(id => !state.known.includes(id)).length : 0,
        looked: () => keep({ known: ids }),
        on: id => ids.includes(id) && state.on.includes(id),
        turn: (id, yes) => keep({ on: [...state.on.filter(one => one !== id && ids.includes(one)), ...(yes ? [id] : [])] }),
        allOff: () => keep({ on: [] }),
    };
}

const NUMBER = ["None", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine"];
// What the row in the settings says, and whether it has a dot.
export const about = labs => {
    const all = labs.ideas.length, fresh = labs.fresh(), n = fresh || all;
    return [!all ? "Nothing to try right now" : `${NUMBER[n] ?? n} ${n === 1 ? "is" : "are"} ${fresh ? "new" : "there to try"}`, fresh > 0 && make("span", { class: "new", role: "img", "aria-label": "New" })];
};

function turned(name, on, turn) {
    const it = make("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(on), "aria-label": name });
    it.addEventListener("click", () => { const now = it.getAttribute("aria-checked") !== "true"; it.setAttribute("aria-checked", now); turn(now); });
    return it;
}
// "tell" makes the address for "Tell us". Without one, that button is not there.
export function open({ labs, app, brand, picture, others = "", tell }) {
    const { ideas } = labs, some = ideas.length > 0, back = `Turning one off puts everything back.${others}`;
    labs.looked();
    show("GoreeCloud Labs", [brand, picture(some), make("h1", {}, "GoreeCloud Labs"), make("p", { class: "lead" }, "Try it before it is finished.", some && make("span", { class: "thin" }, " " + back))],
        !some && [make("h2", {}, "Nothing to try right now"), make("p", { class: "soft" }, `New ideas for ${app} come here first, before they are finished. Each one stays off until you turn it on.`),
            make("ul", {}, row("Tell me about new ones", "A dot in Settings, never an alert", turned("Tell me about new ones", labs.tell, yes => { labs.tell = yes; })))],
        some && [make("p", { class: "soft wider" }, back), make("ul", {}, ideas.map(one => make("li", { class: "idea" }, make("div", {}, make("strong", {}, one.name), one.does), turned(one.name, labs.on(one.id), yes => labs.turn(one.id, yes)),
            make("span", { class: "soft" }, one.risk), tell && make("div", {}, make("a", { href: tell(one.name), "aria-label": `Tell us about ${one.name}` }, "Tell us"))))),
            button("Turn all of them off", () => { labs.allOff(); for (const it of root.querySelectorAll(".idea .switch")) it.setAttribute("aria-checked", "false"); announce("All of them are off."); }, "quiet")]);
    root.className = some ? "labs some" : "labs";
}

const line = (d, kind, more = {}) => draw("path", { d, class: kind, ...more });
// The print has room for a new line. With ideas to try, a part of that line is there.
export const print = some => draw("svg", { viewBox: "1 -3 126 114", class: "print lab", "aria-hidden": "true" },
    draw("clipPath", { id: "lab-gap" }, line("M-20-20H148V68H-20zM-20 74H148V148H-20z")), line("M9 90V60A55 55 0 0 1 119 60V100", "dots"),
    ...(some ? [line("M9 95V60A55 55 0 0 1 100 18", "halo"), draw("g", { "clip-path": "url(#lab-gap)" }, line("M9 90V60A55 55 0 0 1 91.5 12.37", "line")), draw("circle", { cx: 91.5, cy: 12.37, r: 15, class: "glow" }), draw("circle", { cx: 91.5, cy: 12.37, r: 7, class: "spark" })] : []),
    draw("g", { "clip-path": "url(#lab-gap)" }, line("M24.5 84V60A39.5 39.5 0 0 1 103.5 60V92", "line"), line("M40 104V60A24 24 0 0 1 88 60V98", "line"), line("M64 106V60", "line")));
