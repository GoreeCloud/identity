// SPDX-License-Identifier: Apache-2.0
// What My account and the admin app have in common. Everything is built from text
// nodes, so nothing that a person typed can become part of the page's code.

export const root = document.querySelector("main");

export function make(tag, given = {}, ...inside) {
    const element = document.createElement(tag);
    for (const [name, value] of Object.entries(given)) {
        if (name === "press") element.addEventListener("click", value);
        else if (value !== false && value !== undefined) element.setAttribute(name, value);
    }
    element.append(...inside.flat(Infinity).filter(part => part !== null && part !== undefined && part !== false));
    return element;
}
export function draw(tag, given, ...inside) {
    const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [name, value] of Object.entries(given)) element.setAttribute(name, value);
    element.append(...inside);
    return element;
}
const STEMS = ["M20 74h9v10a4.5 4.5 0 0 1-9 0z", "M35.5 74h9v30a4.5 4.5 0 0 1-9 0z", "M59.5 74h9v32a4.5 4.5 0 0 1-9 0z", "M83.5 74h9v24a4.5 4.5 0 0 1-9 0z", "M99 74h9v18a4.5 4.5 0 0 1-9 0z"];
// The fingerprint. Its lines light up for everything that protects the account.
export const print = lit => draw("svg", { viewBox: "16 14 96 100", class: "print", "aria-hidden": "true" },
    draw("path", { class: "arch", d: "M24.5 68v-8a39.5 39.5 0 0 1 79 0v8M40 68v-8a24 24 0 0 1 48 0v8" }), draw("path", { class: "lit", d: "M59.5 68v-8a4.5 4.5 0 0 1 9 0v8z" }),
    ...STEMS.map((d, n) => draw("path", { d, class: lit[n] ? "lit" : "dim" })));
export const glyph = () => draw("svg", { viewBox: "14 14 100 100", class: "glyph", "aria-hidden": "true" },
    draw("path", { d: "M24.5 80V60A39.5 39.5 0 0 1 103.5 60V88M42 102V60A22 22 0 0 1 86 60V96M64 62V104" }));
export const arrow = () => draw("svg", { viewBox: "0 0 10 18", class: "arrow", "aria-hidden": "true" }, draw("path", { d: "M1 1l8 8-8 8" }));

export const named = (name, more) => make("div", { class: "brand" }, make("img", { src: "/icon.svg", alt: "", width: 36, height: 36 }), make("span", {}, name), more);
export const row = (title, about, action) => make("li", {}, make("div", {}, make("strong", {}, title), make("span", { class: "soft" }, about)), " ", action);
export const button = (text, press, kind = "text", label) => make("button", { type: "button", class: kind, press, "aria-label": label }, kind.includes("passkey") && glyph(), text);
export const section = (title, ...inside) => make("section", {}, make("h2", {}, title), inside);
export const lead = text => make("p", { class: "lead" }, text);

const thisYear = new Intl.DateTimeFormat("en", { month: "long", day: "numeric" }), anyYear = new Intl.DateTimeFormat("en", { month: "long", day: "numeric", year: "numeric" });
export const date = at => (new Date(at).getFullYear() === new Date().getFullYear() ? thisYear : anyYear).format(at);
export function ago(seconds) {
    const minutes = Math.round((Date.now() / 1000 - seconds) / 60), hours = Math.round(minutes / 60);
    return minutes < 2 ? "Used just now" : minutes < 60 ? `Last used ${minutes} minutes ago` : hours < 24 ? `Last used ${hours === 1 ? "an hour" : hours + " hours"} ago` : `Last used ${date(seconds * 1000)}`;
}

export function show(title, side, ...body) {
    document.title = `${title} - ${document.documentElement.dataset.product}`;
    root.replaceChildren(make("div", { class: "side" }, side), make("div", { class: "body" }, body));
    root.className = "";
    root.removeAttribute("aria-busy");
    const heading = root.querySelector("h1");
    heading.tabIndex = -1;
    heading.focus({ preventScroll: true });
    scrollTo(0, 0);
    announce(shown ? title : "");
    shown = true;
}
// One page of a setup guide. On a phone a small picture stands beside "Step 1 of 3"; on a
// computer the large one fills the side.
export function guide({ name, title, step, picture, heading, words, leave, notice, body, does }) {
    show(title, [named(name), picture()],
        step && make("div", { class: "step" }, picture(), make("span", {}, `Step ${step} of 3`), leave),
        make("h1", {}, heading), words.filter(Boolean).map(lead), make("p", { class: "notice" }, notice), body ?? [], make("p", { class: "problem", role: "alert" }), does && make("div", { class: "does" }, does));
    root.className = step ? "guide steps" : "guide";
    announce([step && `Step ${step} of 3`, notice || heading].filter(Boolean).join(". "));
}
// A tip is a part of the page. Its arch reaches up to the thing that it explains.
export function tip({ at, n, of, heading, words, next, stop, focus }) {
    const last = n === of, box = make("aside", { "aria-label": `Tip ${n} of ${of}`, tabindex: "-1" },
        draw("svg", { viewBox: "0 0 44 19", class: "reach", "aria-hidden": "true" }, draw("path", { d: "M0 19a22 19 0 0 1 44 0z" }), draw("path", { d: "M13 19a9 9 0 0 1 18 0" })),
        make("strong", {}, heading), make("p", {}, words),
        make("div", { class: "tip-does" }, button(last ? "Done" : "Next tip", next, "text on"), !last && button("No more tips", stop, "text"), make("span", {}, `${n} of ${of}`)));
    const row = at.closest("li"), place = make(row ? "li" : "div", { class: "tip" }, box);
    (row ?? at).after(place);
    const reach = () => {
        const it = at.getBoundingClientRect(), left = place.getBoundingClientRect().left;
        place.style.setProperty("--at", `${it.left - left + Math.min(it.width / 2, at.dataset.reach ?? 999)}px`);
    };
    reach();
    new ResizeObserver(reach).observe(place);
    if (focus) {
        place.scrollIntoView({ block: "center" });
        box.focus({ preventScroll: true });
    }
}

// A screen reader speaks a change in a place that was there before. The page itself is built anew each time.
let shown = false, soon;
export function announce(text) {
    const place = document.querySelector(".said");
    clearTimeout(soon);
    place.textContent = "";
    if (text) soon = setTimeout(() => { place.textContent = text; }, 300);
}
