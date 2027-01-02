// SPDX-License-Identifier: Apache-2.0
// What My account shows while the account is on its way, and when it cannot be reached.
import { root, make, draw, print, named, section, lead, button, announce } from "./parts.js";

const brand = () => named("GoreeCloud Identity", []);
// The light goes up the print, as it does when somebody is recognized.
const reading = () => make("div", { class: "print reading", "aria-hidden": "true" }, print([0, 0, 0, 0, 0]), make("div", { class: "up" }, print([1, 1, 1, 1, 1])), make("span", { class: "light" }));
// Offline, the light has stopped at the break in the lines.
const halfway = () => make("div", { class: "print halfway", "aria-hidden": "true" }, print([1, 1, 1, 1, 1]), make("span", { class: "light" }));
// Every line is cut, as the lines of the print are. There is nothing here to read.
const cut = (...widths) => make("span", { class: "cut" }, widths.map(width => make("i", { class: "w" + width })));
const line = (title, about) => make("li", {}, make("div", {}, cut(...title), cut(...about)), cut(3));

// The shape of the account, before anything of it is known.
export function outlines() {
    root.replaceChildren(
        make("div", { class: "side" }, brand(), reading(), make("div", { class: "ghost", "aria-hidden": "true" }, make("div", { class: "name" }, cut(6, 4)), cut(3, 7, 2))),
        make("div", { class: "body" }, make("p", { class: "slow" }, "This takes longer than usual."),
            section("How you sign in", make("ul", { class: "ghost", "aria-hidden": "true" }, line([4, 2], [6, 1]), line([3, 1], [5, 1]), line([5, 2], [2, 3])))));
    root.className = "opening";
    root.setAttribute("aria-busy", "true");
    announce("Opening your account");
}

// A failed request says nothing about the account. What is known is only that no answer came.
export const unreached = error => error.message === "unavailable";
export const words = online => online
    ? ["Identity does not answer", "Your connection may be interrupted, or Identity is starting again."]
    : ["You are offline", "Your account opens by itself when the connection is back."];
// Pauses between the tries that the page makes by itself.
const WAITS = [3000, 10000, 30000, 60000];
let turn = 0, timer = 0, tries = 0;

// "again" has to reject if there is still no answer. The page stays as it is until there is one.
export function away(again) {
    const mine = ++turn, here = () => mine === turn && root.classList.contains("away");
    const heading = make("h1", { tabindex: "-1" }), about = lead("");
    const say = () => [heading.textContent, about.textContent] = words(navigator.onLine);
    const plan = wait => { clearTimeout(timer); timer = setTimeout(attempt, wait); };
    async function attempt() {
        if (!here()) return;
        if (document.hidden) return plan(1000);
        clearTimeout(timer);
        press.disabled = true;
        try { await again(); } catch {
            if (!here()) return;
            say();
            press.disabled = false;
            // Without a network there is nothing to try. The browser tells when it is back.
            if (navigator.onLine) plan(WAITS[Math.min(tries++, WAITS.length - 1)]);
        }
    }
    const press = button("Try again", attempt, "main");
    document.title = `Not connected - ${document.documentElement.dataset.product}`;
    root.replaceChildren(make("div", { class: "side" }, brand(), halfway()), make("div", { class: "body" }, heading, about, press));
    root.className = "short away";
    root.removeAttribute("aria-busy");
    tries = 0;
    say();
    heading.focus({ preventScroll: true });
    announce(`${heading.textContent}. ${about.textContent}`);
    addEventListener("online", function back() { if (!here()) return removeEventListener("online", back); say(); tries = 0; plan(500); });
    addEventListener("offline", function gone() { if (!here()) return removeEventListener("offline", gone); say(); });
    if (navigator.onLine) plan(WAITS[tries++]);
}
