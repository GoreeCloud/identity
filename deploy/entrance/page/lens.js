// SPDX-License-Identifier: Apache-2.0
// What an app knows about a person: the lines of the print that reach the app are what it learns.
import { root, make, draw, arrow, button, section, lead, date, show, announce } from "./parts.js";

const ARCH = "M24.5 68v-8a39.5 39.5 0 0 1 79 0v8M40 68v-8a24 24 0 0 1 48 0v8", TIP = "M59.5 68v-8a4.5 4.5 0 0 1 9 0v8z";
// One line for each: photo, name, username, email address, password.
const LINES = [["photo", 24.5, 86], ["name", 40, 92], ["username", 64, 92], ["email", 88, 92], ["password", 103.5, 86]];
const COUNT = ["No line", "One line", "Two lines", "Three lines"];

const sign = (app, x, y, size) => [draw("image", { href: `/account/icons/${app.icon}.svg`, x, y, width: size, height: size }), draw("rect", { class: "rim", x: x + .4, y: y + .4, width: size - .8, height: size - .8, rx: size * .235 })];
const short = (x, end) => draw("path", { class: "dim", d: `M${x - 4.5} 74h9v${end - 78.5}a4.5 4.5 0 0 1-9 0z` });

function picture(app) {
    const lit = LINES.filter(([what]) => app.learns.includes(what)), aim = what => 64 + (lit.findIndex(([one]) => one === what) - (lit.length - 1) / 2) * 12.5;
    return draw("svg", { viewBox: "14 15 100 166", class: "print lens", role: "img", "aria-label": `${COUNT[lit.length]} of your print ${lit.length === 1 ? "runs" : lit.length ? "run" : "runs"} on into ${app.title}.` },
        draw("path", { class: "arch", d: ARCH }), draw("path", { class: "lit", d: TIP }),
        ...LINES.map(([what, x, end]) => app.learns.includes(what) ? draw("path", { class: "arch", d: `M${x} 74V90C${x} 116 ${aim(what)} 110 ${aim(what)} 138` }) : short(x, end)),
        ...sign(app, 41, 134, 46));
}
// The same picture as on the page for somebody who does not have an app.
const leaving = app => draw("svg", { viewBox: "15 14 104 114", class: "print", "aria-hidden": "true" }, draw("path", { class: "arch", d: ARCH }), draw("path", { class: "lit", d: TIP }),
    draw("path", { class: "lit", d: "M20 74h9v10a4.5 4.5 0 0 1-9 0zM35.5 74h9v30a4.5 4.5 0 0 1-9 0zM59.5 74h9v32a4.5 4.5 0 0 1-9 0zM83.5 74h9v14a4.5 4.5 0 0 1-9 0z" }),
    draw("path", { class: "dim", d: "M99 74h9v14a4.5 4.5 0 0 1-9 0z" }), ...sign(app, 90, 99, 27));

const WORDS = { name: "name", username: "username", email: "email address" };
const listed = app => app.learns.length ? `Learns your ${new Intl.ListFormat("en-GB").format(app.learns.map(what => WORDS[what]))}` : "Learns nothing about you";
const fact = (title, about, lit) => make("li", { class: lit === undefined ? undefined : lit ? "reaches" : "stays" }, lit !== undefined && draw("svg", { viewBox: "0 0 9 38", class: "bar", "aria-hidden": "true" },
    draw("path", lit ? { class: "lit", d: "M0 0h9v38h-9z" } : { class: "dim", d: "M0 0h9v11a4.5 4.5 0 0 1-9 0z" })), make("div", {}, make("strong", {}, title), about && make("span", { class: "soft" }, about)));
const told = notice => { if (notice) announce(notice); return make("p", { class: "notice" }, notice); };

export function apps({ me, brand, notice }) {
    show("Your apps", [brand(make("a", { href: "#", class: "done" }, "Done")), make("h1", {}, "Your apps"), lead("Each one learns only what it needs. Open one to see it, or to take it back.")],
        told(notice),
        make("ul", { class: "knows" }, me.apps.map(app => make("li", {}, make("a", { href: "#app=" + app.client }, make("img", { src: `/account/icons/${app.icon}.svg`, alt: "", width: 48, height: 48 }),
            make("div", {}, make("strong", {}, app.name), make("span", { class: "soft" }, listed(app))), arrow())))),
        make("p", { class: "soft note" }, "An app is missing? Ask the person who runs your GoreeCloud."));
    root.className = "lists";
}

// "given" is the entry in the record of changes that says since when somebody has the app.
export function knows({ me, app, given, brand, notice, signOut }) {
    const values = { name: ["Name", me.name], username: ["Username", me.username], email: ["Email address", me.email] }, name = app.title;
    const reach = Object.keys(values).filter(what => app.learns.includes(what)), rest = Object.keys(values).filter(what => !app.learns.includes(what));
    const [title, words] = reach.length ? [`What ${name} knows about you`, `The ${reach.length > 1 ? "lines that reach" : "line that reaches"} ${name} ${reach.length > 1 ? "are" : "is"} what it learns. The others stay in Identity.`]
        : app.can.length ? [`${name} learns nothing about you`, "No line reaches it. Identity only tells it that the same account came back."]
            : [`${name} does not know who you are`, "No line reaches it. It only notices that the same account came back."];
    show(name, [brand(make("a", { href: "#apps", class: "done" }, "Done")), picture(app), make("h1", {}, title), lead(words)],
        told(notice),
        reach.length > 0 && section(`${name} learns`, make("ul", {}, reach.map(what => fact(values[what][0], values[what][1] || "None", true)))),
        section(`${name} never learns`, make("ul", {}, rest.map(what => fact(values[what][0], "Stays in Identity", false)), fact("Photo", "Stays in Identity", false), fact("Password and passkeys", "No app ever gets these", false))),
        app.can.length > 0 && section(`${name} may`, make("ul", {}, app.can.map(([what, how]) => fact(what, how)))),
        app.chosen && section("Your access", make("ul", {}, fact(given ? `Given on ${date(given.at)}` : "Given to you", "By the person who runs your GoreeCloud"), fact("No end date", "It stays until somebody changes it"))),
        make("div", { class: "may-do" },
            app.url && make("a", { href: app.url, class: "main" }, `Open ${name}`),
            app.open && !app.lasts && button(`Sign out of ${name} everywhere`, signOut, "quiet"),
            app.yours && make("a", { href: "#give-up=" + app.client, class: "give" }, `Give up ${name}`)));
    root.className = "knowing";
}

export function giving({ app, brand, giveUp }) {
    const signs = app.lasts ? `It closes ${app.title} for you. A page of it that is open now can stay open for a few hours.` : `It signs you out of ${app.title} on every device.`;
    const heading = `Give up ${app.name}?`, words = [[signs, app.after].filter(Boolean).join(" "), "Only the person who runs your GoreeCloud can give it back to you."];
    show(`Give up ${app.title}`, [brand(), leaving(app)], make("h1", {}, heading), words.map(lead), button("Give it up", giveUp, "main"), make("a", { href: "#app=" + app.client, class: "quiet" }, "Keep it"));
    root.className = "short";
    announce([heading, ...words].join(" "));
}
