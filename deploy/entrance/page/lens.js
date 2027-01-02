// SPDX-License-Identifier: Apache-2.0
// What an app knows about a person: the lines of the print that reach the app are what it learns.
import { root, make, draw, arrow, button, section, lead, date, show, announce, reaching, sign, pieces, day, dayWord, ahead, clock } from "./parts.js";

// The same picture as on the page for somebody who does not have an app.
const leaving = app => draw("svg", { viewBox: "15 14 104 114", class: "print", "aria-hidden": "true" }, draw("path", { class: "arch", d: "M24.5 68v-8a39.5 39.5 0 0 1 79 0v8M40 68v-8a24 24 0 0 1 48 0v8" }),
    draw("path", { class: "lit", d: "M59.5 68v-8a4.5 4.5 0 0 1 9 0v8zM20 74h9v10a4.5 4.5 0 0 1-9 0zM35.5 74h9v30a4.5 4.5 0 0 1-9 0zM59.5 74h9v32a4.5 4.5 0 0 1-9 0zM83.5 74h9v14a4.5 4.5 0 0 1-9 0z" }),
    draw("path", { class: "dim", d: "M99 74h9v14a4.5 4.5 0 0 1-9 0z" }), ...sign(app.icon, 90, 99, 27));

const WORDS = { name: "name", username: "username", email: "email address" };
const listed = app => app.learns.length ? `Learns your ${new Intl.ListFormat("en-GB").format(app.learns.map(what => WORDS[what]))}` : "Learns nothing about you";
const fact = (title, about, lit) => make("li", { class: lit === undefined ? undefined : lit ? "reaches" : "stays" }, lit !== undefined && draw("svg", { viewBox: "0 0 9 38", class: "bar", "aria-hidden": "true" },
    draw("path", lit ? { class: "lit", d: "M0 0h9v38h-9z" } : { class: "dim", d: "M0 0h9v11a4.5 4.5 0 0 1-9 0z" })), make("div", {}, make("strong", {}, title), about && make("span", { class: "soft" }, about)));
const told = notice => { if (notice) announce(notice); return make("p", { class: "notice" }, notice); };

export function apps({ me, brand, notice }) {
    show("Your apps", [brand(make("a", { href: "#", class: "done" }, "Done")), make("h1", {}, "Your apps"), lead("Each one learns only what it needs. Open one to see it, or to take it back.")],
        told(notice),
        make("ul", { class: "knows" }, me.apps.map(app => make("li", {}, make("a", { href: "#app=" + app.client }, make("img", { src: `/account/icons/${app.icon}.svg`, alt: "", width: 48, height: 48 }),
            make("div", {}, make("strong", {}, app.name), make("span", { class: "soft" }, listed(app)), app.until && make("span", { class: "ends" }, `Yours until ${day(app.until)}`)), arrow())))),
        make("p", { class: "soft note" }, "An app is missing? Ask the person who runs your GoreeCloud."));
    root.className = "lists";
}

// "given" is the entry in the record of changes that says since when somebody has the app.
export function knows({ me, app, given, brand, notice, signOut, more }) {
    if (app.until) return until({ me, app, brand, notice, more });
    const values = { name: ["Name", me.name], username: ["Username", me.username], email: ["Email address", me.email] }, name = app.title;
    const reach = Object.keys(values).filter(what => app.learns.includes(what)), rest = Object.keys(values).filter(what => !app.learns.includes(what));
    const [title, words] = reach.length ? [`What ${name} knows about you`, `The ${reach.length > 1 ? "lines that reach" : "line that reaches"} ${name} ${reach.length > 1 ? "are" : "is"} what it learns. The others stay in Identity.`]
        : app.can.length ? [`${name} learns nothing about you`, "No line reaches it. Identity only tells it that the same account came back."]
            : [`${name} does not know who you are`, "No line reaches it. It only notices that the same account came back."];
    show(name, [brand(make("a", { href: "#apps", class: "done" }, "Done")), reaching(app, app.learns), make("h1", {}, title), lead(words)],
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

// An app that somebody has until a certain moment.
function until({ me, app, brand, notice, more }) {
    const name = app.title, time = pieces(app.since, app.until), values = { name: ["Name", me.name], username: ["Username", me.username], email: ["Email address", me.email] }, words = app.learns.length ? time.words : time.short, last = ahead(app.until) < 1;
    show(name, [brand(make("a", { href: "#apps", class: "done" }, "Done")), reaching(app, app.learns, time), make("h1", {}, `${name} is yours until ${last ? clock(app.until) : dayWord(app.until)}`), lead(`It ends ${last ? "today" : `on ${date(app.until)}`} at ${clock(app.until)}, by itself. ${last ? "" : words}`.trim())],
        told(notice),
        app.learns.length > 0 && section(`${name} learns`, make("ul", {}, app.learns.map(what => fact(values[what][0], values[what][1] || "None", true)))),
        app.can.length > 0 && section(`${name} may`, make("ul", {}, app.can.map(([what, how]) => fact(what, how)))),
        section("When it ends", make("ul", {}, app.lasts ? fact(`${name} closes for you`, "A page that is open then can stay open for a few hours") : fact(`${name} signs you out on every device`), app.after && fact(app.after.replace(/\.$/, ""), `They are back if you get ${name} again`))),
        make("div", { class: "may-do" }, app.url && make("a", { href: app.url, class: "main" }, `Open ${name}`), more && make("a", { href: more, class: "quiet" }, "Ask for more time"),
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
