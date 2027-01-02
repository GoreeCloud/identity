// SPDX-License-Identifier: Apache-2.0
// The admin app. This page holds no key and no token: the server behind it checks each
// step again. The drawings are on the canvas "Identity: Admin".
import { root, make, draw, print, arrow, named, row, button, section, lead, date, ago, show, announce, guide, tip, reaching, pieces, ahead, day, dayWord } from "/parts.js";
import { coming, closing, room } from "/doorway.js";
import * as labs from "/labs.js";

// What an administrator can try in this version, see labs.js. An idea that changes something for other
// people also needs a choice on the server: whether it is offered to them.
const tries = labs.choices("identity-admin-labs", []);
let all = null, notice = "", handed = null, asked = 0, filled = null, added = "";
const go = to => { if (location.hash === "#" + to || !to && !location.hash) route(); else location.hash = to; };
const ALL = [1, 1, 1, 1, 1], NONE = [0, 0, 0, 0, 0];

// --- Talking to the server ----------------------------------------------------

async function ask(action, given) {
    const answer = await fetch("/api/" + action, { method: given ? "POST" : "GET", cache: "no-store", redirect: "error", credentials: "same-origin", signal: AbortSignal.timeout(60000),
        headers: given ? { "Content-Type": "application/json" } : {}, body: given && JSON.stringify(given) }).catch(() => null);
    const got = await answer?.json().catch(() => null);
    if (answer?.ok) return got;
    throw Error(got?.error ?? "unavailable");
}
// Signs in again and comes back to the same place.
const signIn = again => location.assign("/sign-in?" + new URLSearchParams({ to: location.hash.slice(1), ...(again ? { again: "1" } : {}) }));

const SAID = {
    taken: "This username or email address is taken.", yourself: "This is your own account. Look after it in My account.", "last-way-in": "This is the last way in. Start the account over instead.",
    "not-found": "This has changed in the meantime.", request: "Please check what you typed.", record: "Nothing was changed, because the record of changes cannot be written.",
    half: "Only a part of this worked. Look at the account, and do it again.",
};
async function attempt(event, work) {
    const pressed = event.currentTarget ?? event.submitter;
    pressed.disabled = true;
    try { await work(); } catch (error) {
        if (error.message === "sign-in") return signIn();
        // The server first wants to see the passkey again.
        if (error.message === "sign-in-again") return signIn(true);
        const text = SAID[error.message];
        if (!text) return unavailable(error);
        pressed.disabled = false;
        const place = root.querySelector(".problem");
        if (place) place.textContent = text; else { notice = text; await load(); }
        announce(text);
    }
}

// --- Words --------------------------------------------------------------------

const clock = new Intl.DateTimeFormat("en", { hour: "numeric", minute: "2-digit" }), weekday = new Intl.DateTimeFormat("en", { weekday: "long" });
const midnight = at => new Date(at).setHours(0, 0, 0, 0);
function when(at) {
    const days = Math.round((midnight(Date.now()) - midnight(at)) / 86400000);
    const day = days === 0 ? "Today" : days === 1 ? "Yesterday" : days === -1 ? "Tomorrow" : date(at);
    return `${day}, ${clock.format(at)}`;
}
const lower = text => text[0].toLowerCase() + text.slice(1), upper = text => text[0].toUpperCase() + text.slice(1);
const until = at => `${weekday.format(at)}, ${date(at)} at ${clock.format(at)}`;
const list = words => new Intl.ListFormat("en").format(words);
const some = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;
const HOW = { "webauthn-passwordless": "A passkey", "recovery-authn-codes": "Password and a recovery code", password: "Password", "just-before": "A complete sign-in just before" };
const WHERE = { "identity-account": "My account", "identity-android": "the Identity app", "identity-page": "Identity's own page" };

const who = c => all.people.find(p => p.id === c.person)?.first ?? c.name;
function title(c) {
    const name = c.name.split(" ")[0];
    switch (c.kind) {
        case "created": return `${c.name}'s account was created`;
        case "name": return `${name} has a new name`;
        case "username": return `${name} has a new username`;
        case "email": return `${name} has a new email address`;
        case "password": return `${name} has a new password`;
        case "passkey-added": return `${name} has a new passkey`;
        case "passkey-removed": return `${name}'s passkey was removed`;
        case "codes": return `${name} has new recovery codes`;
        case "until": return c.until ? `${name} may use ${c.about} until ${date(c.until)}` : `${name} may use ${c.about} without an end`;
        case "app": return c.how === "time" ? `${name}'s time with ${c.about} is over` : c.by === "person" && !c.after ? `${name} gave up ${c.about}` : c.after ? `${name} may use ${c.about}` : `${name} may not use ${c.about} any more`;
        case "started-over": return `${name}'s account was started over`;
        case "protected": return `${name}'s account was protected`;
        case "signed-out": return `${name} was signed out everywhere`;
        case "unpaused": return `${name}'s pause was ended`;
        case "deleted": return `${c.name}'s account was deleted`;
    }
    return `${name}'s account changed`;
}
const strange = c => c.mine === "no" ? `${who(c)} says that this was somebody else` : c.by === "unknown" ? "Identity did not record who did this" : c.newDevice ? `From a device that is new for ${who(c)}` : c.newAddress ? `From a network address that is new for ${who(c)}` : "";
const change = c => make("li", {}, make("a", { href: "#change=" + c.id }, !c.seen && make("span", { class: "new", role: "img", "aria-label": "New" }),
    make("div", {}, make("strong", {}, title(c)),
        make("span", { class: "soft" }, when(c.at), c.about && c.kind.startsWith("passkey") ? `: ${c.about}` : "", c.how === "time" ? ", as you had set it" : { admin: ", in this app", server: ", with a command on the server" }[c.by] ?? "", c.before && c.after && c.kind !== "app" ? `. ${c.before} is now ${c.after}` : ""),
        !c.seen && strange(c) && make("span", { class: "odd" }, strange(c))), arrow()));

// --- What needs the administrator ---------------------------------------------

const fresh = () => all.changes.filter(c => !c.seen);
function needs(p) {
    if (p.closed) return ["This account is closed", "is closed"];
    if (p.paused) return ["Paused for a few minutes after wrong passwords", "is paused"];
    if (p.ended) return ["The first password has ended", "needs a new first password"];
    if (p.setup) return null;
    if (!p.passkeys.length) return ["No passkey", "has no passkey"];
    if (p.codes <= 3) return [p.codes ? `Only ${some(p.codes, "recovery code")} left` : "No recovery codes left", "is running out of recovery codes"];
    return null;
}
const state = p => needs(p)?.[0] ?? (p.setup ? `Not finished setting up.${p.ends ? ` The first password ends on ${weekday.format(p.ends)}, ${clock.format(p.ends)}` : ""}` : `${some(p.passkeys.length, "passkey")}, ${some(p.codes, "code")} left`);
const lines = p => p.setup && !p.passkeys.length ? null : [p.password > 0 && !p.setup, p.passkeys.length > 0, p.passkeys.length > 0, p.codes > 0, p.codes > 3];
const small = p => { const mark = print(lines(p) ?? NONE); mark.setAttribute("class", lines(p) ? "print small" : "print small off"); return mark; };
const dim = n => ALL.map((_, i) => i < 5 - Math.min(n, 5));
const NUMBER = ["Nothing", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine"];
const counted = (n, one, many) => `${NUMBER[n] ?? n} ${n === 1 ? one : many}`;

// --- Frames -------------------------------------------------------------------

const PAGES = [["", "People"], ["changes", "Changes"], ["apps", "Apps"], ["health", "Health"], ["settings", "Settings"]];
function frame(at, lit, heading, words, ...body) {
    const count = fresh().length, name = PAGES.find(p => p[0] === at)[1];
    show(name, [named("Identity Admin"), make("div", { class: "sum" }, print(lit), make("div", {}, make("h1", {}, heading), words && lead(words))),
        make("nav", { "aria-label": "Pages" }, PAGES.map(([to, text]) => make("a", { href: "#" + to, "aria-current": to === at && "page" }, text, to === "changes" && count > 0 && to !== at && make("span", { class: "count" }, ` ${count} new`)))),
        make("p", { class: "private" }, "Opens only on your private network")],
        make("p", { class: "notice" }, notice), body);
    root.className = "frame at-" + (at || "people");
    if (notice) announce(notice);
    notice = "";
}
// One thing to look at or to do.
function sheet(name, back, lit, heading, words, ...body) {
    show(name, [named("Identity Admin", back && make("a", { href: "#" + back[0], class: "done" }, back[1])), lit && make("div", { class: "sum" }, lit instanceof Element ? lit : print(lit))], make("h1", {}, heading), words.map(lead), make("p", { class: "problem", role: "alert" }), body);
    root.className = "sheet";
    if (lit === NONE) root.querySelector(".print").classList.add("off");
}
const pressable = (text, press, kind) => button(text, event => attempt(event, press), kind);
const lined = (...items) => make("ul", {}, items);

// --- Pages --------------------------------------------------------------------

function people() {
    const open = all.people.map(p => [p, needs(p)]).filter(([, n]) => n), odd = fresh().filter(strange), count = open.length + odd.length;
    const words = [...open.map(([p, n]) => `${p.first} ${n[1]}.`), odd.length === 1 ? `${who(odd[0])}'s account changed in an unusual way.` : odd.length ? `${some(odd.length, "unusual change")}.` : ""].filter(Boolean).slice(0, 3).join(" ");
    const lately = [...open.filter(([p]) => p.paused).map(([p]) => row(`${p.first}: ${some(p.tries, "wrong password")}`, when(p.triedAt), pressable("End the pause", async () => { await ask("unpause", { id: p.id }); notice = `${p.first} can try again now.`; await load(); }))), ...fresh().sort((x, y) => !!strange(y) - !!strange(x)).slice(0, 4).map(change)];
    const shown = all.people.find(p => p.setup) ?? all.people.at(-1);
    const soon = endings();
    frame("", dim(count), count ? counted(count, "thing to look at", "things to look at") : "All is well", count ? words : "Nothing needs you.",
        soon.length > 0 && section("Ends soon", lined(soon.map(endsSoon))),
        make("section", {}, make("div", { class: "head" }, make("h2", {}, "People"), make("a", { href: "#add", class: "main fit" }, "Add a person")),
            lined(all.people.map(p => make("li", {}, make("a", { href: "#person=" + p.id }, marked(p === shown && "people", small(p)), make("div", {}, make("strong", {}, p.name, p.you && make("span", { class: "you" }, " (you)")), make("span", { class: needs(p) ? "odd" : "soft" }, state(p))),
                make("span", { class: "soft wide" }, list(uses(p))), arrow())))), make("a", { href: "#add", class: "main narrow" }, "Add a person")),
        lately.length > 0 && section("Lately", lined(lately)));
    showTip("people");
}
const uses = p => all.apps.filter(a => p.apps[a.name]).map(a => a.title);

function changes() {
    const now = fresh(), seen = all.changes.filter(c => c.seen).slice(0, 60);
    const kept = make("p", { class: "soft note" }, "Nobody can change or remove an entry. Kept for one year, the network address for 30 days.");
    frame("changes", dim(now.length), now.length ? counted(now.length, "new change", "new changes") : "Nothing new", now.length ? (now.some(strange) ? "Something about them is unusual." : "Have a look at them.") : "You have looked at every change. The next one waits here for you.",
        now.length > 0 && section("New", lined(now.map(change))), seen.length > 0 && section("You have looked at these", lined(seen.map(change))), kept);
    const first = root.querySelector(".body li a");
    if (first) marked("changes", first, 22);
    showTip("changes");
}

function oneChange(id) {
    const c = all.changes.find(one => one.id === id);
    if (!c) return missing();
    const odd = strange(c), name = who(c), fact = (what, value, about) => value && make("div", {}, make("dt", {}, what), make("dd", {}, value, about && make("span", { class: "odd" }, about)));
    const did = c.by === "admin" ? `${all.people.find(p => p.id === c.admin)?.name ?? "An administrator"}, in this app` : c.by === "person" ? `${name}${WHERE[c.where] ? `, in ${WHERE[c.where]}` : ""}` : c.how === "time" ? "Identity itself, at the time that was set" : c.by === "server" ? "A command on the server" : "Not known";
    const waits = !c.seen && c.by !== "admin", there = all.people.find(p => p.id === c.person);
    sheet(title(c), ["changes", "Changes"], null, title(c), [odd ? `${odd}. If you did not expect this, ask ${name} in person, or on a call that you start.` : c.by === "admin" ? "You or another administrator did this." : c.how === "time" ? "An administrator had set this end. Nothing that was made in the app is deleted." : c.by === "server" ? "Somebody with access to the server itself did this." : `If you did not expect this, ask ${name} in person, or on a call that you start.`],
        make("dl", {}, fact(c.kind === "app" ? "Before" : "Before", c.kind === "app" ? AS[c.before ?? ""] : c.before), fact("Now", c.kind === "app" ? AS[c.after ?? ""] : c.after), c.kind === "until" && [fact("Before", endOf(c.untilBefore)), fact("Now", endOf(c.until))], fact("Passkey", c.kind.startsWith("passkey") && (c.about || "Without a name")), fact("When", `${when(c.at)}${midnight(c.at) >= midnight(Date.now()) - 86400000 ? ` (${date(c.at)})` : ""}`),
            fact("Who and where", did), c.by === "person" && fact("Device", c.device || "Not known", c.newDevice && `New for ${name}`), c.by === "person" && fact("Network address", c.address || "No longer kept", c.newAddress && `New for ${name}`),
            c.by === "person" && fact(`How ${name} proved it`, HOW[c.how] ?? "Not known"), c.told > 0 && fact(`What ${name} says`, `${c.mine === "no" ? "It was somebody else" : "It was me"}, ${lower(when(c.told))}`), c.seen > 0 && c.by !== "admin" && fact("You looked at it", when(c.seen))),
        waits && pressable("I know about this", async () => { await ask("known", { change: c.id }); all = null; await load("changes"); }, "main"),
        c.by !== "admin" && c.how !== "time" && c.answer !== "protected" && there && !there.you && make("a", { href: "#protect=" + c.id, class: "quiet" }, `This was not ${name}`),
        there?.you && waits && make("p", { class: "soft note" }, "Was this not you? Then open My account, change your password and sign out everywhere else."));
}
const endOf = at => at ? `Until ${until(at)}` : "No end date";
const AS = { "": "No", user: "Yes", admin: "Yes, and administers it" };

function protect(id) {
    const c = all.changes.find(one => one.id === id);
    if (!c) return missing();
    const name = who(c), back = { email: ["The old email address comes back", c.before], name: ["The old name comes back", c.before], username: ["The old username comes back", c.before] }[c.kind];
    sheet("Protect the account", ["change=" + id, "Cancel"], NONE, `Protect ${name}'s account`, ["This stops whoever is in there, at once:"],
        lined(row("Every device is signed out", "In every app"), row("Every way in stops working", "Passkeys, password and codes"), back?.[1] && row(...back)),
        make("p", { class: "soft note" }, `Files stay. Then you get a new first password to give to ${name} yourself.`),
        pressable("Protect the account", async () => { handed = { ...await ask("protect", { change: id, sure: true }), picture: closing, is: "protected" }; handOver(); }, "main"));
}

async function person(id) {
    const p = all.people.find(one => one.id === id);
    if (!p) return missing();
    const need = needs(p), first = p.first, say = need ? { paused: `Somebody typed ${some(p.tries, "wrong password")}. ${first} can still sign in with a passkey, and the pause ends by itself.`, ended: `${first} never used the first password. Start over to make a new one.` }[p.paused ? "paused" : p.ended ? "ended" : ""]
        ?? (p.setup ? "" : `${first} can get in, but ${need[1]}. Ask ${first} to ${p.passkeys.length ? "make new ones" : "add one"} in My account.`) : p.setup ? `${first} has not finished setting up.${p.ends ? ` The first password ends on ${until(p.ends)}.` : ""}` : "Nothing is missing.";
    const places = make("ul", {}, make("li", {}, make("div", { class: "soft" }, "Looking")));
    sheet(p.name, ["", "People"], lines(p) ?? NONE, p.name, [say],
        section(`Apps ${first} may use`, lined(all.apps.map(a => a.roles ? choice(p, a) : separate(a) ? row(a.title, "Keeps its own list of people") : row(a.title, "Everyone may", make("span", { class: "now" }, "Yes"))))),
        section(`How ${first} signs in`, lined(p.passkeys.map(k => row(k.name || "Passkey", `Passkey, added ${date(k.added)}`, !p.you && pressable("Lost it", async () => { await ask("lost", { id, passkey: k.id }); notice = `${k.name || "The passkey"} no longer works. ${first} is signed out everywhere.`; await load(""); }))),
            row("Password", p.password ? `${p.setup ? "Made" : "Changed"} ${date(p.password)}` : "None"), row("Recovery codes", [`${p.codes} of ${all.allCodes} left`, draw("svg", { viewBox: `0 0 ${all.allCodes * 8 - 3} 10`, class: "codes", "aria-hidden": "true" },
                ...Array.from({ length: all.allCodes }, (_, n) => draw("rect", { x: n * 8, width: 5, height: 10, rx: 2.5, class: n < p.codes ? "ink" : "dim" })))]), row("Username", p.username), row("Email address", p.email || "None"))),
        section(`Where ${first} is signed in`, places, pressable("Sign out everywhere", async () => { await ask("sign-out", { id }); if (p.you) return signIn(); notice = `${first} is signed out everywhere.`; await load(""); }, "link")),
        p.paused && pressable("End the pause", async () => { await ask("unpause", { id }); notice = `${first} can try again now.`; await load(""); }, "quiet"),
        p.you ? make("p", { class: "soft note" }, "This is your own account. Passkeys, codes and the password are in ", make("a", { href: `https://${all.identity}/account/` }, "My account"), ".")
            : section("When nothing else helps", lined(make("li", {}, make("a", { href: "#over=" + id }, make("div", {}, make("strong", {}, "Start over"), make("span", { class: "soft" }, `${first} lost everything and needs a new first password`)), arrow())))));
    try {
        const { sessions } = await ask("person?id=" + encodeURIComponent(id));
        places.replaceChildren(...(sessions.length ? sessions.map(s => row(s.device || (s.apps.length ? list(s.apps) : "A browser"), `${s.device && s.apps.length ? list(s.apps) + ". " : ""}${ago(s.used / 1000)}`)) : [make("li", {}, make("div", { class: "soft" }, "Nowhere"))]));
    } catch (error) {
        if (error.message === "sign-in") return signIn();
        places.replaceChildren(make("li", {}, make("div", { class: "soft" }, "This cannot be shown right now.")));
    }
}

const separate = a => ["search-web", "dav-admin", "dav-connect-android", "mesh-claude", "aimesh-android"].includes(a.client);

function choice(p, a, picked) {
    const name = `${a.name}-${p?.id ?? "new"}`, now = (p ? p.apps : picked)[a.name] ?? "";
    const box = make("fieldset", { class: a.roles.admin ? "choice" : "choice two" }, make("legend", { class: "said" }, a.title), [["", "No"], ["user", "Yes"], ["admin", "Admin"]].filter(([as]) => !as || a.roles[as]).map(([as, text]) => {
        const input = make("input", { type: "radio", name, value: as });
        input.checked = as === now;
        input.addEventListener("change", async event => {
            if (!p) return void (picked[a.name] = as);
            box.disabled = true;
            await attempt({ currentTarget: box }, async () => { await ask("app", { id: p.id, app: a.name, as }); p.apps[a.name] = as; delete p.until?.[a.name]; announce(`${a.title}: ${text}`); ending(); });
            box.disabled = false;
            if ((p.apps[a.name] ?? "") !== as) for (const other of box.querySelectorAll("input")) other.checked = other.value === (p.apps[a.name] ?? "");
            else event.target.focus();
        });
        return make("label", {}, input, text);
    }));
    const line = make("li", {}, make("img", { src: `/icons/${a.name}.svg`, alt: "", width: 36, height: 36 }), make("div", {}, make("strong", {}, a.title)), box), place = make("div", { class: "ending" });
    line.append(place);
    // Somebody who administers an app has it without an end.
    function ending() {
        const as = p?.apps[a.name], end = p?.until?.[a.name]?.end;
        place.replaceChildren(...!as ? [] : [make("span", { class: end ? "ends" : "soft" }, end ? `Until ${until(end)}` : "No end date"), as === "user" ? make("a", { href: `#until=${p.id}_${a.name}`, "aria-label": `${end ? "Change" : "Set"} the end for ${a.title}` }, end ? "Change" : "Set an end") : ""]);
    }
    ending();
    return line;
}

// --- Until when ---------------------------------------------------------------

const WEEK = 7 * 86400000;
// What the field for a day and a time shows, in this browser's own time.
const typed = at => { const local = new Date(at - new Date(at).getTimezoneOffset() * 60000); return local.toISOString().slice(0, 16); };
function howLong(where) {
    const [id, name] = (where ?? "").split("_"), p = all.people.find(one => one.id === id), a = all.apps.find(one => one.name === name);
    if (!p || !a || p.apps[name] !== "user") return missing();
    const has = p.until?.[name], now = Date.now(), tonight = new Date(now).setHours(24, 0, 0, 0), month = new Date(now).setDate(new Date(now).getDate() + 30);
    const ways = [["", "Until I change it", "", 0, `Let ${p.first} keep ${a.title}`], ["today", "Today only", "Until midnight", tonight, `Give ${p.first} today`], ["week", "One week", `Until ${until(now + WEEK)}`, now + WEEK, `Give ${p.first} one week`],
        ["month", "30 days", `Until ${until(month)}`, month, `Give ${p.first} 30 days`], ["other", "Another day and time", "You choose it", has?.end ?? now + WEEK, "Save this end"]];
    let picked = has ? "other" : "week";
    const field = make("input", { type: "datetime-local", min: typed(now + 120000), max: typed(now + 730 * 86400000), required: "" }), other = make("label", { class: "field" }, "It ends on", field);
    field.value = typed(ways[4][3]);
    const art = make("div", {}), press = make("button", { type: "submit", class: "main" }), chosen = () => picked === "other" ? new Date(field.value).getTime() || 0 : ways.find(([way]) => way === picked)[3];
    const shown = () => {
        const end = chosen(), begin = has?.begin ?? now;
        art.replaceChildren(reaching({ title: a.title, icon: a.name }, a.learns ?? [], end > now ? pieces(begin, end) : undefined));
        press.textContent = ways.find(([way]) => way === picked)[4];
        other.hidden = field.disabled = picked !== "other";
    };
    const form = make("form", {}, make("fieldset", { class: "ways" }, make("legend", { class: "said" }, "How long"), ways.map(([way, text, about]) => {
        const input = make("input", { type: "radio", name: "way", value: way });
        input.checked = way === picked;
        input.addEventListener("change", () => { picked = way; shown(); });
        return make("label", {}, input, make("span", {}, make("strong", {}, text), about && make("span", { class: "soft" }, about)));
    })), other, make("p", { class: "lead" }, `Then Identity ends it by itself and signs ${p.first} out of ${a.title}. Nothing that ${p.first} made is deleted.`), press);
    field.addEventListener("input", shown);
    form.addEventListener("submit", event => {
        event.preventDefault();
        attempt({ currentTarget: press }, async () => {
            const end = chosen();
            if (!end && picked !== "") throw Error("request"); // Never by accident without an end.
            await ask("until", { id, app: name, until: end });
            await load("person=" + id);
            announce(end ? `${a.title} ends on ${until(end)}` : `${a.title} has no end`);
        });
    });
    shown();
    sheet("How long", ["person=" + id, "Cancel"], art, `How long may ${p.first} use ${a.title}?`, [], form);
}
// Shown in the last three days, unless the time was that short from the beginning or an administrator said to let it end.
const endings = () => all.people.flatMap(p => Object.entries(p.until ?? {}).map(([name, end]) => ({ p, a: all.apps.find(a => a.name === name), ...end })))
    .filter(({ a, begin, end, let: let_ }) => a && !let_ && end - Date.now() < 3 * 86400000 && end - begin > 3 * 86400000).sort((x, y) => x.end - y.end);
const endsSoon = ({ p, a, end }) => make("li", { class: "soon" }, make("img", { src: `/icons/${a.name}.svg`, alt: "", width: 44, height: 44 }), make("div", {}, make("strong", {}, `${p.first}, GoreeCloud ${a.title}`),
    make("span", { class: "ends" }, `Ends ${ahead(end) < 2 ? dayWord(end) : `on ${day(end)}`} at ${clock.format(end)}`),
    make("div", { class: "both" }, pressable("One more week", async () => { await ask("until", { id: p.id, app: a.name, until: end + WEEK }); notice = `${p.first} may use ${a.title} until ${until(end + WEEK)}.`; await load(); }),
        pressable("Let it end", async () => { await ask("let-end", { id: p.id, app: a.name }); notice = `${a.title} ends for ${p.first} on ${until(end)}.`; await load(); }))));

function add() {
    sheet("Add a person", ["", "Cancel"], null, "Add a person", ["Only you can do this. Nobody can sign up alone."], personForm("Create the account"));
}
// "after" is where the page goes when the first password has been handed over.
function personForm(press, after = "") {
    const picked = filled?.apps ?? {}, field = (label, name, more = {}, hint) => {
        const input = make("input", { name, required: "", autocomplete: "off", ...more });
        input.value = filled?.[name] ?? "";
        return make("label", { class: "field" }, label, input, hint && make("span", { class: "soft" }, hint));
    };
    const open = all.apps.filter(a => !a.roles && !separate(a)).map(a => a.title);
    const form = make("form", {}, make("div", { class: "pair" }, field("First name", "first", { maxlength: 60 }), field("Last name", "last", { maxlength: 60 })),
        field("Username", "username", { pattern: "[a-z][a-z0-9\\-]{2,63}", autocapitalize: "none", spellcheck: "false", title: "3 or more lowercase letters, digits or hyphens. It begins with a letter" }, "Lowercase letters and digits. It can be changed later"),
        field("Email address", "email", { type: "email", spellcheck: "false" }),
        all.apps.some(a => a.roles) && section("Apps this person may use", lined(all.apps.filter(a => a.roles).map(a => choice(null, a, picked))), open.length > 0 && make("p", { class: "soft note" }, `${list(open)} ${open.length > 1 ? "are" : "is"} for everyone with an account.`)),
        make("button", { type: "submit", class: "main" }, press));
    form.addEventListener("submit", event => {
        event.preventDefault();
        const given = Object.fromEntries([...new FormData(form)].filter(([name]) => ["first", "last", "username", "email"].includes(name)).map(([name, value]) => [name, value.trim()]));
        filled = { ...given, apps: picked };
        // A new sign-in leaves this page, so what was typed waits in this tab. It holds no secret.
        sessionStorage.setItem("identity-admin-new", JSON.stringify(filled));
        attempt({ currentTarget: form.querySelector("[type=submit]") }, async () => {
            handed = { ...await ask("add", filled), after, picture: coming };
            filled = null;
            sessionStorage.removeItem("identity-admin-new");
            handOver();
        });
    });
    return form;
}

function handOver() {
    const { first, username, password, address, ends, picture, is = "ready", seen } = handed;
    handed.seen = true; // The movement plays once.
    const text = `Open https://${address}/\nUsername: ${username}\nFirst password: ${password}\nUse it before ${until(ends)}.`;
    sheet("First password", null, picture?.(!seen) ?? NONE, `${first}'s account is ${is}`, [`Give ${first} these three things yourself, not by email. The password is shown only now.`],
        make("dl", { class: "slip" }, [["Address", address], ["Username", username], ["First password", password]].map(([what, value]) => make("div", {}, make("dt", {}, what), make("dd", { class: what === "First password" && "secret" }, value)))),
        make("div", { class: "pair" }, button("Copy all", async event => { const pressed = event.currentTarget; await navigator.clipboard.writeText(text); pressed.textContent = "Copied"; announce("Copied"); }, "quiet"), button("Print", () => window.print(), "quiet")),
        make("p", { class: "soft note" }, `It ends on ${until(ends)} if ${first} does not use it. After that, you can make a new one.`),
        button("Done", () => { const { after = "", first: name } = handed; if (after) added = name; handed = null; all = null; history.replaceState(null, "", "/" + after); load(); }, "main"));
}

function over(id) {
    const p = all.people.find(one => one.id === id);
    if (!p || p.you) return missing();
    const sure = make("input", { type: "checkbox" }), press = pressable("Start over", async () => { handed = await ask("start-over", { id, sure: true }); handOver(); }, "main");
    press.disabled = true;
    sure.addEventListener("change", () => { press.disabled = !sure.checked; });
    sheet("Start over", null, NONE, `Start ${p.first} over?`, [`${p.first}'s passkeys, password and codes stop working, and every device is signed out. Files and apps stay.`, "You get a new first password to hand over."],
        make("label", { class: "sure" }, sure, `I am talking to ${p.first} in person, or on a call that I started`), press, make("a", { href: "#person=" + id, class: "quiet" }, "Keep it as it is"));
}

function apps() {
    const wrong = all.health?.areas.apps ?? [];
    frame("apps", wrong.length ? dim(wrong.length) : ALL, all.apps.length ? counted(all.apps.length, "app", "apps") : "No apps yet", wrong.length ? "Something is not as you approved it." : !all.apps.length ? "They appear here once you connect them on the server." : "They sign people in through Identity, and all of them are as you approved them.",
        section("Apps", lined(all.apps.map(a => {
            const allowed = all.people.filter(p => p.apps[a.name]).map(p => p.first);
            return make("li", {}, make("img", { src: `/icons/${a.name}.svg`, alt: "", width: 52, height: 52 }), make("div", {}, make("strong", {}, a.title), make("span", { class: "soft" },
                `${a.host ?? "On the phone"}. ${a.roles ? allowed.length ? `Only people you choose: ${list(allowed)}` : "Nobody yet" : separate(a) ? "Only people on its own list" : "Everyone with an account"}`)),
                make("span", { class: wrong.length ? "odd" : "now" }, wrong.length ? "Look" : "In order"));
        })), wrong.map(text => make("p", { class: "warning" }, upper(text))), make("p", { class: "soft note" }, "A new app needs a review first. Then it appears here, and you decide who may use it.")),
        all.apps.length > 0 && section("What they may do", make("div", { class: "help" }, all.apps.map(a => make("details", {}, make("summary", {}, a.title), make("ul", { class: "may" }, a.may.map(what => make("li", {}, upper(what)))))))));
}

function health() {
    const h = all.health;
    if (!h) return frame("health", NONE, "Not checked yet", "The server checks itself every hour. The first result comes soon.", pressable("Check now", wants("check"), "main"));
    const old = Date.now() - h.checked > 3 * 3600000, CHECKS = [["rules", "Account rules", "As approved"], ["apps", "Apps", all.apps.length ? `${NUMBER[all.apps.length] ?? all.apps.length}, all as approved` : "None yet"], ["backup", "Backup", h.backup ? when(h.backup) : "Never"],
        ["first", "First passwords", `Unused ones end after ${all.days} days`], ["closed", "Closed to the internet", "Administration cannot be reached"]];
    const lit = CHECKS.map(([name]) => !old && !h.areas[name].length), wrong = lit.filter(one => !one).length;
    frame("health", lit, old ? "The last check is old" : wrong ? counted(wrong, "problem", "problems") : "Everything is in order", old ? `The server last checked itself ${lower(when(h.checked))}. It should do that every hour.` : "Each line of the print stands for one of the five checks. A dark line needs you.",
        section("Checks", lined(CHECKS.map(([name, text, good]) => { const bad = h.areas[name]; return row(text, bad.length ? upper(list(bad)) : good, marked(name === "closed" && "health", make("span", { class: bad.length ? "odd" : "now" }, bad.length ? "Look at this" : "In order"))); })),
            make("p", { class: "soft note" }, asked ? "Asked. The result appears here by itself." : `Checked ${lower(when(h.checked))}.`)),
        section("Identity", lined(row("Running since", when(h.since))), make("div", { class: "two" }, pressable("Back up now", wants("backup"), "link"), pressable("Check now", wants("check"), "link"))));
    showTip("health");
}
// The server does these by itself, a moment later. So look again until it has.
const wants = what => async () => {
    const here = location.hash;
    ({ asked } = await ask(what, {}));
    route();
    await answered();
    if (location.hash !== here) return void (asked = 0);
    notice = all.health?.checked > asked ? { backup: "The backup is ready.", check: "Checked just now." }[what] : "The server has not answered yet. Look again later.";
    asked = 0;
    route();
};
async function answered() {
    for (let tries = 0; tries < 60 && asked && !(all?.health?.checked > asked); tries++) {
        await new Promise(done => setTimeout(done, 3000));
        all = await ask("everything");
    }
}

const mail = (subject, body) => `mailto:${all.contact}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
const lab = () => labs.open({ labs: tries, app: "Identity Admin", others: " The rest of the family sees no difference.", picture: room, brand: named("Identity Admin", make("a", { href: "#settings", class: "done" }, "Done")),
    tell: all.contact && (name => mail(`GoreeCloud Labs: ${name}`, `How did it go?\n\n\nBrowser: ${navigator.userAgent}`)) });
function settings() {
    const me = all.people.find(p => p.you), [found, news] = labs.about(tries);
    const line = (text, about, href, outside, news) => make("li", {}, make("a", { href, target: outside ? "_blank" : undefined, rel: outside ? "noopener noreferrer" : undefined }, make("div", {}, make("strong", {}, text), make("span", { class: "soft" }, about)), news, arrow()));
    const place = make("div", {}), shown = () => place.replaceChildren(lined(row("Problem reports go to", all.contact || "Nobody", button("Change", edit)))), edit = () => {
        const input = make("input", { type: "email", name: "email", spellcheck: "false", autocomplete: "off" }), form = make("form", {}, make("label", { class: "field" }, "Problem reports go to", input, make("span", { class: "soft" }, "Leave it empty for nobody. Everyone with an account can see this address")), make("p", { class: "problem", role: "alert" }),
            make("div", { class: "pair" }, make("button", { type: "submit", class: "main" }, "Save"), button("Cancel", shown, "quiet")));
        input.value = all.contact;
        form.addEventListener("submit", event => { event.preventDefault(); attempt({ currentTarget: form.querySelector("[type=submit]") }, async () => { ({ asked } = await ask("contact", { email: input.value.trim() })); place.replaceChildren(make("p", { class: "soft" }, "The server changes this now. It takes about a minute.")); answered().catch(() => {}).then(() => { asked = 0; }); }); });
        place.replaceChildren(form);
        input.focus();
    };
    shown();
    frame("settings", ALL, "Settings", "",
        section("Profile", lined(make("li", {}, make("a", { href: `https://${all.identity}/account/` }, make("span", { class: "face", "aria-hidden": "true" }, (me.name.match(/\b\p{L}/gu) ?? ["?"]).slice(0, 2).join("")), make("div", {}, make("strong", {}, me.name), make("span", { class: "soft" }, "Opens in My account")), arrow()))), make("p", { class: "soft note" }, "One profile for every app.")),
        section("Who runs this", lined(row(me.name, "Administrator, that is you")), place, make("p", { class: "soft note" }, "Tip: a second administrator keeps the family from being locked out. Only a command on the server makes one.")),
        section("AI", make("p", { class: "soft" }, "Identity Admin has no AI feature and sends nothing to one. If that changes, you connect your own GoreeCloud AI server or OpenRouter key here. Until then it stays off.")),
        section("GoreeCloud Labs", lined(line("Try new ideas", found, "#labs", false, news))),
        section("Support", lined(all.contact && line("Report a problem", "Opens your mail app. You see everything before you send it", mail("Identity Admin: a problem", `What happened?\n\n\nWhat did you expect?\n\n\nBrowser: ${navigator.userAgent}`)),
            line("Show the tips again", "Three short tips in this app", "#tips"), line("Go through setup again", "Shows each step. Changes nothing by itself", "#setup"),
            all.contact && line("Report a security problem", "Goes only to you and stays private", mail("Identity Admin: a security problem", "What did you notice? Please leave out passwords and codes.\n\n")), line("Source code and licenses", "Opens GitHub", "https://github.com/GoreeCloud/identity", true))),
        pressable("Sign out", async () => location.assign((await ask("leave", {})).to), "quiet"),
        make("div", { class: "about" }, make("img", { src: "/icon.svg", alt: "", width: 64, height: 64 }), make("div", {}, make("strong", {}, "GoreeCloud Identity Admin"), make("span", { class: "soft" }, "One you. Every app."))));
}

// --- Setup and tips -----------------------------------------------------------

// Something that a tip can point at, and how far from its left edge at most.
const marked = (name, element, reach) => { if (name) element.dataset.tip = name; if (reach) element.dataset.reach = reach; return element; };
// The server keeps who has seen what, so that nobody is asked again on another device.
const saw = what => { if (!all.guides.includes(what)) { all.guides.push(what); ask("guide", { guide: what }).catch(() => {}); } };

const TIPS = [
    ["people", "", "Each person has a print", "It lights up while they set up their account. A dark line later on means that something is missing, and the words beside it say what."],
    ["changes", "changes", "Did you expect this?", "Open a change to see what it was before and where it came from. Then say that you know about it. Or lock the account with one press, if it was somebody else."],
    ["health", "health", "The server checks itself", "If something is wrong, a line of the print goes dark, and the row beside it says what."],
];
let tour = 0, moving = false;
function showTip(at) {
    const n = TIPS.findIndex(([name]) => name === at), target = root.querySelector(`[data-tip=${at}]`), focus = moving;
    moving = false;
    if (all.guides.includes("tips") && !tour || n !== Math.max(0, tour - 1) || !target) return;
    const end = () => { tour = 0; saw("tips"); root.querySelector(".tip").remove(); root.querySelector("h1").focus({ preventScroll: true }); };
    tip({ at: target, n: n + 1, of: TIPS.length, heading: TIPS[n][2], words: TIPS[n][3], stop: end, focus,
        next: () => { if (n + 1 === TIPS.length) return end(); tour = n + 2; moving = true; go(TIPS[n + 1][1]); } });
}
function tips() {
    tour = 1;
    moving = true;
    history.replaceState(null, "", "/");
    people();
}

const SIDE = ["M30 98V91.7A12.5 10.5 0 0 1 55 91.7V98A5 5 0 0 1 50 103H35A5 5 0 0 1 30 98z", "M73 98V91.7A12.5 10.5 0 0 1 98 91.7V98A5 5 0 0 1 93 103H78A5 5 0 0 1 73 98z"];
let doors = 0;
// The doorway of this app's icon. Its arch lights up with each step, and the people beside the administrator at the end.
function door(done) {
    const id = "door" + ++doors, arch = (kind, more = {}) => draw("path", { class: kind, d: "M23 103V62A41 41 0 0 1 105 62V103", pathLength: 3, ...more });
    return draw("svg", { viewBox: "16 13 96 98", class: "door", "aria-hidden": "true" },
        draw("defs", {}, draw("clipPath", { id: id + "a" }, draw("path", { "clip-rule": "evenodd", d: "M0 0H128V128H0zM49.5 57.5a14.5 14.5 0 1 0 29 0a14.5 14.5 0 1 0-29 0z" })),
            draw("clipPath", { id: id + "b" }, draw("path", { "clip-rule": "evenodd", d: "M0 0H128V128H0zM43.5 104V85.86a20.5 17.86 0 0 1 41 0V104z" }))),
        draw("g", { "clip-path": `url(#${id}a)` }, draw("g", { "clip-path": `url(#${id}b)`, class: done === 3 ? "lit" : "dim" }, draw("circle", { cx: 42.5, cy: 69.6, r: 7.6 }), draw("circle", { cx: 85.5, cy: 69.6, r: 7.6 }), ...SIDE.map(d => draw("path", { d })))),
        draw("circle", { class: "lit", cx: 64, cy: 57.5, r: 10.5 }), draw("path", { class: "lit", d: "M47.5 98V85.86A16.5 13.86 0 0 1 80.5 85.86V98A5 5 0 0 1 75.5 103H52.5A5 5 0 0 1 47.5 98z" }),
        arch(done === 3 ? "frame-lit" : "frame-dim"), done === 1 || done === 2 ? arch("frame-lit", { "stroke-dasharray": `${done} 9` }) : "");
}
function setup(step) {
    const me = all.people.find(p => p.you), to = (text, href, kind, press) => { const link = make("a", { href: "#" + href, class: kind }, text); if (press) link.addEventListener("click", press); return link; };
    const over = () => saw("setup"), page = (done, more) => guide({ name: "Identity Admin", step, picture: () => door(done), leave: step && to("Leave setup", "", "done", over), words: [], ...more });
    if (step === "1") {
        const input = make("input", { type: "email", name: "email", spellcheck: "false", autocomplete: "off" }), save = make("button", { type: "submit", class: "main" }, "Save and go on");
        const form = make("form", { class: "whole" }, make("label", { class: "field" }, "Your address for reports", input, make("span", { class: "soft" }, "Everyone with an account can see it. Leave it empty for nobody.")), make("div", { class: "does" }, save, to("Back", "setup", "after")));
        input.value = all.contact;
        form.addEventListener("submit", event => {
            event.preventDefault();
            const email = input.value.trim();
            if (email === all.contact) return go("setup=2");
            attempt({ currentTarget: save }, async () => {
                ({ asked } = await ask("contact", { email }));
                go("setup=2");
                answered().catch(() => {}).then(() => { asked = 0; });
            });
        });
        return page(0, { title: "Problem reports", heading: "Where do problem reports go?", words: ["My account has a button for reporting a problem. It writes an email to this address."], body: form });
    }
    if (step === "2") {
        const h = all.health, bad = h?.areas.backup ?? [], said = notice;
        notice = "";
        return page(1, { title: "Backup", heading: "If this server is lost", words: ["A backup brings every account back, with passkeys and recovery codes. Under Health you always see when the last one was made."], notice: said,
            body: [lined(row("Last backup", asked ? "The server is working on it" : h?.backup ? when(h.backup) : "Never", !asked && h?.backup && make("span", { class: bad.length ? "odd" : "now" }, bad.length ? "Look at this" : "In order")),
                row("Kept on this server", "Copy it to a second place too. Without that, it is lost together with the server.")), pressable("Back up now", wants("backup"), "quiet")],
            does: [to("Go on", "setup=3", "main"), to("Back", "setup=1", "after")] });
    }
    if (step === "3") {
        const form = personForm("Add this person", "#setup=done"), press = form.querySelector("[type=submit]");
        form.className = "whole";
        form.append(make("p", { class: "soft note" }, "Next you see the first password, once. Hand it over yourself."), make("div", { class: "does" }, press, to("Later", "setup=done", "after")));
        return page(2, { title: "The first person", heading: all.people.length > 1 ? "Who comes in next?" : "Who comes in first?", words: ["Only you can add people. Nobody can sign up alone."], body: form });
    }
    if (step === "done") {
        step = undefined;
        return page(3, { title: "Ready", leave: false, heading: `Everything is ready, ${me.first}`, words: [`${added ? `${added} can sign in now. ` : ""}From here on, every change to an account waits for you under Changes.`], does: to("Open Identity Admin", "", "main", over) });
    }
    page(0, { title: "Setup", heading: `You hold the door, ${me.first}`, words: ["Here you look after the people who sign in to your GoreeCloud, and see every change to their accounts.", "This app opens only on your private network, and only with your passkey."],
        does: [to("Begin", "setup=1", "main"), to("Skip setup", "", "after", over)] });
}

// --- Without an account -------------------------------------------------------

const outside = (name, heading, words, ...more) => sheet(name, null, NONE, heading, words, more);
const missing = () => outside("Not here", "This is not here", ["It may have changed in the meantime."], make("a", { href: "#", class: "main" }, "Go to People"));
const unavailable = () => outside("Not available", "Identity is not available", ["Nothing has changed. Check your connection, or try again in a few minutes."], button("Try again", () => location.reload(), "main"));
// A password with a code does not open this app, and each try with it uses up a code. So these pages lead to a passkey.
const HERE = navigator.userAgentData?.mobile || /iPhone|Android.*Mobile/.test(navigator.userAgent) ? "phone" : /iPad|Android/.test(navigator.userAgent) ? "tablet" : "computer";
const usePasskey = () => button("Sign in with a passkey", () => location.assign("/sign-in?again=1"), "main passkey");
function refused(lit, { picture = () => print(lit), dim = false, ...given }) {
    guide({ name: "Identity Admin", picture, ...given });
    root.classList.add("door");
    if (dim) root.querySelector(".print").classList.add("off");
}
const DOOR = {
    passkey: () => refused(NONE, { dim: true, title: "Use your passkey", heading: "Use your passkey", words: ["This app opens only with a passkey. A password and a code are not enough here."], body: [usePasskey(),
        section(`No passkey on this ${HERE}?`, lined(leads(HERE === "computer" ? "Use your phone" : "Use your other phone", "It scans a square code and lets you in here", "#other-phone"),
            leads(`Add a passkey on this ${HERE}`, "Opens Identity, then you come back", "/sign-in?add=1"))),
        make("p", { class: "soft note" }, "Your password does not open this app, and each try with it uses up a recovery code.")] }),
    "other-phone": () => refused(ALL, { picture: twoDevices, title: "Use another phone", heading: HERE === "computer" ? "Use your phone" : "Use your other phone", words: ["Keep both close, with Bluetooth on."],
        body: make("ol", {}, ["Press the button below, and choose a different phone.", `This ${HERE} shows a square code. Scan it with the ${HERE === "computer" ? "phone" : "other phone"}'s camera.`, "Use your fingerprint, face or PIN there."]
            .map((text, n) => make("li", {}, make("span", { class: "now", "aria-hidden": "true" }, n + 1), make("div", {}, text)))),
        does: [usePasskey(), make("a", { href: "#passkey", class: "after" }, "Back")] }),
    "no-passkey": () => refused([1, 0, 0, 0, 0], { title: "You need a passkey first", heading: "You need a passkey first", words: ["This app opens only with a passkey, and your account has none yet. Add one, then you come back here."],
        body: [button("Add a passkey", () => location.assign("/sign-in?add=1"), "main passkey"), make("p", { class: "soft note" }, "It may ask for your password and one more recovery code.")] }),
    "passkey-ready": () => refused([1, 1, 1, 0, 0], { title: "Your passkey is ready", heading: "Your passkey is ready", words: ["Use it once, and this app opens."], body: usePasskey() }),
};
const leads = (title, about, href) => make("li", {}, make("a", { href }, make("div", {}, make("strong", {}, title), make("span", { class: "soft" }, about)), arrow()));
// Two devices: one shows a square code, the other has the print. The code is a picture only.
function twoDevices() {
    const wide = HERE === "computer", corner = (x, y) => x < 8 && y < 8 || x > 16 && y < 8 || x < 8 && y > 16, dots = [];
    for (let y = 0; y < 25; y++) for (let x = 0; x < 25; x++) if (!corner(x, y) && (x * 7 + y * 13 + x * y * 3 + (x ^ y) * 5) % 11 < 5) dots.push(`M${x} ${y}h1v1h-1z`);
    for (const [x, y] of [[0, 0], [18, 0], [0, 18]]) dots.push(`M${x} ${y}h7v7h-7zM${x + 1} ${y + 1}v5h5v-5zM${x + 2} ${y + 2}h3v3h-3z`);
    const other = print(ALL), at = wide ? 100 : 0;
    for (const [name, value] of Object.entries({ x: 155 + at, y: 48, width: 64, height: 67 })) other.setAttribute(name, value);
    return draw("svg", { viewBox: `0 0 ${236 + at} 150`, class: "two-devices", "aria-hidden": "true" },
        draw("rect", { x: 8, y: wide ? 14 : 4, width: 82 + at, height: wide ? 112 : 142, rx: wide ? 12 : 17, class: "frame-lit" }), wide && draw("path", { d: "M62 143h74", class: "frame-lit" }) || "",
        draw("path", { d: dots.join(""), transform: wide ? "translate(74 45) scale(2)" : "translate(24 50) scale(2)", class: "lit" }),
        ...[106, 118, 130].map(x => draw("circle", { cx: x + at, cy: 75, r: 4.5, class: "dim" })), draw("rect", { x: 146 + at, y: 4, width: 82, height: 142, rx: 17, class: "frame-lit" }), other);
}
function left() {
    const why = location.hash.slice(1), again = button("Sign in again", () => location.assign("/sign-in?again=1"), "main");
    const page = DOOR[why];
    if (page) return page();
    if (why === "not-allowed") return outside("Not for this account", "This app is not for you", ["It is for the person who runs this GoreeCloud. Your own account is in My account."], again);
    if (why === "unavailable") return unavailable();
    if (why === "unfinished") return outside("Not finished", "Sign-in did not finish", ["Nothing has changed. Start again from the beginning."], button("Sign in", () => location.assign("/sign-in"), "main"));
    outside("Signed out", "You are signed out", ["See you soon."], button("Sign in", () => location.assign("/sign-in"), "main"));
}

// --- Where to -----------------------------------------------------------------

function route() {
    if (!all) return;
    if (handed) return handOver(); // The password is shown only once, so nothing takes it away by accident.
    const [at, id] = location.hash.slice(1).split("=");
    ({ "": people, changes, apps, health, settings, labs: lab, add, tips, setup: () => setup(id), change: () => oneChange(id), protect: () => protect(id), person: () => person(id), until: () => howLong(id), over: () => over(id) }[at] ?? missing)();
}
async function load(to) {
    const first = !all && !handed;
    all = await ask("everything");
    // Somebody who opens this app for the first time.
    if (first && to === undefined && !location.hash && !all.guides.includes("setup")) history.replaceState(null, "", "#setup");
    if (to !== undefined && location.hash.slice(1) !== to) location.hash = to; // Which shows it.
    else route();
}
const failed = error => error.message === "sign-in" ? signIn() : ["not-allowed", "passkey"].includes(error.message) ? location.assign("/signed-out#" + error.message) : unavailable();

addEventListener("hashchange", location.pathname === "/signed-out" ? left : route);
addEventListener("pageshow", event => { if (event.persisted) location.reload(); });
addEventListener("beforeunload", event => { if (handed) event.preventDefault(); });
// Look again now and then, but never while somebody types or holds a password.
setInterval(() => {
    const calm = ["", "changes", "apps", "health"].includes(location.hash.slice(1));
    if (document.visibilityState === "visible" && all && calm && !handed && !asked && !root.contains(document.activeElement?.closest("a, button, input"))) ask("everything").then(got => { if (JSON.stringify({ ...got, now: 0 }) !== JSON.stringify({ ...all, now: 0 })) { all = got; route(); } }, failed);
}, 60000);

try { filled = JSON.parse(sessionStorage.getItem("identity-admin-new")); } catch { }
if (location.pathname === "/signed-out") left();
else if (location.pathname !== "/") outside("Not here", "This page is not here", ["The address may be old, or a letter is missing."], button("Go to People", () => location.assign("/"), "main"));
else load().catch(failed);
