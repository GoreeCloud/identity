// SPDX-License-Identifier: Apache-2.0
// "My account". Tokens stay in this page's memory.
import { root, make, draw, print, arrow, named, row, button, section, lead, date, ago, show, announce, guide, tip } from "./parts.js";
import { portrait, placing } from "./photo.js";
import { meeting, resting } from "./moves.js";
import * as labs from "./labs.js";
import * as lens from "./lens.js";

const CLIENT = "identity-account", HOME = location.origin + "/account/", KEPT = "identity-account-pending", MET = "identity-account-met";
// What somebody can try in this version, see labs.js.
const IDEAS = [];
const space = document.documentElement.dataset.space;
let tokens = null, me = null, notice = "", photo = null, chosen = null, greet = false, tries = null;

// --- Building the page --------------------------------------------------------

const brand = (...more) => named("GoreeCloud Identity", more);
// A page with only a few words and what to do next.
function short(title, lit, heading, words, ...buttons) {
    show(title, [brand(), lit ? print(lit) : resting()], make("h1", {}, heading), words.map(lead), buttons);
    root.className = "short";
    announce([heading, ...words].join(" "));
}

// --- Signing in ---------------------------------------------------------------

const plain = bytes => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const random = () => plain(crypto.getRandomValues(new Uint8Array(32)));

// Goes to Identity's own pages. "then" says where to go on afterwards.
async function leave(more = {}, then = "") {
    const verifier = random(), state = random();
    sessionStorage.setItem(KEPT, JSON.stringify({ verifier, state, then, at: Date.now() }));
    const challenge = plain(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
    location.assign(`${space}/protocol/openid-connect/auth?` + new URLSearchParams({ client_id: CLIENT, redirect_uri: HOME, response_type: "code", scope: "openid",
        state, code_challenge: challenge, code_challenge_method: "S256", ...more }));
}
async function trade(form) {
    const answer = await fetch(`${space}/protocol/openid-connect/token`, { method: "POST", credentials: "omit", cache: "no-store", redirect: "error", signal: AbortSignal.timeout(25000), body: new URLSearchParams({ client_id: CLIENT, ...form }) });
    if (answer.status >= 500 || answer.status === 429) throw Error("unavailable");
    if (!answer.ok) throw Error("sign-in");
    const got = await answer.json();
    tokens = { access: got.access_token, renew: got.refresh_token, until: Date.now() + (got.expires_in - 20) * 1000 };
}
async function ask(action, given) {
    if (!tokens) throw Error("sign-in");
    if (Date.now() > tokens.until) await trade({ grant_type: "refresh_token", refresh_token: tokens.renew });
    const headers = { Authorization: "Bearer " + tokens.access }, picture = given instanceof Blob;
    if (given) headers["Content-Type"] = picture ? "image/jpeg" : "application/json";
    const answer = await fetch(HOME + "api/" + action, { method: given ? "POST" : "GET", credentials: "omit", cache: "no-store", redirect: "error", signal: AbortSignal.timeout(25000), headers, body: picture ? given : given && JSON.stringify(given) });
    if (answer.status === 204) return null;
    if (answer.ok && answer.headers.get("Content-Type") === "image/jpeg") return answer.blob();
    const got = await answer.json().catch(() => ({}));
    if (!answer.ok) throw Error(got.error ?? "unavailable");
    return got;
}
// Something that a tip can point at, and how far from its left edge at most.
const marked = (name, element, reach) => { if (name) element.dataset.tip = name; if (reach) element.dataset.reach = reach; return element; };
function greeted() {
    greet = false;
    try { sessionStorage.setItem(MET, "1"); } catch { }
}
const signOut = () => {
    sessionStorage.removeItem(MET);
    location.assign(`${space}/protocol/openid-connect/logout?` + new URLSearchParams({ client_id: CLIENT, post_logout_redirect_uri: location.origin + "/signed-out" }));
};

// --- Pages --------------------------------------------------------------------

function failed(error) {
    if (error.message === "sign-in") return signedOut();
    short("Not available", [0, 0, 0, 0, 0], "Identity is not available", ["Nothing has changed. Check your connection, or try again in a few minutes."],
        button("Try again", () => location.reload(), "main"));
}
function signedOut() {
    tokens = me = null;
    short("Signed out", null, "You are signed out", ["Sign in again to look after your account."], button("Sign in", () => leave(), "main"));
}
async function attempt(event, work) {
    const pressed = event.currentTarget;
    pressed.disabled = true;
    try { await work(); } catch (error) { failed(error); }
}

const lines = () => { const { passkeys, password, codes } = me.ways, own = passkeys.length > 0; return [password > 0, own, own, codes > 0, codes > 3]; };
const appList = () => make("div", { class: "apps" }, me.apps.map(a => make(a.url ? "a" : "div", { href: a.url },
    make("img", { src: `/account/icons/${a.icon}.svg`, alt: "", width: 56, height: 56 }), make("span", {}, make("strong", {}, a.title), make("span", { class: "soft" }, a.about)))));

function home() {
    const { passkeys, password, codes } = me.ways, few = codes <= 3, hello = me.first || me.username, own = passkeys.length > 0;
    const lit = lines(), complete = lit.every(Boolean);
    const words = complete ? "Your print is complete. You can get in even if you lose a phone or forget your password."
        : !own ? "Add a passkey to complete your print. Until then, each sign-in uses up a recovery code."
            : "Make new recovery codes to complete your print. They let you in if you lose your devices.";
    const add = kind => marked("passkey", button(own ? "Add a passkey on this device" : "Add a passkey", () => leaveFor("webauthn-register-passwordless", "added"), kind), 40);
    const again = kind => marked("codes", button("Make new codes", () => leaveFor("CONFIGURE_RECOVERY_AUTHN_CODES", "codes"), kind));
    show("My account", [
        brand(), greet ? meeting(print(lit), me.name || me.username, photo) : print(lit), make("h1", {}, complete ? `Hello, ${hello}` : `Almost there, ${hello}`), lead(words),
        !own ? [add("main passkey"), make("p", { class: "under" }, "Uses your fingerprint, face or PIN")] : !complete && again("main"),
        make("nav", {}, make("a", { href: "#settings" }, "Settings"), button("Sign out", signOut, "plain")),
    ],
        make("p", { class: "notice" }, notice),
        section("How you sign in", make("ul", {},
            passkeys.map(k => row(k.name || "Passkey", `Passkey, added ${date(k.added)}`, button("Remove", () => { location.hash = "remove=" + k.id; }, "text", `Remove ${k.name || "passkey"}`))),
            row("Password", password ? `Changed ${date(password)}` : "None", button("Change", () => leaveFor("UPDATE_PASSWORD", "password"), "text", "Change password")),
            row("Recovery codes", [`${codes} of ${me.allCodes} left`, draw("svg", { viewBox: `0 0 ${me.allCodes * 8 - 3} 10`, class: "codes", "aria-hidden": "true" },
                ...Array.from({ length: me.allCodes }, (_, n) => draw("rect", { x: n * 8, width: 5, height: 10, rx: 2.5, class: n < codes ? "ink" : "dim" })))], own && !complete ? null : again("text")),
            !own && row("Passkey", "None yet")),
            few && make("p", { class: "warning" }, codes ? `Only ${codes} ${codes === 1 ? "code is" : "codes are"} left. Make new ones before you run out.` : "No codes are left. Make new ones."),
            own && add("main passkey fit")),
        section("Where you are signed in", make("ul", {}, me.sessions.map(s => row(s.title,
            s.here ? "This browser" + (s.apps.length ? `. ${s.apps.join(" and ")} ${s.apps.length > 1 ? "are" : "is"} open.` : "") : (s.apps.length ? s.apps.join(", ") + ". " : "") + ago(s.used),
            s.here ? marked(me.sessions.length === 1 && "session", make("span", { class: "now" }, "Now")) : marked(s === me.sessions.findLast(one => !one.here) && "session", button("Sign out", event => attempt(event, async () => { await ask("sign-out", { id: s.id }); notice = `Signed out: ${s.title}.`; await load(); }), "text", `Sign out ${s.title}`))))),
            me.sessions.some(s => !s.here) && button("Sign out everywhere else", event => attempt(event, async () => { await ask("sign-out-others", {}); notice = "Every other device is signed out."; await load(); }), "link")),
        me.apps.length > 0 && section("Your apps", appList(), make("p", { class: "knowing-link" }, make("a", { href: "#apps" }, "What they know about you"))));
    greeted();
    if (notice) announce(notice);
    notice = "";
    // The page itself says what is missing. Tips wait until nothing is.
    if (complete || tour.asked) showTip();
}

// --- Setup and tips -----------------------------------------------------------

// Which tip comes next. This browser alone keeps it, under a name that says nothing about the person.
const tour = { at: 0, asked: false, place: "" };
const keep = () => { try { localStorage.setItem(tour.place, tour.at); } catch { } };
async function remembered() {
    const name = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(space + " " + me.username)));
    tour.place = "identity-tips-" + plain(name).slice(0, 12);
    tries = labs.choices("identity-labs-" + plain(name).slice(0, 12), IDEAS);
    try { tour.at = Number(localStorage.getItem(tour.place)) || 0; } catch { }
}
const TIPS = [
    ["codes", () => "For the day you lose this device", () => "Each code works once. When only a few are left, make new ones here. The old ones stop working then."],
    ["session", () => "Something you do not know?", () => me.sessions.some(s => !s.here) ? "Sign it out here and change your password. Then tell the person who runs your GoreeCloud."
        : "Everything that is signed in shows up here. If you do not know one, sign it out and change your password."],
    ["passkey", () => "One passkey for each device", () => "Open this page on your other devices and add one there too. Then you get in even when one of them is lost."],
];
function showTip(focus = false) {
    const find = () => root.querySelector(`[data-tip=${TIPS[tour.at][0]}]`);
    while (tour.at < TIPS.length && !find()) tour.at++;
    if (tour.at >= TIPS.length) return;
    const to = at => { const row = root.querySelector(".tip"), old = row.previousElementSibling; row.remove(); tour.at = at; keep(); if (at < TIPS.length) showTip(true); if (!root.querySelector(".tip")) (old.querySelector("button") ?? root.querySelector("h1")).focus(); };
    tip({ at: find(), n: tour.at + 1, of: TIPS.length, heading: TIPS[tour.at][1](), words: TIPS[tour.at][2](), next: () => to(tour.at + 1), stop: () => to(TIPS.length), focus });
}
function tips() {
    Object.assign(tour, { at: 0, asked: true });
    history.replaceState(null, "", HOME);
    home();
    root.querySelector(".tip")?.scrollIntoView({ block: "center" });
    root.querySelector(".tip aside")?.focus({ preventScroll: true });
}

const to = (text, href, kind) => make("a", { href, class: kind }, text);
// Where a first sign-in ends. "app" is where the person was going.
function ready(app) {
    const lit = lines();
    if (!lit.every(Boolean)) return home();
    const onward = me.apps.find(a => a.icon === app && a.url);
    guide({ name: "GoreeCloud Identity", title: "Ready", picture: () => print(lit), heading: `Your print is complete, ${me.first || me.username}`,
        words: [me.apps.length ? "Your apps are ready. They let you in with your fingerprint, face or PIN." : "From now on, your fingerprint, face or PIN lets you in."], body: me.apps.length > 0 && appList(),
        does: [onward && to(`Go on to ${onward.title}`, onward.url, "main"), to("Look at my account", "#", onward ? "after" : "main")] });
    root.classList.add("lights");
    greeted(); // Here the lines have just lit up. That is enough.
}
// The same steps as at the first sign-in, with what is there now. Nothing changes by itself.
function setup(step) {
    const { passkeys, password, codes } = me.ways, all = lines(), page = more => guide({ name: "GoreeCloud Identity", ...more });
    const part = n => () => print(all.map((on, i) => on && i < n)), onTo = next => [to("Go on", "#" + next, "main")], leave = to("Leave setup", "#", "done");
    if (step === "1") return page({ title: "Your password", step, leave, picture: part(0), heading: "Your password", words: [password ? `You changed it on ${date(password)}. You will rarely need it: only with a recovery code, or to change something important.` : "You have none."],
        does: [...onTo("setup=2"), button("Change password", () => leaveFor("UPDATE_PASSWORD", "password"), "after")] });
    if (step === "2") return page({ title: "Your passkeys", step, leave, picture: part(1), heading: "Your fingerprint, face or PIN", words: [passkeys.length ? `It signs you in on ${new Intl.ListFormat("en").format(passkeys.map(k => k.name || "a device without a name"))}. It never leaves the device.` : "No device has a passkey yet."],
        does: [...onTo("setup=3"), button("Add a passkey on this device", () => leaveFor("webauthn-register-passwordless", "added"), "after")] });
    if (step === "3") return page({ title: "Your recovery codes", step, leave, picture: part(3), heading: "Your recovery codes", words: [`${codes} of ${me.allCodes} are left. If you lose your devices, one code and your password let you in. Each works once.`],
        does: [...onTo(all.every(Boolean) ? "ready" : ""), button("Make new codes", () => leaveFor("CONFIGURE_RECOVERY_AUTHN_CODES", "codes"), "after")] });
    page({ title: "Setup", picture: part(0), heading: `Welcome, ${me.first || me.username}`, words: ["This account opens every GoreeCloud app. Three short steps show what protects it.", "The person who runs your GoreeCloud sees when your account changes. Nobody can see your password."],
        does: [to("Begin", "#setup=1", "main"), to("Not now", "#settings", "after")] });
}
const leaveFor = (step, then) => leave({ kc_action: step }, then);

function remove(id) {
    const key = me.ways.passkeys.find(k => k.id === id);
    if (!key) return void (location.hash = "");
    const name = key.name || "this passkey", rest = me.ways.passkeys.filter(k => k !== key).map(k => k.name || "another passkey"), { codes } = me.ways;
    if (codes) rest.push(`${codes} recovery ${codes === 1 ? "code" : "codes"}`);
    const last = !rest.length, back = kind => button(last ? "Back to my account" : "Keep it", () => { location.hash = ""; }, kind);
    short("Remove a passkey", [1, 1, 1, 1, 0], last ? `“${name}” is your last way in` : `Remove “${name}”?`,
        last ? ["Without it, your password alone would open your account. Make recovery codes or add another passkey first."]
            : ["That device can no longer sign in. To be safe, all your other devices are signed out too.", `This browser stays signed in. You still have ${rest.join(" and ")}.`],
        !last && button("Remove it", event => attempt(event, async () => {
            try { await ask("remove-passkey", { id }); } catch (error) {
                // Identity first wants to see that it is still the same person.
                if (error.message === "sign-in-again") return leave({ prompt: "login", max_age: "0" }, "remove=" + id);
                if (error.message !== "last-way-in" && error.message !== "not-found") throw error;
                return load();
            }
            notice = `Removed: ${name}. Every other device is signed out.`;
            history.replaceState(null, "", HOME);
            await load();
        }), "main"), back(last ? "main" : "quiet"));
}

function profile() {
    const name = me.name || me.username, file = make("input", { type: "file", accept: "image/*", hidden: "" });
    file.addEventListener("change", () => open(file.files[0]));
    show("Profile", [brand(make("a", { href: "#settings", class: "done" }, "Done")), portrait(name, photo), make("h1", {}, name), make("p", { class: "lead" }, me.username),
        make("nav", {}, make("a", { href: "#" }, "My account"), button("Sign out", signOut, "plain"))],
        make("p", { class: "notice" }, notice),
        me.photos && section("Profile", make("p", { class: "soft above" }, "Your photo is kept on your own GoreeCloud. For now only you see it, here and in the Identity app."),
            make("ul", {}, row("Photo", me.photo ? `Added ${date(me.photo)}` : "None yet", make("div", { class: "both" },
                me.photo > 0 && button("Remove", event => attempt(event, async () => { await ask("remove-photo", {}); notice = "Your photo is removed."; await load(); }), "text", "Remove photo"),
                button(me.photo ? "Change" : "Add a photo", () => file.click(), "text", me.photo ? "Change photo" : undefined), file)), row("Name", me.name || "None"))),
        section(me.photos ? "Used to sign in" : "About you", make("ul", {}, !me.photos && row("Name", me.name || "None"), row("Username", me.username), row("Email address", me.email || "None")),
            make("p", { class: "soft note" }, "Is a name or address wrong? Ask the person who runs your GoreeCloud.")));
    if (notice) announce(notice);
    notice = "";
}
// The picture stays in this page until the person presses "Use this photo".
async function open(file) {
    if (!file) return;
    chosen?.close();
    chosen = null;
    try { chosen = await createImageBitmap(file, { imageOrientation: "from-image" }); } catch { }
    if (!chosen || Math.min(chosen.width, chosen.height) < 64) {
        notice = chosen ? "This picture is too small. Choose a larger one." : "This picture cannot be opened here. Choose a JPEG, PNG or WebP picture.";
        return profile();
    }
    location.hash = "photo";
}
function place() {
    if (!chosen || !me.photos) return void history.replaceState(null, "", HOME + "#profile"), profile();
    const it = placing(chosen);
    show("Place your photo", [brand(make("a", { href: "#profile", class: "done" }, "Cancel")), make("h1", {}, "Place your photo"), lead("Move it until it fits the frame.")],
        it.frame, make("div", { class: "sizes" }, make("label", { for: "size" }, "Size"), it.size, button("Turn", it.turn)),
        make("p", { class: "soft" }, "Where it was taken and other hidden details are removed before it is saved."),
        button("Use this photo", event => attempt(event, async () => {
            try { await ask("photo", await it.result()); notice = "Your new photo is saved."; } catch (error) {
                if (error.message !== "photo") throw error;
                notice = "This picture could not be saved. Choose another one.";
            }
            chosen.close();
            chosen = null;
            history.replaceState(null, "", HOME + "#profile");
            await load();
        }), "main"));
    root.className = "place";
}

// --- What an app knows ---------------------------------------------------------

const told = () => { const words = notice; notice = ""; return words; };
const myApps = () => lens.apps({ me, brand, notice: told() });
// What has just changed shows up only in a new token.
async function anew(words) {
    tokens.until = 0;
    notice = words;
    await load();
}
async function knows(client) {
    const app = me.apps.find(one => one.client === client);
    if (!app) return void history.replaceState(null, "", HOME + "#apps"), myApps();
    // The newest entry says since when. Without the record, the page says only that it was given.
    const given = !app.chosen ? null : await ask("changes").then(({ changes }) => changes.find(c => c.kind === "app" && c.about === app.title), () => null);
    if (location.hash !== "#app=" + client) return;
    lens.knows({ me, app, given: given?.after ? given : null, brand, notice: told(), more: me.contact && mail(`More time with ${app.name}`, `I would like to use ${app.name} for longer.\n\n`), signOut: event => attempt(event, async () => {
        await ask("sign-out-app", { id: client });
        await anew(`You are signed out of ${app.title} everywhere. A browser that is still signed in to Identity can open it again.`);
    }) });
}
function giveUp(client) {
    const app = me.apps.find(one => one.client === client);
    if (!app?.yours) return void history.replaceState(null, "", HOME + "#apps"), myApps();
    lens.giving({ app, brand, giveUp: event => attempt(event, async () => {
        let everywhere = false;
        try { ({ everywhere } = await ask("give-up", { id: client })); } catch (error) {
            // Identity first wants to see that it is still the same person.
            if (error.message === "sign-in-again") return leave({ prompt: "login", max_age: "0" }, "give-up=" + client);
            if (error.message === "sign-in") throw error;
            // Whether it is gone is only certain after looking again.
            tokens.until = 0;
            me = await ask("me");
            if (me.apps.some(one => one.client === client)) { notice = `${app.title} could not be given up. Nothing has changed.`; return void (location.hash = "app=" + client); }
        }
        history.replaceState(null, "", HOME + "#apps");
        await anew(`You gave up ${app.title}.` + (everywhere || app.lasts ? "" : " On some devices it can take a few minutes until it closes."));
    }) });
}

const mail = (subject, body) => `mailto:${me.contact}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
function settings() {
    const line = (title, about, href, outside, news) => make("li", {}, make("a", { href, target: outside ? "_blank" : undefined, rel: outside ? "noopener noreferrer" : undefined },
        make("div", {}, make("strong", {}, title), make("span", { class: "soft" }, about)), news, arrow()));
    const [found, news] = labs.about(tries);
    const help = (title, text) => make("details", {}, make("summary", {}, title), make("p", { class: "soft" }, text));
    show("Settings", [brand(make("a", { href: "#", class: "done" }, "Done")), print([1, 1, 1, 1, 1]), make("h1", {}, "Settings")],
        section("Profile", make("ul", {}, line(me.name || me.username, me.photos ? "Photo, name, username and email address" : "Name, username and email address", "#profile"))),
        section("AI", make("p", { class: "soft" }, "Identity has no AI feature and sends nothing to one. If that changes, you connect your own GoreeCloud AI server or OpenRouter key here. Until then it stays off.")),
        section("GoreeCloud Labs", make("ul", {}, line("Try new ideas", found, "#labs", false, news))),
        section("Help", make("div", { class: "help" },
            help("I lost my phone", "Sign in with your password and a recovery code. Then remove the phone's passkey here. No codes left? Ask the person who runs your GoreeCloud to start your account over."),
            help("I have a new phone", "Open this page on it, sign in with your password and a recovery code, and add a passkey."),
            help("I forgot my password", "Your passkey still signs you in. Ask the person who runs your GoreeCloud for a new password."))),
        section("Support", make("ul", {},
            me.contact && line("Report a problem", "Opens your mail app. You see everything before you send it", mail("GoreeCloud Identity: a problem", `What happened?\n\n\nWhat did you expect?\n\n\nBrowser: ${navigator.userAgent}`)),
            me.contact && line("Report a security problem", "Goes only to the person who runs this", mail("GoreeCloud Identity: a security problem", "What did you notice? Please leave out passwords and codes.\n\n")),
            line("Show the tips again", "Three short tips in My account", "#tips"),
            line("Go through setup again", "Shows each step. Changes nothing by itself", "#setup"),
            line("Source code and licenses", "Opens GitHub", "https://github.com/GoreeCloud/identity", true)),
            !me.contact && make("p", { class: "soft note" }, "Is something wrong? Tell the person who runs your GoreeCloud.")),
        make("div", { class: "about" }, make("img", { src: "/icon.svg", alt: "", width: 64, height: 64 }), make("div", {}, make("strong", {}, "GoreeCloud Identity"), make("span", { class: "soft" }, "One you. Every app."))));
}

const lab = () => labs.open({ labs: tries, app: "Identity", picture: labs.print, brand: brand(make("a", { href: "#settings", class: "done" }, "Done")),
    tell: me.contact && (name => mail(`GoreeCloud Labs: ${name}`, `How did it go?\n\n\nBrowser: ${navigator.userAgent}`)) });

function route() {
    if (!me) return;
    const at = location.hash.slice(1);
    if (at === "settings") settings();
    else if (at === "profile") profile();
    else if (at === "labs") lab();
    else if (at === "photo") place();
    else if (at === "apps") myApps();
    else if (at.startsWith("app=")) knows(at.slice(4)).catch(failed);
    else if (at.startsWith("give-up=")) giveUp(at.slice(8));
    else if (at === "tips") tips();
    else if (at === "setup" || at.startsWith("setup=")) setup(at.slice(6));
    else if (at === "ready" || at.startsWith("ready=")) ready(at.slice(6));
    else if (at.startsWith("remove=")) remove(at.slice(7));
    else home();
}
async function load() {
    me = await ask("me");
    // Without the photo everything else still works.
    photo = me.photo ? await ask("photo").then(createImageBitmap).catch(() => null) : null;
    if (!tour.place) await remembered();
    route();
}

async function begin() {
    const back = new URLSearchParams(location.search);
    let kept = null;
    try { kept = JSON.parse(sessionStorage.getItem(KEPT)); } catch { }
    sessionStorage.removeItem(KEPT);
    if (!back.has("code") && !back.has("error")) return leave({}, location.hash.slice(1));
    const mine = kept && back.get("state") === kept.state && Date.now() - kept.at < 45 * 60000, then = mine ? kept.then : "";
    history.replaceState(null, "", HOME + (/^(settings|profile|labs|tips|apps|remove=.*|(app|give-up)=[a-z0-9-]+|(setup|ready)(=[a-z0-9-]+)?)$/.test(then) ? "#" + then : ""));
    if (!mine || back.has("error")) return signedOut();
    await trade({ grant_type: "authorization_code", code: back.get("code"), redirect_uri: HOME, code_verifier: kept.verifier });
    if (back.get("kc_action_status") === "success") notice = { added: "Your new passkey works from now on.", codes: "Your new codes are ready. The old ones no longer work.", password: "Your password is changed." }[then] ?? "";
    // Once for each sign-in in this tab, not each time the page opens.
    try { greet = !sessionStorage.getItem(MET); } catch { }
    await load();
}
addEventListener("hashchange", route);
// A page restored from the browser's memory may show an account that is signed out by now.
addEventListener("pageshow", event => { if (event.persisted) location.reload(); });
begin().catch(failed);
