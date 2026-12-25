// SPDX-License-Identifier: Apache-2.0
// "My account". Tokens stay in this page's memory. Everything is built from text
// nodes, so nothing that a person typed can become part of the page's code.

const CLIENT = "identity-account", HOME = location.origin + "/account/", KEPT = "identity-account-pending";
const root = document.querySelector("main"), space = document.documentElement.dataset.space;
let tokens = null, me = null, notice = "";

// --- Building the page --------------------------------------------------------

function make(tag, given = {}, ...inside) {
    const element = document.createElement(tag);
    for (const [name, value] of Object.entries(given)) {
        if (name === "press") element.addEventListener("click", value);
        else if (value !== false && value !== undefined) element.setAttribute(name, value);
    }
    element.append(...inside.flat(Infinity).filter(part => part !== null && part !== undefined && part !== false));
    return element;
}
function draw(tag, given, ...inside) {
    const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [name, value] of Object.entries(given)) element.setAttribute(name, value);
    element.append(...inside);
    return element;
}
const STEMS = ["M20 74h9v10a4.5 4.5 0 0 1-9 0z", "M35.5 74h9v30a4.5 4.5 0 0 1-9 0z", "M59.5 74h9v32a4.5 4.5 0 0 1-9 0z", "M83.5 74h9v24a4.5 4.5 0 0 1-9 0z", "M99 74h9v18a4.5 4.5 0 0 1-9 0z"];
// The fingerprint. Its lines light up for everything that protects the account.
const print = lit => draw("svg", { viewBox: "16 14 96 100", class: "print", "aria-hidden": "true" },
    draw("path", { class: "arch", d: "M24.5 68v-8a39.5 39.5 0 0 1 79 0v8M40 68v-8a24 24 0 0 1 48 0v8" }), draw("path", { class: "lit", d: "M59.5 68v-8a4.5 4.5 0 0 1 9 0v8z" }),
    ...STEMS.map((d, n) => draw("path", { d, class: lit[n] ? "lit" : "dim" })));
const glyph = () => draw("svg", { viewBox: "14 14 100 100", class: "glyph", "aria-hidden": "true" },
    draw("path", { d: "M24.5 80V60A39.5 39.5 0 0 1 103.5 60V88M42 102V60A22 22 0 0 1 86 60V96M64 62V104" }));
const arrow = () => draw("svg", { viewBox: "0 0 10 18", class: "arrow", "aria-hidden": "true" }, draw("path", { d: "M1 1l8 8-8 8" }));

const brand = (...more) => make("div", { class: "brand" }, make("img", { src: "/icon.svg", alt: "", width: 36, height: 36 }), make("span", {}, "GoreeCloud Identity"), more);
const row = (title, about, action) => make("li", {}, make("div", {}, make("strong", {}, title), make("span", { class: "soft" }, about)), " ", action);
const button = (text, press, kind = "text", label) => make("button", { type: "button", class: kind, press, "aria-label": label }, kind.includes("passkey") && glyph(), text);
const section = (title, ...inside) => make("section", {}, make("h2", {}, title), inside);
const lead = text => make("p", { class: "lead" }, text);

const thisYear = new Intl.DateTimeFormat("en", { month: "long", day: "numeric" }), anyYear = new Intl.DateTimeFormat("en", { month: "long", day: "numeric", year: "numeric" });
const date = at => (new Date(at).getFullYear() === new Date().getFullYear() ? thisYear : anyYear).format(at);
function ago(seconds) {
    const minutes = Math.round((Date.now() / 1000 - seconds) / 60), hours = Math.round(minutes / 60);
    return minutes < 2 ? "Used just now" : minutes < 60 ? `Last used ${minutes} minutes ago` : hours < 24 ? `Last used ${hours === 1 ? "an hour" : hours + " hours"} ago` : `Last used ${date(seconds * 1000)}`;
}

function show(title, side, ...body) {
    document.title = title + " - GoreeCloud Identity";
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
// A screen reader speaks a change in a place that was there before. The page itself is built anew each time.
let shown = false, soon;
function announce(text) {
    const place = document.querySelector(".said");
    clearTimeout(soon);
    place.textContent = "";
    if (text) soon = setTimeout(() => { place.textContent = text; }, 300);
}
// A page with only a few words and what to do next.
function short(title, lit, heading, words, ...buttons) {
    show(title, [brand(), print(lit)], make("h1", {}, heading), words.map(lead), buttons);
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
    const headers = { Authorization: "Bearer " + tokens.access };
    if (given) headers["Content-Type"] = "application/json";
    const answer = await fetch(HOME + "api/" + action, { method: given ? "POST" : "GET", credentials: "omit", cache: "no-store", redirect: "error", signal: AbortSignal.timeout(25000), headers, body: given && JSON.stringify(given) });
    if (answer.status === 204) return null;
    const got = await answer.json().catch(() => ({}));
    if (!answer.ok) throw Error(got.error ?? "unavailable");
    return got;
}
const signOut = () => location.assign(`${space}/protocol/openid-connect/logout?` + new URLSearchParams({ client_id: CLIENT, post_logout_redirect_uri: location.origin + "/signed-out" }));

// --- Pages --------------------------------------------------------------------

function failed(error) {
    if (error.message === "sign-in") return signedOut();
    short("Not available", [0, 0, 0, 0, 0], "Identity is not available", ["Nothing has changed. Check your connection, or try again in a few minutes."],
        button("Try again", () => location.reload(), "main"));
}
function signedOut() {
    tokens = me = null;
    short("Signed out", [1, 0, 0, 0, 1], "You are signed out", ["Sign in again to look after your account."], button("Sign in", () => leave(), "main"));
}
async function attempt(event, work) {
    const pressed = event.currentTarget;
    pressed.disabled = true;
    try { await work(); } catch (error) { failed(error); }
}

function home() {
    const { passkeys, password, codes } = me.ways, few = codes <= 3, hello = me.first || me.username, own = passkeys.length > 0;
    const lit = [password > 0, own, own, codes > 0, !few], complete = lit.every(Boolean);
    const words = complete ? "Your print is complete. You can get in even if you lose a phone or forget your password."
        : !own ? "Add a passkey to complete your print. Until then, each sign-in uses up a recovery code."
            : "Make new recovery codes to complete your print. They let you in if you lose your devices.";
    const add = kind => button(own ? "Add a passkey on this device" : "Add a passkey", () => leave({ kc_action: "webauthn-register-passwordless" }, "added"), kind);
    const again = kind => button("Make new codes", () => leave({ kc_action: "CONFIGURE_RECOVERY_AUTHN_CODES" }, "codes"), kind);
    show("My account", [
        brand(), print(lit), make("h1", {}, complete ? `Hello, ${hello}` : `Almost there, ${hello}`), lead(words),
        !own ? [add("main passkey"), make("p", { class: "under" }, "Uses your fingerprint, face or PIN")] : !complete && again("main"),
        make("nav", {}, make("a", { href: "#settings" }, "Settings"), button("Sign out", signOut, "plain")),
    ],
        make("p", { class: "notice" }, notice),
        section("How you sign in", make("ul", {},
            passkeys.map(k => row(k.name || "Passkey", `Passkey, added ${date(k.added)}`, button("Remove", () => { location.hash = "remove=" + k.id; }, "text", `Remove ${k.name || "passkey"}`))),
            row("Password", password ? `Changed ${date(password)}` : "None", button("Change", () => leave({ kc_action: "UPDATE_PASSWORD" }, "password"), "text", "Change password")),
            row("Recovery codes", [`${codes} of ${me.allCodes} left`, draw("svg", { viewBox: `0 0 ${me.allCodes * 8 - 3} 10`, class: "codes", "aria-hidden": "true" },
                ...Array.from({ length: me.allCodes }, (_, n) => draw("rect", { x: n * 8, width: 5, height: 10, rx: 2.5, class: n < codes ? "ink" : "dim" })))], own && !complete ? null : again("text")),
            !own && row("Passkey", "None yet")),
            few && make("p", { class: "warning" }, codes ? `Only ${codes} ${codes === 1 ? "code is" : "codes are"} left. Make new ones before you run out.` : "No codes are left. Make new ones."),
            own && add("main passkey fit")),
        section("Where you are signed in", make("ul", {}, me.sessions.map(s => row(s.title,
            s.here ? "This browser" + (s.apps.length ? `. ${s.apps.join(" and ")} ${s.apps.length > 1 ? "are" : "is"} open.` : "") : (s.apps.length ? s.apps.join(", ") + ". " : "") + ago(s.used),
            s.here ? make("span", { class: "now" }, "Now") : button("Sign out", event => attempt(event, async () => { await ask("sign-out", { id: s.id }); notice = `Signed out: ${s.title}.`; await load(); }), "text", `Sign out ${s.title}`)))),
            me.sessions.some(s => !s.here) && button("Sign out everywhere else", event => attempt(event, async () => { await ask("sign-out-others", {}); notice = "Every other device is signed out."; await load(); }), "link")),
        me.apps.length > 0 && section("Your apps", make("div", { class: "apps" }, me.apps.map(a => make(a.url ? "a" : "div", { href: a.url },
            make("img", { src: `/account/icons/${a.icon}.svg`, alt: "", width: 56, height: 56 }), make("span", {}, make("strong", {}, a.title), make("span", { class: "soft" }, a.about)))))));
    if (notice) announce(notice);
    notice = "";
}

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

function settings() {
    const mail = (subject, body) => `mailto:${me.contact}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
    const line = (title, about, href, outside) => make("li", {}, make("a", { href, target: outside ? "_blank" : undefined, rel: outside ? "noopener noreferrer" : undefined },
        make("div", {}, make("strong", {}, title), make("span", { class: "soft" }, about)), arrow()));
    const help = (title, text) => make("details", {}, make("summary", {}, title), make("p", { class: "soft" }, text));
    show("Settings", [brand(make("a", { href: "#", class: "done" }, "Done")), print([1, 1, 1, 1, 1]), make("h1", {}, "Settings")],
        section("About you", make("ul", {}, row(me.name || me.username, "Name"), row(me.username, "Username"), row(me.email || "None", "Email address")),
            make("p", { class: "soft note" }, "Something wrong? Ask the person who runs your GoreeCloud.")),
        section("AI", make("p", { class: "soft" }, "Identity has no AI feature and sends nothing to one. If that changes, you connect your own GoreeCloud AI server or OpenRouter key here. Until then it stays off.")),
        section("Help", make("div", { class: "help" },
            help("I lost my phone", "Sign in with your password and a recovery code. Then remove the phone's passkey here. No codes left? Ask the person who runs your GoreeCloud to start your account over."),
            help("I have a new phone", "Open this page on it, sign in with your password and a recovery code, and add a passkey."),
            help("I forgot my password", "Your passkey still signs you in. Ask the person who runs your GoreeCloud for a new password."))),
        section("Support", make("ul", {},
            me.contact && line("Report a problem", "Opens your mail app. You see everything before you send it", mail("GoreeCloud Identity: a problem", `What happened?\n\n\nWhat did you expect?\n\n\nBrowser: ${navigator.userAgent}`)),
            me.contact && line("Report a security problem", "Goes only to the person who runs this", mail("GoreeCloud Identity: a security problem", "What did you notice? Please leave out passwords and codes.\n\n")),
            line("Source code and licenses", "Opens GitHub", "https://github.com/GoreeCloud/identity", true)),
            !me.contact && make("p", { class: "soft note" }, "Is something wrong? Tell the person who runs your GoreeCloud.")),
        make("div", { class: "about" }, make("img", { src: "/icon.svg", alt: "", width: 64, height: 64 }), make("div", {}, make("strong", {}, "GoreeCloud Identity"), make("span", { class: "soft" }, "One you. Every app."))));
}

function route() {
    if (!me) return;
    const at = location.hash.slice(1);
    if (at === "settings") settings();
    else if (at.startsWith("remove=")) remove(at.slice(7));
    else home();
}
async function load() { me = await ask("me"); route(); }

async function begin() {
    const back = new URLSearchParams(location.search);
    let kept = null;
    try { kept = JSON.parse(sessionStorage.getItem(KEPT)); } catch { }
    sessionStorage.removeItem(KEPT);
    if (!back.has("code") && !back.has("error")) return leave({}, location.hash.slice(1));
    const mine = kept && back.get("state") === kept.state && Date.now() - kept.at < 45 * 60000, then = mine ? kept.then : "";
    history.replaceState(null, "", HOME + (then === "settings" || then.startsWith("remove=") ? "#" + then : ""));
    if (!mine || back.has("error")) return signedOut();
    await trade({ grant_type: "authorization_code", code: back.get("code"), redirect_uri: HOME, code_verifier: kept.verifier });
    if (back.get("kc_action_status") === "success") notice = { added: "Your new passkey works from now on.", codes: "Your new codes are ready. The old ones no longer work.", password: "Your password is changed." }[then] ?? "";
    await load();
}
addEventListener("hashchange", route);
// A page restored from the browser's memory may show an account that is signed out by now.
addEventListener("pageshow", event => { if (event.persisted) location.reload(); });
begin().catch(failed);
