// SPDX-License-Identifier: Apache-2.0
// What My account shows while the account is on its way and when it cannot be reached, in a
// real browser with the real rules of the page. The people and the server are made up; the
// server really goes away and comes back.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { setTimeout as delay } from "node:timers/promises";
import { startChromium } from "./chromium.mjs";

const at = name => new URL("../deploy/entrance/" + name, import.meta.url);
const kinds = { html: "text/html; charset=utf-8", js: "text/javascript; charset=utf-8", css: "text/css; charset=utf-8", webmanifest: "application/manifest+json" };
// The rules come from the program that serves the page, so that they cannot differ.
const rules = /h\.Set\("Content-Security-Policy", ("default-src 'none'; script-src[^)]*)\)/.exec(await readFile(at("account.go"), "utf8"))[1].split(/"\s*\+\s*"/).join("").replaceAll('"', "");
const now = Math.floor(Date.now() / 1000);
const me = { username: "alex", first: "Alex", name: "Alex Made-Up", email: "alex@example.invalid", photos: false, photo: 0, apps: [], contact: "", allCodes: 12,
    ways: { password: now - 9e6, codes: 9, passkeys: [{ id: "key-1", name: "Phone", added: now - 9e6 }] },
    sessions: [{ id: "this", title: "Chrome on Linux", apps: [], used: now, here: true }, { id: "other", title: "Chrome on Android", apps: [], used: now - 9e4, here: false }] };
let hold = false, answer = 0;
const held = [];
async function handle(request, response) {
    const url = new URL(request.url, "http://localhost"), send = (code, value, kind = "application/json") => { response.writeHead(code, { "Content-Type": kind }); response.end(typeof value === "string" ? value : JSON.stringify(value)); };
    if (url.pathname.endsWith("/openid-connect/auth")) {
        response.writeHead(302, { Location: url.searchParams.get("redirect_uri") + "?" + new URLSearchParams({ code: "made-up", state: url.searchParams.get("state") }) });
        return response.end();
    }
    const api = /\/openid-connect\/token$|^\/account\/api\//.test(url.pathname);
    if (api && answer) return send(answer, answer >= 500 ? "" : { error: "request" });
    if (api) {
        const go = () => url.pathname.endsWith("token") ? send(200, { access_token: "made-up", refresh_token: "made-up", expires_in: 300 }) : url.pathname.endsWith("/me") ? send(200, me) : send(404, { error: "not-found" });
        return hold ? held.push(go) : go();
    }
    if (url.pathname === "/icon.svg") return send(200, await readFile(at("../icon.svg"), "utf8"), "image/svg+xml");
    const name = url.pathname.replace(/^\/account\//, "/").slice(1) || "index.html", kind = kinds[name.split(".").at(-1)];
    const body = kind && /^[a-z]+\.[a-z]+$/.test(name) && await readFile(at("page/" + name), "utf8").catch(() => null);
    if (!body) return send(404, "");
    response.writeHead(200, { "Content-Type": kind, "Cache-Control": "no-cache", "Content-Security-Policy": name === "index.html" ? rules : "default-src 'none'" });
    response.end(body.replaceAll("@SPACE@", "personal"));
}
let server, port = 0, browser;
const open = () => new Promise((ok, no) => { server = createServer(handle); server.once("error", no); server.listen(port, "127.0.0.1", () => { port = server.address().port; ok(); }); });
const close = () => new Promise(ok => { server.close(ok); server.closeAllConnections(); });
const release = () => { hold = false; for (const go of held.splice(0)) go(); };
try {
    await open();
    browser = await startChromium("waiting");
    const { evaluate, until, screen, prefers, network, shot } = browser, text = "document.querySelector('h1')?.textContent", kind = "document.querySelector('main').className";
    const visit = () => browser.cdp("Page.navigate", { url: `http://127.0.0.1:${port}/account/` }), home = `${text}?.startsWith("Hello, ")&&document.querySelectorAll(".body li").length>=4`;
    const sees = async (what, expression, wanted) => assert.deepEqual(await evaluate(expression), wanted, what), fits = "document.documentElement.scrollWidth<=innerWidth";

    // The shape of the account, before anything of it is known
    for (const [width, height] of [[390, 844], [320, 640], [1280, 860]]) {
        await screen(width, height);
        hold = true;
        await visit();
        await until("the outlines", `${kind}==="opening"&&document.querySelectorAll(".body .ghost li").length===3`);
        await delay(700);
        await sees("busy, and nothing to read but what is known", "[document.querySelector('main').getAttribute('aria-busy'),document.querySelector('.said').textContent,[...document.querySelectorAll('.ghost')].every(e=>e.ariaHidden==='true'&&!e.textContent)]", ["true", "Opening your account", true]);
        await sees("fits", fits, true);
        await shot("waiting-" + width);
        if (width === 390) { await prefers(["prefers-color-scheme", "dark"]); await shot("waiting-dark"); await prefers(); }
        release();
        // First the sign-in, then the account: both are waited for.
        await until("the account", home);
        await sees("no outline is left", "document.querySelectorAll('.cut,.reading').length", 0);
    }
    // Less movement
    await prefers(["prefers-reduced-motion", "reduce"]);
    hold = true;
    await visit();
    await until("still outlines", `${kind}==="opening"`);
    await sees("nothing moves", "document.querySelector('main').getAnimations({subtree:true}).filter(a=>a.effect.getTiming().iterations===Infinity).length", 0);
    release();
    await until("the account", home);
    await prefers();

    // Identity does not answer. Then it does, and the account opens by itself
    for (const [width, height] of [[390, 844], [1280, 860]]) {
        await screen(width, height);
        answer = 502;
        await visit();
        await until("the page for that", `${kind}==="short away"`);
        await sees("what it says", `[${text},document.activeElement.tagName,document.querySelector(".main").getBoundingClientRect().height>=44,${fits}]`, ["Identity does not answer", "H1", true, true]);
        await sees("nothing about the account", "document.body.innerText.includes('Alex')", false);
        await shot("away-" + width);
        if (width === 390) { await prefers(["prefers-color-scheme", "dark"]); await shot("away-dark"); await prefers(); }
        answer = 0;
        await until("by itself", home);
    }
    // The server is gone when somebody presses something. The browser never shows a page of its own
    await close();
    await evaluate("document.querySelector('.body .link').click()");
    await until("gone", `${text}==="Identity does not answer"`);
    await open();
    await until("the account again", home);

    // No network, in the middle of the sign-in
    hold = true;
    await visit();
    await until("the outlines", `${kind}==="opening"`);
    await network(true);
    held.splice(0);
    await close();
    await until("offline", `${text}==="You are offline"`);
    await shot("offline");
    await delay(1500);
    await sees("it stays on its own page", "[location.pathname,document.querySelector('main').className]", ["/account/", "short away"]);
    hold = false;
    await open();
    await network(false);
    await until("back", home);

    // An answer that says no is told as before
    answer = 400;
    await visit();
    await until("signed out", `${text}==="You are signed out"`);
    answer = 0;
    assert.deepEqual(browser.errors, []);
    console.log("Waiting and offline: passed.");
} finally {
    await browser?.stop();
    server?.closeAllConnections();
    server?.close();
}
