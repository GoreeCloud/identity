// Drives a disposable Chromium for tools/account_security_fixture.py. Test use only.
// Each named browser has its own storage and, if asked for, a simulated passkey device.
import assert from "node:assert/strict";
import { createHash, X509Certificate } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { once } from "node:events";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";

const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const reply = value => process.stdout.write(JSON.stringify(value) + "\n");
// at: where to find a host name in this run, such as "identity.example.org:443 127.0.0.1:8443".
const { caFile, callback, at } = JSON.parse((await lines.next()).value);
const binary = process.env.GC_CHROME_BIN || ["google-chrome", "chromium", "chromium-browser"]
    .find(x => spawnSync("which", [x], { stdio: "ignore" }).status === 0);
assert(binary, "Set GC_CHROME_BIN to an installed, reviewed Chromium executable");
// Trust only this run's own server keys. Every other certificate check stays on.
const certificates = (await readFile(caFile, "utf8")).match(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g);
const pin = certificates.map(text => createHash("sha256").update(new X509Certificate(text).publicKey.export({ type: "spki", format: "der" })).digest("base64")).join(",");
const profile = await mkdtemp(join(tmpdir(), "identity-sign-in-"));
const chromium = spawn(binary, ["--headless=new", "--disable-dev-shm-usage", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
    "--disable-extensions", "--disable-background-networking", "--ignore-certificate-errors-spki-list=" + pin,
    ...(at ? ["--host-resolver-rules=MAP " + at] : []),
    "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0", "--user-data-dir=" + profile, "about:blank"], { stdio: "ignore" });

async function until(check, message, ms = 15000) {
    for (const end = Date.now() + ms; Date.now() < end; await delay(50)) {
        const result = await check();
        if (result) return result;
    }
    throw Error(message);
}

const pending = new Map(), pages = new Map();
let socket, sequence = 0, uses = 0;
const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const id = ++sequence;
    const timer = setTimeout(() => { pending.delete(id); reject(Error("No answer: " + method)); }, 15000);
    pending.set(id, { resolve, reject, timer });
    socket.send(JSON.stringify({ id, method, params, sessionId }));
});

function received({ data }) {
    const message = JSON.parse(data), waiting = pending.get(message.id);
    if (waiting) {
        clearTimeout(waiting.timer);
        pending.delete(message.id);
        return message.error ? waiting.reject(Error(message.error.message)) : waiting.resolve(message.result);
    }
    const page = [...pages.values()].find(p => p.session === message.sessionId);
    if (!page) return;
    // The engine asks for a name for the new passkey. Each name can be used once per person.
    if (message.method === "Page.javascriptDialogOpening") page.send("Page.handleJavaScriptDialog", { accept: true, promptText: page.name });
    // What did not arrive. The address goes without its question, which can hold parts of a sign-in.
    const { requestId, response, errorText, canceled } = message.params ?? {};
    if (message.method === "Network.requestWillBeSent") page.asked.set(requestId, message.params.request.url.split("?")[0]);
    if (message.method === "Network.responseReceived" && response.status >= 400) page.trouble.push(`${response.status} ${response.url.split("?")[0]}`);
    if (message.method === "Network.loadingFailed" && !canceled) page.trouble.push(`${errorText} ${page.asked.get(requestId)}`);
    if (message.method === "Network.responseReceivedExtraInfo" && page.app) {
        // No browser opens an app's own address here. The answer that names it is enough.
        const [, at] = Object.entries(message.params.headers).find(([name]) => name.toLowerCase() === "location") ?? [];
        if (at?.startsWith(page.app)) page.landed = at;
    }
    if (message.method === "Fetch.requestPaused") {
        if (page.without && message.params.request.url.startsWith(page.without)) {
            page.without = undefined;
            page.send("Fetch.failRequest", { requestId: message.params.requestId, errorReason: "ConnectionReset" });
            return;
        }
        if (message.params.request.url.includes("/account/app.js")) return void page.send("Fetch.continueRequest", { requestId: message.params.requestId });
        // The browser also asks for the address's icon, at any moment afterwards.
        if (message.params.resourceType === "Document") page.landed = message.params.request.url;
        page.send("Fetch.fulfillRequest", { requestId: message.params.requestId, responseCode: 200, body: "" });
    }
}

const read = async (page, expression) => {
    const { result, exceptionDetails } = await page.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
    if (exceptionDetails) throw Error("The page could not be read");
    return result.value;
};
const see = async page => page.landed ? { landed: page.landed }
    : { url: await read(page, "location.href"), text: (await read(page, "document.body?.innerText ?? ''")).slice(0, 4000) };

// Several browsers can stand for one device. A real one counts all of its uses together. Without
// that, Identity takes the older browser for a stolen copy, as it should.
async function count(page) {
    if (!page.device || page.altered) return;
    const authenticatorId = page.device, { credentials } = await page.send("WebAuthn.getCredentials", { authenticatorId });
    uses += 10;
    for (const credential of credentials) {
        await page.send("WebAuthn.removeCredential", { authenticatorId, credentialId: credential.credentialId });
        await page.send("WebAuthn.addCredential", { authenticatorId, credential: { ...credential, signCount: uses } });
    }
}

// Runs in the page. Signs a standard WebAuthn answer with the browser's own cryptography.
const answerDirectly = own => async options => {
    if (options.mediation === "conditional") return new Promise(() => {});
    const bytes = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));
    const url = data => btoa(String.fromCharCode(...new Uint8Array(data))).replace(/[+]/g, "-").replace(/[/]/g, "_").replace(/=/g, "");
    const digest = async data => new Uint8Array(await crypto.subtle.digest("SHA-256", data));
    const text = new TextEncoder(), count = new Uint8Array(4);
    new DataView(count.buffer).setUint32(0, own.signCount + 1);
    const clientDataJSON = text.encode(JSON.stringify({ type: "webauthn.get", challenge: url(options.publicKey.challenge), origin: own.origin ?? location.origin, crossOrigin: false }));
    const authenticatorData = new Uint8Array([...await digest(text.encode(options.publicKey.rpId)), own.flags, ...count]);
    const key = await crypto.subtle.importKey("pkcs8", bytes(own.privateKey), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, new Uint8Array([...authenticatorData, ...await digest(clientDataJSON)])));
    // WebAuthn sends the two halves as DER integers.
    const integer = half => { const n = [...half]; while (n.length > 1 && !n[0]) n.shift(); if (n[0] > 127) n.unshift(0); return [2, n.length, ...n]; };
    const body = [...integer(raw.slice(0, 32)), ...integer(raw.slice(32))];
    const id = bytes(own.credentialId);
    return { id: url(id), rawId: id.buffer, type: "public-key", response: { clientDataJSON: clientDataJSON.buffer, authenticatorData: authenticatorData.buffer,
        signature: new Uint8Array([48, body.length, ...body]).buffer, userHandle: bytes(own.userHandle).buffer } };
};

const actions = {
    // device: a phone or computer that holds passkeys. like: the same device as another browser.
    // altered: a browser that uses that device's key directly and reports "present", which means
    // no fingerprint, face or PIN, "verified", or "copied", which is verified but with an old
    // use counter. Only the server is left to refuse.
    // origin: with altered, an app on a phone that answers in place of the page, or another page.
    // catches: another address whose visits this browser only reports. It may belong to an app on a phone.
    // without: a file that does not arrive the first time, as when a phone changes its network.
    // holds: a form that this browser is about to send waits until "release", as with a slow server.
    // waits: this device asks for a finger, and answers only after "touch".
    // silent: the first request for a new passkey gets no answer at all, as with some password apps.
    async open({ name, origin, device = false, like, altered, silent = false, catches, without, holds = false, waits = false }) {
        const { browserContextId } = await send("Target.createBrowserContext");
        const { targetId } = await send("Target.createTarget", { url: "about:blank", browserContextId });
        const { sessionId: session } = await send("Target.attachToTarget", { targetId, flatten: true });
        const page = { name, session, without, altered, app: catches?.startsWith("https:") ? undefined : catches, asked: new Map(), trouble: [], send: (method, params) => send(method, params, session) };
        pages.set(name, page);
        for (const domain of ["Page", "Runtime", "Network"]) await page.send(domain + ".enable");
        await page.send("Fetch.enable", { patterns: [callback, ...(catches?.startsWith("https:") ? [catches] : []), ...(without ? [without] : [])].map(start => ({ urlPattern: start + "*" })) });
        if (device || like) {
            await page.send("WebAuthn.enable");
            page.device = (await page.send("WebAuthn.addVirtualAuthenticator", { options: {
                protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true,
                isUserVerified: true, automaticPresenceSimulation: true } })).authenticatorId;
        }
        // It comes last, after everything that the page itself does with the form.
        if (holds) await page.send("Page.addScriptToEvaluateOnNewDocument", { source: `addEventListener("submit", event => {
            if (event.defaultPrevented) return;
            event.preventDefault();
            window.heldForm = event.target;
        })` });
        if (waits) await page.send("Page.addScriptToEvaluateOnNewDocument", { source: `(() => {
            const ask = navigator.credentials.get.bind(navigator.credentials);
            navigator.credentials.get = options => new Promise((answer, refuse) => { if (options.mediation !== "conditional") window.touch = () => void ask(options).then(answer, refuse); });
        })()` });
        if (silent || waits) await page.send("Emulation.setFocusEmulationEnabled", { enabled: true });
        if (silent) {
            await page.send("Page.addScriptToEvaluateOnNewDocument", { source: `if (!sessionStorage.getItem("asked"))
                navigator.credentials.create = () => { sessionStorage.setItem("asked", "1"); return new Promise(() => {}); }` });
        }
        if (like) {
            uses += 10; // One device counts all of its uses, whichever browser asks.
            const held = await pages.get(like).send("WebAuthn.getCredentials", { authenticatorId: pages.get(like).device });
            if (altered) {
                assert.equal(held.credentials.length, 1);
                const own = JSON.stringify({ ...held.credentials[0], origin, signCount: altered === "copied" ? 0 : uses, flags: altered === "present" ? 1 : 5 });
                await page.send("Page.addScriptToEvaluateOnNewDocument", { source: `navigator.credentials.get = (${answerDirectly})(${own})` });
            }
            for (const credential of held.credentials) await page.send("WebAuthn.addCredential", { authenticatorId: page.device, credential: { ...credential, signCount: uses } });
        }
        return {};
    },
    async passkeys({ name }) {
        const page = pages.get(name);
        const { credentials } = await page.send("WebAuthn.getCredentials", { authenticatorId: page.device });
        return { count: credentials.length, sites: credentials.map(c => c.rpId) };
    },
    async go({ name, url }) {
        const page = pages.get(name);
        page.landed = undefined;
        page.trouble = [];
        await count(page);
        await page.send("Page.navigate", { url });
        return {};
    },
    // Waits for an element, or for the return to the app when there is no selector.
    async wait({ name, selector, seconds = 15 }) {
        const page = pages.get(name);
        const ready = `document.readyState === "complete" && document.querySelector(${JSON.stringify(selector)}) !== null`;
        try {
            await until(async () => page.landed || selector && await read(page, ready).catch(() => false), "", seconds * 1000);
        } catch {
            return { timeout: true, trouble: page.trouble.slice(-5), ...await see(page) };
        }
        return see(page);
    },
    // Fills fields, then presses. Marks the page first, so that "the same page again" is noticed.
    async choose({ name, selector, file }) {
        const page = pages.get(name);
        const { result } = await page.send("Runtime.evaluate", { expression: `document.querySelector(${JSON.stringify(selector)})` });
        await page.send("DOM.setFileInputFiles", { files: [file], objectId: result.objectId });
        return {};
    },
    async press({ name, fields = {}, selector, text }) {
        const page = pages.get(name);
        await count(page);
        await read(page, `(() => {
            for (const [field, value] of Object.entries(${JSON.stringify(fields)})) document.querySelector(field).value = value;
            const wanted = [...document.querySelectorAll(${JSON.stringify(selector)})].find(e => !${JSON.stringify(text ?? "")} || e.textContent.includes(${JSON.stringify(text ?? "")}));
            if (!wanted) throw Error("missing");
            document.documentElement.dataset.old = "true";
            wanted.click();
        })()`);
        return {};
    },
    // As on a phone that closes the browser in the background: cookies without a lifetime and what the tab remembered are gone, and the page loads again.
    async closed({ name }) {
        const page = pages.get(name);
        const { cookies } = await page.send("Network.getAllCookies");
        const gone = cookies.filter(c => c.session);
        for (const { name, domain, path } of gone) await page.send("Network.deleteCookies", { name, domain, path });
        const url = await read(page, "sessionStorage.clear(), location.href");
        await page.send("Page.navigate", { url: "about:blank" });
        await until(async () => await read(page, "location.href").catch(() => "") === "about:blank", "The page did not close");
        await page.send("Page.navigate", { url });
        return { gone: gone.map(c => c.name) };
    },
    async fresh({ name }) {
        const page = pages.get(name);
        await until(async () => page.landed || await read(page, `document.readyState === "complete" && !document.documentElement.dataset.old`).catch(() => false), "The page did not change");
        // Scripts may still be filling the page in. Read it once it stops changing.
        let before, now = await see(page);
        await until(async () => {
            await delay(100);
            [before, now] = [now, await see(page)];
            return JSON.stringify(before) === JSON.stringify(now);
        }, "The page keeps changing");
        return now;
    },
    async release({ name }) {
        const page = pages.get(name);
        await until(() => read(page, "Boolean(window.heldForm)"), "Nothing was about to be sent");
        await read(page, "document.documentElement.dataset.old = 'true', void window.heldForm.submit()");
        return {};
    },
    async touch({ name }) {
        const page = pages.get(name);
        await count(page);
        await until(() => read(page, "Boolean(window.touch)"), "Nothing asks for a finger");
        await read(page, "window.touch()");
        return {};
    },
    async has({ name, selector }) {
        return { found: await read(pages.get(name), `document.querySelector(${JSON.stringify(selector)}) !== null`) };
    },
};

try {
    const port = await until(async () => {
        assert(chromium.exitCode === null, "Chromium stopped");
        return Number((await readFile(join(profile, "DevToolsActivePort"), "utf8").catch(() => "")).split("\n")[0]);
    }, "Chromium did not start");
    const { webSocketDebuggerUrl } = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json();
    assert.equal(new URL(webSocketDebuggerUrl).hostname, "127.0.0.1");
    socket = new WebSocket(webSocketDebuggerUrl);
    socket.addEventListener("message", received);
    await once(socket, "open");
    reply({ ready: true });
    for await (const line of lines) {
        const { do: action, ...input } = JSON.parse(line);
        reply(await actions[action](input).catch(error => ({ error: error.message })));
    }
} finally {
    socket?.close();
    chromium.kill();
    if (chromium.exitCode === null && chromium.signalCode === null) await once(chromium, "exit");
    await rm(profile, { recursive: true, force: true, maxRetries: 5 });
}
