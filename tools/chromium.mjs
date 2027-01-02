// SPDX-License-Identifier: Apache-2.0
// Starts a real browser for a check, with a profile of its own that is deleted at the end.
// Set IDENTITY_SHOTS to a folder to keep pictures. Taken from GoreeCloud Drive
// (apps/web/test/chromium.mjs, 5f495ba0) and made smaller.
import { spawn, spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

export async function startChromium(name) {
    const binary = process.env.GC_CHROME_BIN || ["google-chrome", "chromium", "chromium-browser"].find(one => spawnSync("which", [one], { stdio: "ignore" }).status === 0);
    if (!binary) throw Error("Set GC_CHROME_BIN to an installed Chromium.");
    const profile = await mkdtemp(join(tmpdir(), `identity-${name}-`)), shots = process.env.IDENTITY_SHOTS, errors = [], pending = new Map();
    let socket, number = 0, failed, pages;
    const browser = spawn(binary, ["--headless=new", "--disable-gpu", "--disable-dev-shm-usage", "--disable-background-networking", "--no-proxy-server", "--no-first-run",
        "--no-default-browser-check", "--disable-extensions", "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0", "--user-data-dir=" + profile, "about:blank"], { stdio: "ignore" });
    browser.on("error", error => { failed = error; });
    async function stop() {
        socket?.close();
        if (browser.exitCode === null) {
            browser.kill("SIGTERM");
            for (let i = 0; i < 20 && browser.exitCode === null; i++) await delay(100);
            if (browser.exitCode === null) browser.kill("SIGKILL");
        }
        await rm(profile, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
    }
    try {
        for (let i = 0; i < 150 && !pages?.length; i++) {
            if (failed) throw failed;
            try {
                const port = Number((await readFile(join(profile, "DevToolsActivePort"), "utf8")).split("\n")[0]);
                pages = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
            } catch { }
            await delay(100);
        }
        socket = new WebSocket(pages.find(page => page.type === "page").webSocketDebuggerUrl);
        await new Promise((ok, no) => { socket.addEventListener("open", ok, { once: true }); socket.addEventListener("error", no, { once: true }); });
    } catch (error) { await stop(); throw error; }
    socket.addEventListener("message", event => {
        const said = JSON.parse(event.data), task = pending.get(said.id);
        if (task) { pending.delete(said.id); said.error ? task.no(Error(said.error.message)) : task.ok(said.result); }
        if (said.method === "Runtime.exceptionThrown") errors.push(said.params.exceptionDetails.exception?.description ?? said.params.exceptionDetails.text);
        if (said.method === "Log.entryAdded" && said.params.entry.source === "security") errors.push(said.params.entry.text);
    });
    const cdp = (method, params = {}) => new Promise((ok, no) => {
        const id = ++number;
        pending.set(id, { ok, no });
        setTimeout(() => { if (pending.delete(id)) no(Error(method + " timeout")); }, 30000).unref();
        socket.send(JSON.stringify({ id, method, params }));
    });
    const evaluate = async expression => {
        const got = await cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true });
        if (got.exceptionDetails) throw Error(got.exceptionDetails.exception?.description ?? got.exceptionDetails.text);
        return got.result.value;
    };
    for (const part of ["Page", "Runtime", "Log", "Network"]) await cdp(part + ".enable");
    return {
        cdp, evaluate, errors, stop,
        async until(what, expression) {
            for (let i = 0; i < 300; i++) { if (await evaluate(`!!(${expression})`).catch(() => false)) return; await delay(40); }
            throw Error(`not reached: ${what} — ${errors.join("; ")} — ${await evaluate("document.body.innerText.slice(0, 300)")}`);
        },
        screen: (width, height) => cdp("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: width < 500 }),
        prefers: (...features) => cdp("Emulation.setEmulatedMedia", { features: features.map(([name, value]) => ({ name, value })) }),
        network: offline => cdp("Network.emulateNetworkConditions", { offline, latency: 0, downloadThroughput: -1, uploadThroughput: -1 }),
        async shot(name) { if (shots) { await delay(500); await writeFile(join(shots, name + ".png"), Buffer.from((await cdp("Page.captureScreenshot", { format: "png" })).data, "base64")); } },
    };
}
