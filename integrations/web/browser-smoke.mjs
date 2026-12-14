// Disposable consumer/browser integration; no live issuer or account access.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { once } from "node:events";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as delay } from "node:timers/promises";

const dir = fileURLToPath(new URL(".", import.meta.url));
const binary = process.env.GC_CHROME_BIN || ["google-chrome", "chromium", "chromium-browser"]
    .find(x => spawnSync("which", [x], {stdio:"ignore"}).status === 0);
assert(binary, "Set GC_CHROME_BIN to an installed, reviewed Chromium executable");
assert(process.argv[2], "Provide an exact GC UI checkout");
const profile = await mkdtemp(join(tmpdir(), "identity-browser-fixture-"));
const server = spawn("python3", [join(dir, "browser_fixture.py"), resolve(process.argv[2])],
                     {stdio:["ignore","pipe","inherit"]});
let browser, socket, seq = 0;
const pending = new Map();
const observed = [];
async function until(fn, message, ms=15000) {
    const end = Date.now() + ms;
    while(Date.now() < end) {
        const result = await fn();
        if (result) return result;
        await delay(100);
    }
    throw Error(message);
}
try {
    let address = "";
    server.stdout.on("data", b => address += b.toString());
    const base = await until(() => {
        if (server.exitCode !== null) throw Error("Fixture server exited");
        return address.includes("\n") && address.trim();
    }, "Fixture startup timed out");
    assert.match(base, /^http:\/\/127\.0\.0\.1:\d+$/);
    browser = spawn(binary, ["--headless=new","--disable-dev-shm-usage","--disable-gpu",
        "--no-first-run","--no-default-browser-check","--disable-extensions","--disable-background-networking",
        "--remote-debugging-address=127.0.0.1","--remote-debugging-port=0",
        "--user-data-dir="+profile,"about:blank"], {stdio:["ignore","ignore","ignore"]});
    const port = await until(async () => {
        if (browser.exitCode !== null) throw Error("Chromium exited");
        try { return Number((await readFile(join(profile,"DevToolsActivePort"),"utf8")).split("\n")[0]); }
        catch { return false; }
    }, "Chromium startup timed out", 30000);
    const target = await until(async () => {
        try {
            const r = await fetch("http://127.0.0.1:"+port+"/json/list",{signal:AbortSignal.timeout(2000)});
            return (await r.json()).find(x => x.type==="page");
        } catch { return false; }
    }, "DevTools discovery timed out");
    const ws = new URL(target.webSocketDebuggerUrl);
    assert.equal(ws.hostname,"127.0.0.1");
    assert.equal(ws.port,String(port));
    socket = new WebSocket(ws);
    await Promise.race([once(socket,"open"),delay(10000).then(()=>{throw Error("DevTools connect timeout")})]);
    socket.addEventListener("message", e => {
        const d=JSON.parse(e.data), task=pending.get(d.id);
        if(d.method==="Network.responseReceived" && d.params.response.url.startsWith(base+"/"))
            observed.push({path:new URL(d.params.response.url).pathname,status:d.params.response.status});
        if(!task) return;
        clearTimeout(task.timer);pending.delete(d.id);
        d.error ? task.reject(Error(d.error.message)) : task.resolve(d.result);
    });
    function cmd(method,params={}) {
        return new Promise((resolve,reject)=>{
            const id=++seq;
            const timer=setTimeout(()=>{pending.delete(id);reject(Error("CDP timeout: "+method));},30000);
            pending.set(id,{resolve,reject,timer});
            socket.send(JSON.stringify({id,method,params}));
        });
    }
    async function evaluate(expression) {
        const r=await cmd("Runtime.evaluate",{expression,returnByValue:true,awaitPromise:true});
        if(r.exceptionDetails) throw Error("Browser evaluation failed");
        return r.result.value;
    }
    async function navigate(path) {
        await cmd("Page.navigate",{url:base+path});
        await until(async()=>evaluate("location.href === "+JSON.stringify(base+path)+" && document.readyState === 'complete'"),
                    "Navigation timed out");
    }
    async function key(name, code, vk) {
        for(const type of ["keyDown","keyUp"]) await cmd("Input.dispatchKeyEvent",
            {type,key:name,code,windowsVirtualKeyCode:vk,nativeVirtualKeyCode:vk});
    }
    await cmd("Page.enable");
    await cmd("Network.enable");
    await cmd("Runtime.enable");
    for(const width of [900,320]) {
        await cmd("Emulation.setDeviceMetricsOverride",{width,height:760,deviceScaleFactor:1,mobile:false});
        await navigate("/");
        const actual=await evaluate(`(()=>{const b=document.querySelector("button"),r=b.getBoundingClientRect(),s=getComputedStyle(b);
            return {text:b.textContent,disabled:b.disabled,height:r.height,width:innerWidth,
              fits:r.left>=0 && r.right<=innerWidth && document.documentElement.scrollWidth<=innerWidth,
              styles:s.getPropertyValue("--gc-control-lg").trim(),method:b.form.method,action:b.form.action};})()`);
        assert.equal(actual.text,"Sign In with Identity");
        assert.equal(actual.disabled,false);
        assert.equal(actual.width,width);
        assert(actual.height>=44 && actual.fits && actual.styles);
        assert.equal(actual.method,"post");
        assert.equal(actual.action,base+"/auth/identity/start");
        await key("Tab","Tab",9);
        assert(await evaluate("document.activeElement.tagName==='BUTTON' && getComputedStyle(document.activeElement).outlineStyle !== 'none'"));
    }
    // Negative requests exercise actual server policy, not only disabled markup.
    const cookie = (await cmd("Network.getCookies", {urls:[base]})).cookies.find(c=>c.name==="fixture_session");
    assert(cookie && cookie.httpOnly && cookie.sameSite==="Strict");
    const post=async (body, origin=base, useCookie=true, path="/auth/identity/start")=>{
        const headers={"Content-Type":"application/x-www-form-urlencoded","Origin":origin};
        if(useCookie) headers.Cookie="fixture_session="+cookie.value;
        return (await fetch(base+path,{method:"POST",headers,body,redirect:"manual",
                         signal:AbortSignal.timeout(5000)})).status;
    };
    const validBody=await evaluate("new URLSearchParams(new FormData(document.querySelector('form'))).toString()");
    assert.equal(await post("csrf_token=invalid"),403);
    assert.equal(await post("other=x"),403);
    assert.equal(await post(validBody,base,false),403);
    assert.equal(await post(validBody,"https://unregistered.example.invalid"),403);
    assert(await evaluate("document.activeElement.tagName==='BUTTON'"));
    await cmd("Input.dispatchKeyEvent",{type:"rawKeyDown",key:"Enter",code:"Enter",windowsVirtualKeyCode:13,nativeVirtualKeyCode:13});
    await cmd("Input.dispatchKeyEvent",{type:"char",key:"Enter",code:"Enter",text:"\r",unmodifiedText:"\r",windowsVirtualKeyCode:13,nativeVirtualKeyCode:13});
    await cmd("Input.dispatchKeyEvent",{type:"keyUp",key:"Enter",code:"Enter",windowsVirtualKeyCode:13,nativeVirtualKeyCode:13});
    await until(()=>evaluate("location.pathname==='/accepted' && document.body.textContent.includes('no authentication performed')"),
                "Keyboard form submission did not reach fixture endpoint");
    await navigate("/unavailable");
    assert(await evaluate("document.querySelector('button').disabled && document.querySelector('[role=status]').textContent.includes('unavailable')"));
    const body=await evaluate("new URLSearchParams(new FormData(document.querySelector('form'))).toString()");
    assert.equal(await post(body),503);
    for(const width of [900,320]) {
        await cmd("Emulation.setDeviceMetricsOverride",{width,height:760,deviceScaleFactor:1,mobile:false});
        await navigate("/options");
        const buttons=await evaluate(`Array.from(document.querySelectorAll("button"),b=>{
            const r=b.getBoundingClientRect(),s=getComputedStyle(b);
            return {text:b.textContent,disabled:b.disabled,method:b.form.method,action:b.form.action,
                fits:r.left>=0 && r.right<=innerWidth && document.documentElement.scrollWidth<=innerWidth,
                height:r.height,style:s.getPropertyValue("--gc-control-lg").trim()};
        })`);
        assert.deepEqual(buttons.map(b=>b.text),["Sign in with Identity","Sign in with email and password"]);
        assert.deepEqual(buttons.map(b=>b.action),[base+"/auth/identity/start",base+"/auth/identity/email"]);
        assert(buttons.every(b=>!b.disabled && b.method==="post" && b.fits && b.style));
        assert(buttons[0].height>=44);
        assert(await evaluate("document.querySelectorAll('input').length===2 && Array.from(document.querySelectorAll('input')).every(x=>x.type==='hidden' && x.name==='csrf_token')"));
        await key("Tab","Tab",9);
        assert(await evaluate("document.activeElement===document.querySelectorAll('button')[0]"));
        await key("Tab","Tab",9);
        assert(await evaluate("document.activeElement===document.querySelectorAll('button')[1] && getComputedStyle(document.activeElement).outlineStyle!=='none'"));
    }
    const emailPath="/auth/identity/email";
    const secondaryBody=await evaluate("new URLSearchParams(new FormData(document.querySelectorAll('form')[1])).toString()");
    assert.equal(await post("csrf_token=invalid",base,true,emailPath),403);
    assert.equal(await post(secondaryBody,base,false,emailPath),403);
    assert.equal(await post(secondaryBody,"https://unregistered.example.invalid",true,emailPath),403);
    assert.equal(await post(secondaryBody+"&password=synthetic",base,true,emailPath),403);
    await cmd("Input.dispatchKeyEvent",{type:"rawKeyDown",key:"Enter",code:"Enter",windowsVirtualKeyCode:13,nativeVirtualKeyCode:13});
    await cmd("Input.dispatchKeyEvent",{type:"char",key:"Enter",code:"Enter",text:"\r",unmodifiedText:"\r",windowsVirtualKeyCode:13,nativeVirtualKeyCode:13});
    await cmd("Input.dispatchKeyEvent",{type:"keyUp",key:"Enter",code:"Enter",windowsVirtualKeyCode:13,nativeVirtualKeyCode:13});
    await until(()=>evaluate("location.pathname==='/accepted-email' && document.body.textContent.includes('no authentication performed')"),
                "Secondary keyboard submission did not reach fixture endpoint");
    await navigate("/primary-only");
    assert(await evaluate("document.querySelectorAll('button').length===1 && document.querySelector('button').textContent==='Sign in with Identity'"));
    assert.equal(await post(secondaryBody,base,true,emailPath),403);
    await navigate("/options-unavailable");
    assert(await evaluate("document.querySelectorAll('button').length===2 && Array.from(document.querySelectorAll('button')).every(b=>b.disabled) && document.querySelector('[role=status]').textContent.includes('unavailable')"));
    assert.equal(await post(secondaryBody,base,true,emailPath),503);
    assert.equal(await post(secondaryBody),503);
    const personalPath="/auth/identity/personal", restrictedPath="/auth/identity/restricted";
    for(const width of [900,320]) {
        await cmd("Emulation.setDeviceMetricsOverride",{width,height:760,deviceScaleFactor:1,mobile:false});
        await navigate("/spaces");
        assert.equal(await evaluate("document.querySelector('fieldset legend').textContent"),"Choose your Identity Space");
        const choices=await evaluate(`Array.from(document.querySelectorAll("fieldset button"),b=>{
            const r=b.getBoundingClientRect();
            return {text:b.textContent,action:b.form.action,method:b.form.method,
                height:r.height,disabled:b.disabled,fits:r.left>=0 && r.right<=innerWidth
                && document.documentElement.scrollWidth<=innerWidth};
        })`);
        assert.deepEqual(choices.map(b=>b.text),["Personal","Restricted"]);
        assert.deepEqual(choices.map(b=>b.action),[base+personalPath,base+restrictedPath]);
        assert(choices.every(b=>!b.disabled && b.method==="post" && b.height>=44 && b.fits));
        assert(await evaluate("document.querySelectorAll('input').length===2 && Array.from(document.querySelectorAll('input')).every(x=>x.type==='hidden' && x.name==='csrf_token')"));
        await key("Tab","Tab",9);
        assert(await evaluate("document.activeElement===document.querySelectorAll('button')[0] && getComputedStyle(document.activeElement).outlineStyle!=='none'"));
        await key("Tab","Tab",9);
        assert(await evaluate("document.activeElement===document.querySelectorAll('button')[1] && getComputedStyle(document.activeElement).outlineStyle!=='none'"));
    }
    const spaceBody=await evaluate("new URLSearchParams(new FormData(document.querySelectorAll('form')[1])).toString()");
    for(const path of [personalPath,restrictedPath]) {
        assert.equal(await post("csrf_token=invalid",base,true,path),403);
        assert.equal(await post(spaceBody,base,false,path),403);
        assert.equal(await post(spaceBody,"https://unregistered.example.invalid",true,path),403);
        assert.equal(await post(spaceBody+"&issuer=synthetic",base,true,path),403);
        assert.equal(await post(spaceBody+"&password=synthetic",base,true,path),403);
    }
    assert.equal(await post(spaceBody,base,true,"/auth/identity/unknown"),404);
    assert.equal(await post(spaceBody),403);
    await cmd("Input.dispatchKeyEvent",{type:"rawKeyDown",key:"Enter",code:"Enter",windowsVirtualKeyCode:13,nativeVirtualKeyCode:13});
    await cmd("Input.dispatchKeyEvent",{type:"char",key:"Enter",code:"Enter",text:"\r",unmodifiedText:"\r",windowsVirtualKeyCode:13,nativeVirtualKeyCode:13});
    await cmd("Input.dispatchKeyEvent",{type:"keyUp",key:"Enter",code:"Enter",windowsVirtualKeyCode:13,nativeVirtualKeyCode:13});
    await until(()=>evaluate("location.pathname==='/accepted-restricted' && document.body.textContent.includes('Restricted space selected; no authentication performed')"),
                "Restricted space keyboard submission did not reach its own endpoint");
    assert.equal((await fetch(base+"/accepted-personal",{headers:{Cookie:"fixture_session="+cookie.value}})).status,403);
    await navigate("/spaces");
    await key("Tab","Tab",9);
    assert(await evaluate("document.activeElement===document.querySelectorAll('button')[0]"));
    await cmd("Input.dispatchKeyEvent",{type:"rawKeyDown",key:"Enter",code:"Enter",windowsVirtualKeyCode:13,nativeVirtualKeyCode:13});
    await cmd("Input.dispatchKeyEvent",{type:"char",key:"Enter",code:"Enter",text:"\r",unmodifiedText:"\r",windowsVirtualKeyCode:13,nativeVirtualKeyCode:13});
    await cmd("Input.dispatchKeyEvent",{type:"keyUp",key:"Enter",code:"Enter",windowsVirtualKeyCode:13,nativeVirtualKeyCode:13});
    await until(()=>evaluate("location.pathname==='/accepted-personal' && document.body.textContent.includes('Personal space selected; no authentication performed')"),
                "Personal space keyboard submission did not reach its own endpoint");
    assert.equal((await fetch(base+"/accepted-restricted",{headers:{Cookie:"fixture_session="+cookie.value}})).status,403);
    await navigate("/primary-only");
    assert.equal(await post(spaceBody,base,true,personalPath),403);
    assert.equal(await post(spaceBody,base,true,restrictedPath),403);
    await navigate("/spaces-unavailable");
    assert(await evaluate("document.querySelectorAll('button').length===2 && Array.from(document.querySelectorAll('button')).every(b=>b.disabled) && document.querySelector('[role=status]').textContent.includes('unavailable')"));
    for(const path of [personalPath,restrictedPath]) assert.equal(await post(spaceBody,base,true,path),503);
    console.log("Browser fixture passed: legacy, dual-option and identity-space layout, keyboard selection, CSRF and unavailable/unqualified route denial; no authentication performed.");
} catch(error) {
    console.error("Fixture HTTP observations",JSON.stringify(observed.slice(-12)));
    throw error;
} finally {
    for(const task of pending.values()){clearTimeout(task.timer);task.reject(Error("Browser closed"));}
    socket?.close();
    for(const child of [browser,server]) {
        if(!child || child.exitCode!==null) continue;
        child.kill("SIGTERM");
        await Promise.race([once(child,"exit"),delay(2000)]);
        if(child.exitCode===null && child.signalCode===null){child.kill("SIGKILL");await once(child,"exit");}
    }
    // Chromium subprocesses may briefly finish writing the disposable profile
    // after the parent exits. Retry transient filesystem cleanup only, bounded;
    // persistent cleanup failures and all test assertion failures remain fatal.
    await rm(profile,{recursive:true,force:true,maxRetries:5,retryDelay:200});
}
