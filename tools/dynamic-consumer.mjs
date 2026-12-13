// Isolated cross-repository qualification bridge; never a website or deployment.
import assert from "node:assert/strict";
import {createInterface} from "node:readline";
import {resolve} from "node:path";
import {pathToFileURL} from "node:url";
import {execFileSync} from "node:child_process";

const pin="704e04e1326458c455addbc5c885a8ffb67db44f";
const root=resolve(process.argv[2]);
assert.equal(execFileSync("git",["-C",root,"rev-parse","HEAD"],{encoding:"utf8"}).trim(),pin);
assert.equal(execFileSync("git",["-C",root,"status","--porcelain","--untracked-files=no"],{encoding:"utf8"}).trim(),"");
const {createIdentityClient}=await import(pathToFileURL(resolve(root,"server/identity/client.mjs")));
const {createSessionBoundary,createPrivateStatusDispatcher}=await import(pathToFileURL(resolve(root,"server/identity/session-boundary.mjs")));
const {dispatch:publicDispatch}=await import(pathToFileURL(resolve(root,"src/core.mjs")));
const lines=createInterface({input:process.stdin,crlfDelay:Infinity});
let client,sessions,privateStatus;
let offset=0, permit=true;
const path="/api/v1/private/status";
for await(const line of lines) {
    try {
        const input=JSON.parse(line);
        if(!client) {
            assert.equal(input.issuer,"https://127.0.0.1:18765/realms/identity-ci");
            assert.equal(input.redirectUri,"https://127.0.0.1:18770/callback");
            assert.equal(input.clientId,"dynamic-web-ci");
            assert(typeof input.authorizedSubject==="string" && input.authorizedSubject.length>0);
            const {authorizedSubject,issuer}=input;
            sessions=createSessionBoundary({issuer,capacity:8,now:()=>Date.now()+offset});
            privateStatus=createPrivateStatusDispatcher({sessions,authorize:(principal,action)=>
                permit && principal.issuer===issuer && principal.subject===authorizedSubject &&
                action==="private:status:read"});
            client=await createIdentityClient({...input,transactions:sessions.transactions});
            assert.equal(publicDispatch("GET",path).status,404);
            console.log(JSON.stringify({ok:true}));
        } else if(input.operation==="begin") {
            console.log(JSON.stringify({ok:true,url:await client.begin(input.binding,{fresh:input.fresh})}));
        } else if(input.operation==="finish") {
            const principal=await client.finish(input.binding,input.url);
            const session=sessions.establish(principal);
            assert(session);
            console.log(JSON.stringify({ok:true,principal,session}));
        } else if(input.operation==="status") {
            const result=await privateStatus(input.method,path,input.session);
            console.log(JSON.stringify({ok:true,status:result.status,body:result.body,
                noStore:result.headers["cache-control"]==="no-store"}));
        } else if(input.operation==="terminate") {
            console.log(JSON.stringify({ok:true,terminated:sessions.terminate(input.session)}));
        } else if(input.operation==="permission") {
            assert.equal(typeof input.permit,"boolean");
            permit=input.permit;
            console.log(JSON.stringify({ok:true}));
        } else if(input.operation==="expire") {
            offset=300001;
            console.log(JSON.stringify({ok:true}));
        } else throw Error("Invalid fixture operation");
    } catch { console.log(JSON.stringify({ok:false})); }
}
