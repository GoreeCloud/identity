// Isolated cross-repository qualification bridge; never a website or deployment.
import assert from "node:assert/strict";
import {createInterface} from "node:readline";
import {resolve} from "node:path";
import {pathToFileURL} from "node:url";
import {execFileSync} from "node:child_process";

const pin="68eaa8c34af4b330d20f32c0bc60ed2068f83b44";
const root=resolve(process.argv[2]);
assert.equal(execFileSync("git",["-C",root,"rev-parse","HEAD"],{encoding:"utf8"}).trim(),pin);
assert.equal(execFileSync("git",["-C",root,"status","--porcelain","--untracked-files=no"],{encoding:"utf8"}).trim(),"");
const {createIdentityClient}=await import(pathToFileURL(resolve(root,"server/identity/client.mjs")));
const lines=createInterface({input:process.stdin,crlfDelay:Infinity});
let client;
const records=new Map();
const transactions={
    async put(binding,tx) {
        for(const [key,value] of records)if(value.expiresAt<=Date.now())records.delete(key);
        if(!records.has(binding)&&records.size>=4)return false;
        records.set(binding,tx);return true;
    },
    async take(binding,state) {
        const tx=records.get(binding);
        if(!tx)return null;
        if(tx.expiresAt<=Date.now()){records.delete(binding);return null;}
        if(tx.state!==state)return null;
        records.delete(binding);return tx;
    }
};
for await(const line of lines) {
    try {
        const input=JSON.parse(line);
        if(!client) {
            assert.equal(input.issuer,"https://127.0.0.1:18765/realms/identity-ci");
            assert.equal(input.redirectUri,"https://127.0.0.1:18770/callback");
            assert.equal(input.clientId,"dynamic-web-ci");
            client=await createIdentityClient({...input,transactions});
            console.log(JSON.stringify({ok:true}));
        } else if(input.operation==="begin") {
            console.log(JSON.stringify({ok:true,url:await client.begin(input.binding,{fresh:input.fresh})}));
        } else if(input.operation==="finish") {
            console.log(JSON.stringify({ok:true,principal:await client.finish(input.binding,input.url)}));
        } else throw Error("Invalid fixture operation");
    } catch { console.log(JSON.stringify({ok:false})); }
}
