// Disposable HTTPS transport qualification only. Never deploy.
import assert from "node:assert/strict";
import {createServer} from "node:https";
import {readFileSync} from "node:fs";
import {resolve} from "node:path";
import {pathToFileURL} from "node:url";
import {execFileSync} from "node:child_process";

const root=resolve(process.argv[2]);
const pin="0719babf505fbad27e70a268ffb3d84dbf6c9f42";
assert.equal(execFileSync("git",["-C",root,"rev-parse","HEAD"],{encoding:"utf8"}).trim(),pin);
assert.equal(execFileSync("git",["-C",root,"status","--porcelain","--untracked-files=no"],{encoding:"utf8"}).trim(),"");
const {createIdentityRequestBoundary}=await import(pathToFileURL(resolve(root,"server/identity/request-boundary.mjs")));
let raw="";
for await(const chunk of process.stdin){raw+=chunk;if(raw.length>8192)throw Error("Invalid fixture input");}
const input=JSON.parse(raw);
assert.equal(input.issuer,"https://127.0.0.1:18765/realms/identity-ci");
assert.equal(input.clientId,"dynamic-website-ci");
let origin,handle;
const server=createServer({key:readFileSync(input.key),cert:readFileSync(input.cert),maxHeaderSize:8192},async(req,res)=>{
    const deny=(status)=>{res.writeHead(status,{"Cache-Control":"no-store","Connection":"close"});res.end();};
    try{
        if(!handle || req.socket.remoteAddress!=="127.0.0.1" || req.headers.host!==new URL(origin).host)return deny(400);
        if(Object.keys(req.headers).some(k=>k==="forwarded"||k.startsWith("x-forwarded-")))return deny(400);
        const target=req.url;
        if(typeof target!=="string"||target.length>8192||!/^\/[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*(?:\?[^#\s]*)?$/.test(target))return deny(400);
        const url=new URL(origin+target);
        if(url.href!==origin+target)return deny(400);
        const parts=[];let size=0;
        for await(const chunk of req){size+=chunk.length;if(size>1024)return deny(413);parts.push(chunk);}
        if(size&&req.method!=="POST")return deny(400);
        const headers=new Headers();
        for(const name of ["cookie","origin","content-type"]){
            if(req.headers[name]!==undefined)headers.set(name,req.headers[name]);
        }
        const response=await handle(new Request(url,{method:req.method,headers,
            ...(req.method==="POST"?{body:Buffer.concat(parts)}:{})}));
        const out=Object.fromEntries(response.headers);
        delete out["set-cookie"];
        if(response.headers.getSetCookie().length)out["set-cookie"]=response.headers.getSetCookie();
        res.writeHead(response.status,out);
        res.end(req.method==="HEAD"?undefined:Buffer.from(await response.arrayBuffer()));
    }catch{if(!res.headersSent)deny(400);else res.destroy();}
});
server.requestTimeout=10000;
server.headersTimeout=5000;
server.setTimeout(15000,socket=>socket.destroy());
await new Promise((ok,fail)=>{server.once("error",fail);server.listen(0,"127.0.0.1",ok);});
origin="https://127.0.0.1:"+server.address().port;
handle=await createIdentityRequestBoundary({origin,issuer:input.issuer,clientId:input.clientId,
    clientSecret:input.clientSecret,authorize:(p,action)=>p.issuer===input.issuer&&p.subject===input.subject&&action==="private:status:read"});
console.log(origin);
