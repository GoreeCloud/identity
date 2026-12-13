// Single-session disposable HTTPS relying party. Never deploy this fixture.
import * as oidc from "openid-client";
import { createServer } from "node:https";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { timingSafeEqual } from "node:crypto";

const input = JSON.parse(readFileSync(0, "utf8"));
assert.match(input.issuer, /^https:\/\/127\.0\.0\.1:18765\/realms\/identity-ci$/);
assert.equal(input.clientId, "consumer-web-ci");
const config = await oidc.discovery(new URL(input.issuer), input.clientId,
    {id_token_signed_response_alg:"RS256"}, oidc.ClientSecretBasic(input.secret),
    {execute:[oidc.enableNonRepudiationChecks],timeout:10});
assert.equal(config.serverMetadata().issuer,input.issuer);
for (const name of ["authorization_endpoint","token_endpoint","jwks_uri","userinfo_endpoint"]) {
    const endpoint=new URL(config.serverMetadata()[name]);
    assert.equal(endpoint.origin,new URL(input.issuer).origin);
    assert(endpoint.pathname.startsWith("/realms/identity-ci/"));
}
let origin, pending, authenticated;
const prelogin=oidc.randomState(), csrf=input.csrf;
const cookie=(name,value,maxAge)=>name+"="+value+"; Path=/; HttpOnly; Secure; SameSite=Lax"+(maxAge===0?"; Max-Age=0":"");
const matches=(a,b)=>typeof a==="string" && typeof b==="string" && Buffer.byteLength(a)===Buffer.byteLength(b) && timingSafeEqual(Buffer.from(a),Buffer.from(b));
function getCookie(req,name) {
    const values=(req.headers.cookie||"").split(";").map(x=>x.trim()).filter(x=>x.startsWith(name+"="));
    return values.length===1?values[0].slice(name.length+1):undefined;
}
function reply(res,status,body="",headers={}) {
    res.writeHead(status,{"Cache-Control":"no-store","Content-Type":"text/plain; charset=utf-8",
        "X-Content-Type-Options":"nosniff","Content-Security-Policy":"default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",...headers});
    res.end(body);
}
async function handle(req,res) {
    if(req.headers.host!==new URL(origin).host || !req.url.startsWith("/") || req.url.startsWith("//"))return reply(res,400);
    const url=new URL(req.url,origin);
    if(url.origin!==origin)return reply(res,400);
    if(req.method==="GET" && url.pathname==="/" && !url.search)
        return reply(res,200,input.form,{"Content-Type":"text/html; charset=utf-8","Set-Cookie":cookie("consumer_pre",prelogin)});
    if(req.method==="GET" && url.pathname==="/session" && !url.search) {
        if(!authenticated || !matches(getCookie(req,"consumer_session"),authenticated.session))return reply(res,401);
        return reply(res,200,JSON.stringify({issuer:input.issuer,sub:authenticated.subject}),{"Content-Type":"application/json"});
    }
    if(req.method==="POST" && url.pathname==="/auth/identity/start" && !url.search) {
        if(authenticated || !matches(getCookie(req,"consumer_pre"),prelogin) || req.headers.origin!==origin)return reply(res,403);
        if(req.headers["content-type"]!=="application/x-www-form-urlencoded" || !/^\d+$/.test(req.headers["content-length"]||"") || Number(req.headers["content-length"])>1024)return reply(res,400);
        let size=0; const parts=[];
        for await(const part of req){size+=part.length;if(size>1024)return reply(res,400);parts.push(part);}
        const values=new URLSearchParams(Buffer.concat(parts).toString("utf8"));
        if([...values.keys()].length!==1 || !matches(values.get("csrf_token"),csrf))return reply(res,403);
        const verifier=oidc.randomPKCECodeVerifier(), state=oidc.randomState(), nonce=oidc.randomNonce();
        pending={verifier,state,nonce,expires:Date.now()+120000};
        const target=oidc.buildAuthorizationUrl(config,{redirect_uri:origin+"/callback",scope:"openid",
            code_challenge:await oidc.calculatePKCECodeChallenge(verifier),code_challenge_method:"S256",state,nonce});
        return reply(res,303,"",{Location:target.href});
    }
    if(req.method==="GET" && url.pathname==="/callback") {
        if(!matches(getCookie(req,"consumer_pre"),prelogin) || !pending || pending.expires<Date.now())return reply(res,403);
        if(url.searchParams.getAll("state").length!==1 || !matches(url.searchParams.get("state"),pending.state))return reply(res,400);
        const tx=pending; pending=undefined;
        const tokens=await oidc.authorizationCodeGrant(config,url,{expectedState:tx.state,expectedNonce:tx.nonce,pkceCodeVerifier:tx.verifier});
        const claims=tokens.claims();
        assert(claims && typeof claims.sub==="string" && claims.sub.length>0);
        const info=await oidc.fetchUserInfo(config,tokens.access_token,claims.sub);
        assert.deepEqual(Object.keys(info).sort(),["sub"]);
        authenticated={session:oidc.randomState(),subject:claims.sub};
        return reply(res,303,"",{Location:"/session","Set-Cookie":[cookie("consumer_pre","",0),cookie("consumer_session",authenticated.session)]});
    }
    return reply(res,404);
}
const server=createServer({cert:readFileSync(input.cert),key:readFileSync(input.key)},(req,res)=>{
    handle(req,res).catch(()=>{if(!res.headersSent)reply(res,400);else res.destroy();});
});
server.requestTimeout=10000;
server.headersTimeout=10000;
server.listen(0,"127.0.0.1",()=>{origin="https://127.0.0.1:"+server.address().port;console.log(origin);});
