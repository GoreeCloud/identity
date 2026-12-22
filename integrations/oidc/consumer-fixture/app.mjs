// Bounded disposable HTTPS relying party. Never deploy this fixture.
import * as oidc from "openid-client";
import { createServer } from "node:https";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { FixtureSessions } from "./sessions.mjs";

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
let origin;
const sessions=new FixtureSessions();
assert.equal(input.form.split(input.csrf).length,2);
assert.equal(input.optionsForm.split(input.csrf).length,3);
const cookie=(name,value,maxAge)=>name+"="+value+"; Path=/; HttpOnly; Secure; SameSite=Lax"+(maxAge===0?"; Max-Age=0":"");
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
    if(req.method==="GET" && ["/","/reauthenticate","/options"].includes(url.pathname) && !url.search) {
        if(sessions.subject(getCookie(req,"consumer_session")))return reply(res,409);
        const alternateAllowed=url.pathname==="/options";
        const pre=sessions.create({fresh:url.pathname==="/reauthenticate",alternateAllowed,previous:getCookie(req,"consumer_pre")});
        if(!pre)return reply(res,503);
        return reply(res,200,(alternateAllowed?input.optionsForm:input.form).replaceAll(input.csrf,pre.csrf),{"Content-Type":"text/html; charset=utf-8","Set-Cookie":cookie("consumer_pre",pre.id)});
    }
    if(req.method==="GET" && url.pathname==="/session" && !url.search) {
        const subject=sessions.subject(getCookie(req,"consumer_session"));
        if(!subject)return reply(res,401);
        return reply(res,200,JSON.stringify({issuer:input.issuer,sub:subject}),{"Content-Type":"application/json"});
    }
    if(req.method==="GET" && url.pathname==="/sign-out" && !url.search) {
        const token=sessions.logoutToken(getCookie(req,"consumer_session"));
        if(!token)return reply(res,401);
        // Library-generated token has the base64url alphabet; never interpolate arbitrary input.
        assert(/^[A-Za-z0-9_-]+$/.test(token));
        return reply(res,200,'<form method="post" action="/sign-out"><input type="hidden" name="csrf_token" value="'+token+'"><button type="submit">Sign out of this application</button></form>',{"Content-Type":"text/html; charset=utf-8"});
    }
    if(req.method==="POST" && url.pathname==="/sign-out" && !url.search) {
        if(req.headers.origin!==origin)return reply(res,403);
        if(req.headers["content-type"]!=="application/x-www-form-urlencoded" || !/^\d+$/.test(req.headers["content-length"]||"") || Number(req.headers["content-length"])>1024)return reply(res,400);
        let size=0; const parts=[];
        for await(const part of req){size+=part.length;if(size>1024)return reply(res,400);parts.push(part);}
        const values=new URLSearchParams(Buffer.concat(parts).toString("utf8"));
        if([...values.keys()].length!==1 || !values.has("csrf_token"))return reply(res,403);
        if(!sessions.terminate(getCookie(req,"consumer_session"),values.get("csrf_token")))return reply(res,403);
        return reply(res,204,"",{"Set-Cookie":cookie("consumer_session","",0)});
    }
    if(req.method==="POST" && ["/auth/identity/start","/auth/identity/email"].includes(url.pathname) && !url.search) {
        if(req.headers.origin!==origin)return reply(res,403);
        if(sessions.subject(getCookie(req,"consumer_session")))return reply(res,409);
        if(req.headers["content-type"]!=="application/x-www-form-urlencoded" || !/^\d+$/.test(req.headers["content-length"]||"") || Number(req.headers["content-length"])>1024)return reply(res,400);
        let size=0; const parts=[];
        for await(const part of req){size+=part.length;if(size>1024)return reply(res,400);parts.push(part);}
        const values=new URLSearchParams(Buffer.concat(parts).toString("utf8"));
        if([...values.keys()].length!==1 || !values.has("csrf_token"))return reply(res,403);
        const tx=sessions.begin(getCookie(req,"consumer_pre"),values.get("csrf_token"),{alternate:url.pathname==="/auth/identity/email"});
        if(!tx)return reply(res,403);
        const {verifier,state,nonce,fresh}=tx;
        const target=oidc.buildAuthorizationUrl(config,{redirect_uri:origin+"/callback",scope:"openid",
            code_challenge:await oidc.calculatePKCECodeChallenge(verifier),code_challenge_method:"S256",state,nonce,
            ...(fresh?{prompt:"login",max_age:"0"}:{})});
        return reply(res,303,"",{Location:target.href});
    }
    if(req.method==="GET" && url.pathname==="/callback") {
        if(url.searchParams.getAll("state").length!==1)return reply(res,400);
        const result=sessions.consume(getCookie(req,"consumer_pre"),url.searchParams.get("state"));
        if(result.status!==200)return reply(res,result.status);
        const {tx}=result;
        const clearPre={"Set-Cookie":cookie("consumer_pre","",0)};
        if(sessions.subject(getCookie(req,"consumer_session")))return reply(res,409,"",clearPre);
        let subject;
        try {
            const tokens=await oidc.authorizationCodeGrant(config,url,{expectedState:tx.state,expectedNonce:tx.nonce,pkceCodeVerifier:tx.verifier,
                ...(tx.fresh?{maxAge:0}:{})});
            const claims=tokens.claims();
            assert(claims && typeof claims.sub==="string" && claims.sub.length>0);
            assert(Number.isSafeInteger(claims.auth_time) && claims.auth_time>0, "Missing authentication-time claim");
            const info=await oidc.fetchUserInfo(config,tokens.access_token,claims.sub);
            assert.deepEqual(Object.keys(info).sort(),["sub"]);
            subject=claims.sub;
        } catch {
            // Do not reflect provider error details, authorization codes or tokens.
            // The matched transaction is already consumed; require a new start.
            return reply(res,400,"Sign-in did not complete. Start again.",clearPre);
        }
        const session=sessions.establish(subject);
        if(!session)return reply(res,503,"",clearPre);
        return reply(res,303,"",{Location:"/session","Set-Cookie":[cookie("consumer_pre","",0),cookie("consumer_session",session)]});
    }
    return reply(res,404);
}
const server=createServer({cert:readFileSync(input.cert),key:readFileSync(input.key)},(req,res)=>{
    handle(req,res).catch(()=>{if(!res.headersSent)reply(res,400);else res.destroy();});
});
server.requestTimeout=10000;
server.headersTimeout=10000;
server.listen(0,"127.0.0.1",()=>{origin="https://127.0.0.1:"+server.address().port;console.log(origin);});
