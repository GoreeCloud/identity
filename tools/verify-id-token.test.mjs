import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
const verifier = fileURLToPath(new URL("./verify-id-token.mjs", import.meta.url));
const { publicKey, privateKey } = generateKeyPairSync("rsa", {modulusLength: 2048});
const jwks = {keys: [{...publicKey.export({format: "jwk"}), kid: "fixture", use: "sig"}]};
const expected = {jwks, issuer: "https://identity.example.invalid/realms/fixture", audience: "app-a", nonce: "fixture-transaction"};
const now = Math.floor(Date.now()/1000);
const claims = {iss: expected.issuer, aud: expected.audience, nonce: expected.nonce, sub: "synthetic-subject", exp: now+60, iat: now};
const encode = x => Buffer.from(JSON.stringify(x)).toString("base64url");
function token(overrides={}, alg="RS256") {
    const msg = encode({alg,kid:"fixture"})+"."+encode({...claims,...overrides});
    return msg+"."+sign("RSA-SHA256", Buffer.from(msg),privateKey).toString("base64url");
}
function run(value) {
    return spawnSync(process.execPath,[verifier],{input:JSON.stringify({...expected,token:value}),encoding:"utf8"});
}
test("accepts a correctly signed, transaction-bound ID token",()=>{
    const r=run(token());assert.equal(r.status,0);assert.equal(r.stdout,"synthetic-subject");
});
test("rejects incorrect issuer, audience, nonce, expiry, algorithm and signature",()=>{
    const t=token();const parts=t.split(".");
    const invalid=[token({iss:"https://other.example.invalid"}),token({aud:"app-b"}),token({nonce:"other"}),token({exp:now-1}),token({},"none"),parts[0]+"."+encode({...claims,sub:"tampered"})+"."+parts[2]];
    for (const value of invalid) assert.notEqual(run(value).status,0);
});
