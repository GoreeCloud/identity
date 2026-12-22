import { test } from "node:test";
import assert from "node:assert/strict";
import { SignJWT, createLocalJWKSet, exportJWK, generateKeyPair } from "jose";
import { AccessDenied, PROFILE, connectAccessTokenVerifier, createAccessTokenVerifier } from "./access-token.mjs";

const issuer = "https://identity.example.invalid/realms/personal";
const scope = "mesh.status.read";
const { publicKey, privateKey } = await generateKeyPair("RS256");
const stranger = await generateKeyPair("RS256");
const jwk = { ...await exportJWK(publicKey), kid: "current", use: "sig", alg: "RS256" };
const keys = createLocalJWKSet({ keys: [jwk] });
const callers = { "mesh-desktop": "person", "relay-worker": "service" };
const seconds = Math.floor(Date.now() / 1000);
const person = { iss: issuer, aud: "mesh-api", sub: "subject-1", client_id: "mesh-desktop", azp: "mesh-desktop",
    scope: "openid " + scope, jti: "token-1", iat: seconds, exp: seconds + 300, auth_time: seconds - 60 };
const { auth_time: _, ...withoutLogin } = person;
const service = { ...withoutLogin, sub: "subject-2", client_id: "relay-worker", azp: "relay-worker", scope };
const sign = (claims, header = {}, key = privateKey) =>
    new SignJWT(claims).setProtectedHeader({ alg: "RS256", typ: "at+jwt", kid: "current", ...header }).sign(key);
const make = options => createAccessTokenVerifier({ issuer, audience: "mesh-api", callers, keys, ...options });
const denied = (code, reason) => error => {
    assert(error instanceof AccessDenied);
    assert.deepEqual([error.code, error.reason], [code, reason]);
    assert.equal(error.status, { invalid_token: 401, insufficient_scope: 403, temporarily_unavailable: 503 }[code]);
    return true;
};
const live = claims => ({ active: true, iss: claims.iss, sub: claims.sub, client_id: claims.client_id, jti: claims.jti, scope: claims.scope });

test("accepts a person and a service account and tells them apart", async () => {
    const result = await make().verify(await sign(person), scope);
    assert.deepEqual({ ...result, scopes: [...result.scopes] }, { issuer, subject: "subject-1", clientId: "mesh-desktop",
        callerType: "person", intermediary: false, scopes: ["openid", scope], tokenId: "token-1", expiresAt: person.exp });
    assert.equal((await make().verify(await sign(service), scope)).callerType, "service");
    assert.equal((await make().verify(await sign({ ...person, aud: ["mesh-api"] }), scope)).subject, "subject-1");
});

// Each case changes one thing in an otherwise accepted token.
const refusals = {
    "wrong issuer": [{ iss: "https://identity.example.invalid/realms/restricted" }, {}, "ERR_JWT_CLAIM_VALIDATION_FAILED:iss"],
    "wrong audience": [{ aud: "relay-api" }, {}, "ERR_JWT_CLAIM_VALIDATION_FAILED:aud"],
    "missing audience": [{ aud: undefined }, {}, "ERR_JWT_CLAIM_VALIDATION_FAILED:aud"],
    "several audiences": [{ aud: ["mesh-api", "relay-api"] }, {}, "multiple_audiences"],
    "ID token type": [{}, { typ: "JWT" }, "ERR_JWT_CLAIM_VALIDATION_FAILED:typ"],
    "missing type": [{}, { typ: undefined }, "ERR_JWT_CLAIM_VALIDATION_FAILED:typ"],
    "expired": [{ iat: seconds - 200, exp: seconds - 6 }, {}, "ERR_JWT_EXPIRED:exp"],
    "missing expiry": [{ exp: undefined }, {}, "ERR_JWT_CLAIM_VALIDATION_FAILED:exp"],
    "excessive lifetime": [{ exp: seconds + 301 }, {}, "lifetime"],
    "old but unexpired": [{ iat: seconds - 306, exp: seconds + 60 }, {}, "ERR_JWT_EXPIRED:iat"],
    "issued in the future": [{ iat: seconds + 60, exp: seconds + 120 }, {}, "ERR_JWT_CLAIM_VALIDATION_FAILED:iat"],
    "unknown key ID": [{}, { kid: "retired" }, "ERR_JWKS_NO_MATCHING_KEY"],
    "unregistered client": [{ client_id: "other-app", azp: "other-app" }, {}, "unregistered_client"],
    "inherited property as client": [{ client_id: "constructor", azp: "constructor" }, {}, "unregistered_client"],
    "conflicting client": [{ azp: "relay-worker" }, {}, "client_mismatch"],
    "person's client without a sign-in": [{ auth_time: undefined }, {}, "caller_type"],
    "sender-bound token": [{ cnf: { jkt: "thumbprint" } }, {}, "sender_constrained"],
    "delegated token": [{ act: { sub: "someone-else" } }, {}, "delegated"],
    "empty subject": [{ sub: "" }, {}, "claims"],
    "missing token ID": [{ jti: undefined }, {}, "ERR_JWT_CLAIM_VALIDATION_FAILED:jti"],
};
for (const [name, [claims, header, reason]] of Object.entries(refusals)) {
    test("refuses: " + name, async () => {
        await assert.rejects(make().verify(await sign({ ...person, ...claims }, header), scope), denied("invalid_token", reason));
    });
}

test("refuses a service client whose token carries a person's sign-in", async () => {
    await assert.rejects(make().verify(await sign({ ...service, auth_time: seconds }), scope), denied("invalid_token", "caller_type"));
});

test("accepts an exchanged token only from a listed intermediary and keeps the caller's identity", async () => {
    const exchanged = { ...person, aud: "wardveil-api", client_id: "mesh-api", azp: "mesh-api", scope: "wardveil.status.read" };
    const owner = callers => make({ audience: "wardveil-api", callers });
    const listed = owner({ "mesh-api": "intermediary", "mesh-desktop": "person" });
    const result = await listed.verify(await sign(exchanged), "wardveil.status.read");
    assert.deepEqual([result.subject, result.clientId, result.callerType, result.intermediary], ["subject-1", "mesh-api", "person", true]);
    const { auth_time: _, ...worker } = exchanged;
    assert.equal((await listed.verify(await sign(worker), "wardveil.status.read")).callerType, "service");
    await assert.rejects(owner({ "mesh-desktop": "person" }).verify(await sign(exchanged), "wardveil.status.read"), denied("invalid_token", "unregistered_client"));
    // The caller's original token is for Mesh. It must not work at the owner, nor the reverse.
    await assert.rejects(listed.verify(await sign(person), scope), denied("invalid_token", "ERR_JWT_CLAIM_VALIDATION_FAILED:aud"));
    await assert.rejects(make().verify(await sign(exchanged), "wardveil.status.read"), denied("invalid_token", "ERR_JWT_CLAIM_VALIDATION_FAILED:aud"));
});

test("refuses a foreign key, tampering, other algorithms, malformed and oversized input", async () => {
    await assert.rejects(make().verify(await sign(person, {}, stranger.privateKey), scope), denied("invalid_token", "ERR_JWS_SIGNATURE_VERIFICATION_FAILED"));
    const parts = (await sign(person)).split(".");
    const encode = value => Buffer.from(JSON.stringify(value)).toString("base64url");
    await assert.rejects(make().verify([parts[0], encode({ ...person, sub: "attacker" }), parts[2]].join("."), scope), denied("invalid_token", "ERR_JWS_SIGNATURE_VERIFICATION_FAILED"));
    const unsigned = encode({ alg: "none", typ: "at+jwt" }) + "." + encode(person) + ".";
    await assert.rejects(make().verify(unsigned, scope), denied("invalid_token", "ERR_JOSE_ALG_NOT_ALLOWED"));
    // The public key must never work as a shared HMAC secret.
    const shared = await new SignJWT(person).setProtectedHeader({ alg: "HS256", typ: "at+jwt", kid: "current" }).sign(Buffer.from(jwk.n, "base64url"));
    await assert.rejects(make().verify(shared, scope), denied("invalid_token", "ERR_JOSE_ALG_NOT_ALLOWED"));
    await assert.rejects(make().verify("not-a-token", scope), denied("invalid_token", "ERR_JWS_INVALID"));
    for (const value of ["", undefined, null, 7, "x".repeat(PROFILE.maxTokenBytes + 1)]) {
        await assert.rejects(make().verify(value, scope), denied("invalid_token", "size"));
    }
});

test("requires the exact scope, not a prefix or a lookalike", async () => {
    for (const granted of ["openid", "mesh.status", "mesh.status.read.all", "xmesh.status.read"]) {
        await assert.rejects(make().verify(await sign({ ...person, scope: granted }), scope), denied("insufficient_scope", "scope"));
    }
    for (const missing of [undefined, "", "a b"]) await assert.rejects(make().verify(await sign(person), missing), TypeError);
});

test("reports a key outage as unavailable, not as a bad token", async () => {
    const broken = make({ keys: async () => { throw new TypeError("fetch failed"); } });
    await assert.rejects(broken.verify(await sign(person), scope), denied("temporarily_unavailable", "keys"));
});

test("applies five seconds of clock tolerance and no more", async () => {
    const token = await sign(person);
    const at = offset => make({ now: () => new Date((person.exp + offset) * 1000) });
    assert.equal((await at(4).verify(token, scope)).subject, "subject-1");
    await assert.rejects(at(6).verify(token, scope), AccessDenied);
});

test("online verification refuses revoked, mismatched, reduced and unavailable answers", async () => {
    const token = await sign(person);
    const online = answer => make({ introspect: async () => answer }).verifyOnline(token, scope);
    assert.equal((await online(live(person))).subject, "subject-1");
    for (const answer of [{ active: false }, { ...live(person), active: "true" }, undefined]) {
        await assert.rejects(online(answer), denied("invalid_token", "inactive"));
    }
    for (const change of [{ iss: "https://other.example.invalid" }, { sub: "subject-2" }, { client_id: "relay-worker" }, { jti: "token-2" }]) {
        await assert.rejects(online({ ...live(person), ...change }), denied("invalid_token", "introspection_mismatch"));
    }
    await assert.rejects(online({ ...live(person), scope: "openid" }), denied("insufficient_scope", "scope"));
    const outage = make({ introspect: async () => { throw new Error("offline"); } });
    await assert.rejects(outage.verifyOnline(token, scope), denied("temporarily_unavailable", "introspection"));
    await assert.rejects(make().verifyOnline(token, scope), TypeError);
});

test("online verification never sends a locally refused token to Identity", async () => {
    let calls = 0;
    const verifier = make({ introspect: async () => { calls += 1; return live(person); } });
    await assert.rejects(verifier.verifyOnline(await sign({ ...person, aud: "relay-api" }), scope), AccessDenied);
    assert.equal(calls, 0);
});

test("refuses unsafe configuration before any network use", async () => {
    assert.throws(() => make({ callers: {} }), TypeError);
    assert.throws(() => make({ callers: { "mesh-desktop": "admin" } }), TypeError);
    const base = { issuer, audience: "mesh-api", secret: "synthetic", callers };
    await assert.rejects(connectAccessTokenVerifier({ ...base, keyCacheSeconds: 301 }), RangeError);
    await assert.rejects(connectAccessTokenVerifier({ ...base, keyCooldownSeconds: 31 }), RangeError);
    await assert.rejects(connectAccessTokenVerifier({ ...base, issuer: "http://identity.example.invalid/realms/personal" }), TypeError);
});
