// Fixture-only verification using Node's standard crypto; not a production OIDC SDK.
import { createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";

const { token, jwks, issuer, audience, nonce } = JSON.parse(readFileSync(0, "utf8"));
const parts = token.split(".");
assert.equal(parts.length, 3);
const [header, claims] = parts.slice(0, 2).map(p => JSON.parse(Buffer.from(p, "base64url").toString("utf8")));
assert.equal(header.alg, "RS256");
const keys = jwks.keys.filter(k => k.kid === header.kid && k.kty === "RSA" && k.use === "sig");
assert.equal(keys.length, 1);
assert(verify("RSA-SHA256", Buffer.from(parts[0] + "." + parts[1]), createPublicKey({key: keys[0], format: "jwk"}), Buffer.from(parts[2], "base64url")));
assert.equal(claims.iss, issuer);
assert.deepEqual(Array.isArray(claims.aud) ? claims.aud : [claims.aud], [audience]);
assert.equal(claims.azp ?? audience, audience);
assert.equal(claims.nonce, nonce);
assert(Number.isInteger(claims.exp) && claims.exp > Date.now() / 1000);
assert(Number.isInteger(claims.iat) && claims.iat <= Date.now() / 1000 + 30);
assert(typeof claims.sub === "string" && claims.sub.length > 0);
process.stdout.write(claims.sub);
