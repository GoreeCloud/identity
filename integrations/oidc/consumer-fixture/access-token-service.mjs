// Disposable test service for the access-token profile. Never deploy this fixture.
// Secrets and tokens arrive on stdin. Replies never contain a token.
import { createInterface } from "node:readline";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { AccessDenied, connectAccessTokenVerifier } from "./access-token.mjs";
import { loadKey } from "./signed-client-key.mjs";

const lines = createInterface({ input: process.stdin, crlfDelay: Infinity })[Symbol.asyncIterator]();
const reply = value => process.stdout.write(JSON.stringify(value) + "\n");
const config = JSON.parse((await lines.next()).value);
assert.match(config.issuer, /^https:\/\/127\.0\.0\.1:18765\/realms\/identity-access-[a-z]+-ci$/);
if (config.key) config.key = await loadKey(await readFile(config.key, "utf8"));
const verifier = await connectAccessTokenVerifier(config);
reply({ ready: true });
for await (const line of lines) {
    const { token, scope, online } = JSON.parse(line);
    try {
        reply({ ok: true, principal: await (online ? verifier.verifyOnline : verifier.verify)(token, scope) });
    } catch (error) {
        if (!(error instanceof AccessDenied)) throw error;
        reply({ ok: false, code: error.code, status: error.status, reason: error.reason });
    }
}
