import { readFileSync } from "node:fs";
import { webcrypto, createHash } from "node:crypto";
import { runInNewContext } from "node:vm";
import { test } from "node:test";
import assert from "node:assert/strict";

const html = readFileSync(new URL("../engines/keycloak/services/src/main/resources/org/keycloak/protocol/oidc/endpoints/login-status-iframe.ftl", import.meta.url), "utf8");
const script = html.match(/<script type="module">([\s\S]+?)<\/script>/)[1];
const trusted = "https://client.example.invalid";
const foreign = "https://foreign.example.invalid";
const state = "synthetic-session";
const hashed = createHash("sha384").update(state).digest("base64url");

function fixture({ secure = true, crypto = webcrypto, cookie = "", fetchOk = true, failFetch = false, storage = true, failDigest = false } = {}) {
  let listener, requests = 0, reads = 0;
  const replies = [];
  const document = { get cookie() { reads++; return cookie; }, hasStorageAccess: async () => storage,
    requestStorageAccess: async () => { throw new Error("denied"); } };
  const context = { window: { isSecureContext: secure, addEventListener(type, fn) { assert.equal(type, "message"); listener = fn; } },
    crypto: failDigest ? { subtle: { digest: async () => { throw new Error("digest failed"); } } } : crypto,
    document, URL, Uint8Array, TextEncoder, btoa,
    location: { origin: "https://identity.example.invalid", pathname: "/iframe" },
    fetch: async url => { requests++; if (failFetch) throw new Error("network failed"); return { ok: fetchOk && url.searchParams.get("origin") === trusted }; } };
  runInNewContext(script, context);
  const message = async (data = "native-ci " + state, origin = trusted, source = { postMessage(status, target) { replies.push({ status, target }); } }) => {
    await listener({ data, origin, source });
    return replies.at(-1)?.status;
  };
  return { message, replies, requests: () => requests, reads: () => reads };
}
test("native digest recognizes a matching session and rejects foreign origins", async () => {
  const f = fixture({ cookie: "KEYCLOAK_SESSION=" + hashed });
  assert.equal(await f.message(), "unchanged");
  assert.equal(await f.message("native-ci wrong"), "changed");
  assert.equal(await f.message("native-ci " + state, foreign), "error");
  assert.equal(await f.message("other-client " + state), "error");
  assert.equal(f.requests(), 1);
  assert.equal(f.replies.at(-1).target, trusted);
});
test("missing cookie cannot bypass the initialized client and origin boundary", async () => {
  const f = fixture();
  assert.equal(await f.message("native-ci "), "unchanged");
  assert.equal(await f.message(), "changed");
  assert.equal(await f.message("native-ci ", foreign), "error");
  assert.equal(await f.message("other-client "), "error");
  assert.equal(f.requests(), 1);
  assert.equal(f.reads(), 2);
});
test("insecure context and missing native digest fail closed before network/storage access", async () => {
  for (const f of [fixture({ secure: false }), fixture({ crypto: null }), fixture({ crypto: {} })]) {
    assert.equal(await f.message(), "error");
    assert.equal(f.requests(), 0);
    assert.equal(f.reads(), 0);
  }
});
test("storage, initialization and digest errors never imply unchanged", async () => {
  for (const f of [fixture({ storage: false }), fixture({ fetchOk: false }), fixture({ failFetch: true }),
    fixture({ failDigest: true, cookie: "KEYCLOAK_SESSION=" + hashed })]) {
    assert.equal(await f.message(), "error");
  }
});
test("invalid messages, opaque origin and absent source are ignored", async () => {
  const f = fixture();
  await f.message(123); await f.message("malformed"); await f.message("native-ci ", "null"); await f.message("native-ci ", trusted, null);
  assert.equal(f.replies.length, 0);
  assert.equal(f.requests(), 0);
});
test("legacy cookie format stays compatible on a secure context", async () => {
  const f = fixture({ cookie: "KEYCLOAK_SESSION=realm/user/" + state });
  assert.equal(await f.message(), "unchanged");
  assert.equal(await f.message("native-ci other"), "changed");
});
