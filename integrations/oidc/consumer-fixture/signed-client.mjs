// Makes client assertions for tools/signed_client_fixture.py. Test use only.
// Keys exist only in this process. jose and oauth4webapi do all cryptography.
import { createInterface } from "node:readline";
import { calculateJwkThumbprint, exportJWK, generateKeyPair, SignJWT, UnsecuredJWT } from "jose";
import * as oauth from "oauth4webapi";
import { readFile } from "node:fs/promises";
import { loadKey } from "./signed-client-key.mjs";

const keys = new Map();
const actions = {
    async key({ name, alg = "ES256" }) {
        const pair = await generateKeyPair(alg, { extractable: true });
        const jwk = await exportJWK(pair.publicKey);
        const kid = await calculateJwkThumbprint(jwk);
        keys.set(name, { ...pair, kid });
        return { public: { ...jwk, kid, alg, use: "sig" } };
    },
    // Uses a key file made by client-key.
    async load({ name, file }) {
        const { key: privateKey, kid } = await loadKey(await readFile(file, "utf8"));
        keys.set(name, { privateKey, kid });
        return { kid };
    },
    // Signs exactly what it is given, so that wrong assertions can be made too.
    async sign({ name, claims, header = {} }) {
        const { privateKey, kid } = keys.get(name);
        return { jwt: await new SignJWT(claims).setProtectedHeader({ alg: "ES256", typ: "JWT", kid, ...header }).sign(privateKey) };
    },
    // Uses the public key as if it were a shared secret.
    async confuse({ name, claims }) {
        const { publicKey, kid } = keys.get(name);
        const secret = new TextEncoder().encode(JSON.stringify(await exportJWK(publicKey)));
        return { jwt: await new SignJWT(claims).setProtectedHeader({ alg: "HS256", typ: "JWT", kid }).sign(secret) };
    },
    async unsigned({ claims }) {
        return { jwt: new UnsecuredJWT(claims).encode() };
    },
    // The maintained library's own sign-in, from discovery to token.
    async grant({ name, issuer, clientId, scope }) {
        const { privateKey, kid } = keys.get(name);
        const url = new URL(issuer), client = { client_id: clientId };
        const server = await oauth.processDiscoveryResponse(url, await oauth.discoveryRequest(url));
        const response = await oauth.clientCredentialsGrantRequest(server, client, oauth.PrivateKeyJwt({ key: privateKey, kid }), new URLSearchParams({ scope }));
        return { token: (await oauth.processClientCredentialsResponse(server, client, response)).access_token };
    },
};

for await (const line of createInterface({ input: process.stdin })) {
    const { do: action, ...input } = JSON.parse(line);
    // The fixture's shared runner sends its configuration first.
    process.stdout.write(JSON.stringify(action ? await actions[action](input) : { ready: true }) + "\n");
}
