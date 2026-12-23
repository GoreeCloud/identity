// Reference checks for docs/SERVICE-ACCESS-TOKENS.md. Not a production SDK.
// jose and oauth4webapi do all cryptography and protocol parsing.
import { createRemoteJWKSet, errors, jwtVerify } from "jose";
import * as oauth from "oauth4webapi";

export const PROFILE = Object.freeze({
    algorithms: Object.freeze(["RS256"]), tokenType: "at+jwt",
    maxLifetimeSeconds: 300, clockToleranceSeconds: 5, maxTokenBytes: 8192,
    keyCacheSeconds: 300, keyCooldownSeconds: 30, timeoutSeconds: 5,
});
const STATUS = { invalid_token: 401, insufficient_scope: 403, temporarily_unavailable: 503 };
// An intermediary is another service that calls for someone else with an exchanged token.
const CALLER_TYPES = new Set(["person", "service", "intermediary"]);
// Anything outside this list, such as a failed key download, is an outage.
const TOKEN_ERRORS = [errors.JWTClaimValidationFailed, errors.JWTExpired, errors.JWTInvalid, errors.JWSInvalid,
    errors.JWSSignatureVerificationFailed, errors.JOSEAlgNotAllowed, errors.JOSENotSupported,
    errors.JWKSNoMatchingKey, errors.JWKSMultipleMatchingKeys];

export class AccessDenied extends Error {
    constructor(code, reason) {
        super(code);
        this.name = "AccessDenied";
        this.code = code;
        this.status = STATUS[code];
        this.reason = reason; // For the service's own log. Never contains token data.
    }
}
const refuse = reason => { throw new AccessDenied("invalid_token", reason); };
const text = value => typeof value === "string" && value.length > 0;

export function createAccessTokenVerifier({ issuer, audience, callers, keys, introspect, now = () => new Date() }) {
    if (!text(issuer) || !text(audience) || typeof keys !== "function") throw new TypeError("Incomplete verifier configuration");
    const registered = new Map(Object.entries(callers));
    if (!registered.size || [...registered.values()].some(type => !CALLER_TYPES.has(type))) throw new TypeError("Invalid caller registry");

    async function verify(token, requiredScope) {
        if (!text(requiredScope) || /\s/.test(requiredScope)) throw new TypeError("One required scope must be named");
        if (!text(token) || token.length > PROFILE.maxTokenBytes) refuse("size");
        let claims;
        try {
            ({ payload: claims } = await jwtVerify(token, keys, {
                algorithms: [...PROFILE.algorithms], typ: PROFILE.tokenType, issuer, audience,
                requiredClaims: ["exp", "iat", "sub", "jti", "client_id", "azp", "scope"],
                maxTokenAge: PROFILE.maxLifetimeSeconds, clockTolerance: PROFILE.clockToleranceSeconds, currentDate: now(),
            }));
        } catch (error) {
            if (TOKEN_ERRORS.some(type => error instanceof type)) refuse(error.claim ? `${error.code}:${error.claim}` : error.code);
            throw new AccessDenied("temporarily_unavailable", "keys");
        }
        // jose accepts a list that merely contains the audience. One token serves one service.
        if (Array.isArray(claims.aud) && claims.aud.length !== 1) refuse("multiple_audiences");
        if (claims.exp - claims.iat > PROFILE.maxLifetimeSeconds) refuse("lifetime");
        if (!text(claims.sub) || !text(claims.jti) || !text(claims.scope)) refuse("claims");
        // Sender-bound and delegated tokens need extra checks that this profile does not define.
        if ("cnf" in claims) refuse("sender_constrained");
        if ("act" in claims || "may_act" in claims) refuse("delegated");
        if (claims.client_id !== claims.azp) refuse("client_mismatch");
        const listed = registered.get(claims.client_id);
        if (!listed) refuse("unregistered_client");
        // Only a person's sign-in has an authentication time.
        const callerType = Number.isInteger(claims.auth_time) ? "person" : "service";
        const intermediary = listed === "intermediary";
        if (!intermediary && callerType !== listed) refuse("caller_type");
        const scopes = claims.scope.split(" ");
        if (!scopes.includes(requiredScope)) throw new AccessDenied("insufficient_scope", "scope");
        return Object.freeze({ issuer, subject: claims.sub, clientId: claims.client_id, callerType, intermediary,
            scopes: Object.freeze(scopes), tokenId: claims.jti, expiresAt: claims.exp });
    }

    // Offline checks first, then ask Identity whether the token is still live.
    async function verifyOnline(token, requiredScope) {
        if (typeof introspect !== "function") throw new TypeError("Online verification is not configured");
        const principal = await verify(token, requiredScope);
        let live;
        try {
            live = await introspect(token);
        } catch {
            throw new AccessDenied("temporarily_unavailable", "introspection");
        }
        if (live?.active !== true) refuse("inactive");
        if (live.iss !== issuer || live.sub !== principal.subject || live.client_id !== principal.clientId || live.jti !== principal.tokenId) refuse("introspection_mismatch");
        if (!text(live.scope) || !live.scope.split(" ").includes(requiredScope)) throw new AccessDenied("insufficient_scope", "scope");
        return principal;
    }
    return Object.freeze({ verify, verifyOnline });
}

// One verifier trusts exactly one issuer. Never choose the issuer from a token.
export async function connectAccessTokenVerifier({ issuer, audience, secret, key, callers, keyCacheSeconds = PROFILE.keyCacheSeconds, keyCooldownSeconds = PROFILE.keyCooldownSeconds }) {
    if (!(keyCacheSeconds > 0 && keyCacheSeconds <= PROFILE.keyCacheSeconds)) throw new RangeError("Key cache exceeds the profile");
    if (!(keyCooldownSeconds > 0 && keyCooldownSeconds <= PROFILE.keyCooldownSeconds)) throw new RangeError("Key cooldown exceeds the profile");
    const url = new URL(issuer);
    if (url.protocol !== "https:") throw new TypeError("Issuer must use HTTPS");
    const signal = () => AbortSignal.timeout(PROFILE.timeoutSeconds * 1000);
    const server = await oauth.processDiscoveryResponse(url, await oauth.discoveryRequest(url, { signal: signal() }));
    for (const name of ["jwks_uri", "introspection_endpoint"]) {
        if (!text(server[name]) || !server[name].startsWith(issuer + "/")) throw new TypeError("Endpoint outside the trusted issuer: " + name);
    }
    const client = { client_id: audience };
    // key is { key, kid }. A service uses its own key or a shared secret, never both.
    if (Boolean(key) === text(secret)) throw new TypeError("Exactly one credential is required");
    const authentication = key ? oauth.PrivateKeyJwt(key) : oauth.ClientSecretBasic(secret);
    return createAccessTokenVerifier({ issuer, audience, callers,
        keys: createRemoteJWKSet(new URL(server.jwks_uri), { timeoutDuration: PROFILE.timeoutSeconds * 1000,
            cacheMaxAge: keyCacheSeconds * 1000, cooldownDuration: keyCooldownSeconds * 1000 }),
        introspect: async token => oauth.processIntrospectionResponse(server, client,
            await oauth.introspectionRequest(server, client, authentication, token, { signal: signal() })),
    });
}
