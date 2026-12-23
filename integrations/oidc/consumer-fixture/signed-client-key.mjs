// Reads a key file made by the client-key command. Test use only.
import { calculateJwkThumbprint, exportJWK, importPKCS8 } from "jose";

export async function loadKey(pem) {
    const { kty, crv, x, y } = await exportJWK(await importPKCS8(pem, "ES256", { extractable: true }));
    return { key: await importPKCS8(pem, "ES256"), kid: await calculateJwkThumbprint({ kty, crv, x, y }) };
}
