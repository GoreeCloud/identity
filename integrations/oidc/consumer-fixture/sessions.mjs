// Bounded, ephemeral session state for the isolated qualification fixture.
// Not a production session store, protocol implementation or persistent SDK.
import { randomState, randomNonce, randomPKCECodeVerifier } from "openid-client";
import { timingSafeEqual } from "node:crypto";

export function matches(a,b) {
    return typeof a==="string" && typeof b==="string" &&
        Buffer.byteLength(a)===Buffer.byteLength(b) &&
        timingSafeEqual(Buffer.from(a),Buffer.from(b));
}

export class FixtureSessions {
    #prelogin = new Map();
    #sessions = new Map();
    #now;
    #limit;

    constructor({now=Date.now,limit=32}={}) {
        if (!Number.isSafeInteger(limit) || limit<1 || limit>128) throw new Error("Invalid fixture session limit");
        this.#now=now;
        this.#limit=limit;
    }
    #prune() {
        const now=this.#now();
        for (const map of [this.#prelogin,this.#sessions])
            for (const [key,value] of map)
                if(value.expires<=now) map.delete(key);
    }
    create({fresh=false, alternateAllowed=false, previous}={}) {
        if(typeof fresh!=="boolean" || typeof alternateAllowed!=="boolean" || (fresh && alternateAllowed)) throw new Error("Invalid authentication mode");
        this.#prune();
        // Replace only the pre-login record identified by this browser's cookie.
        // Never remove an authenticated session or a different browser's record.
        this.#prelogin.delete(previous);
        if(this.#prelogin.size+this.#sessions.size>=this.#limit) return null;
        const id=randomState(), csrf=randomState();
        this.#prelogin.set(id,{csrf,fresh,alternateAllowed,expires:this.#now()+120000});
        return {id,csrf};
    }
    begin(id,csrf,{alternate=false}={}) {
        this.#prune();
        const record=this.#prelogin.get(id);
        if(!record || !matches(csrf,record.csrf) || record.tx || typeof alternate!=="boolean" || (alternate && !record.alternateAllowed)) return null;
        const tx={verifier:randomPKCECodeVerifier(),state:randomState(),nonce:randomNonce(),fresh:record.fresh || alternate};
        record.tx=tx;
        return {...tx};
    }
    consume(id,state) {
        this.#prune();
        const record=this.#prelogin.get(id);
        if(!record || !record.tx) return {status:403};
        if(!matches(state,record.tx.state))return {status:400};
        const tx=record.tx;
        this.#prelogin.delete(id);
        return {status:200,tx};
    }
    establish(subject) {
        this.#prune();
        if(typeof subject!=="string" || !subject || this.#prelogin.size+this.#sessions.size>=this.#limit) return null;
        const id=randomState();
        this.#sessions.set(id,{subject,csrf:randomState(),expires:this.#now()+300000});
        return id;
    }
    subject(id) {
        this.#prune();
        return this.#sessions.get(id)?.subject;
    }
    logoutToken(id) {
        this.#prune();
        return this.#sessions.get(id)?.csrf;
    }
    terminate(id,csrf) {
        this.#prune();
        const record=this.#sessions.get(id);
        if(!record || !matches(record.csrf,csrf)) return false;
        return this.#sessions.delete(id);
    }
}
