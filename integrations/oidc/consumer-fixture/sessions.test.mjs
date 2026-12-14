import { test } from "node:test";
import assert from "node:assert/strict";
import { FixtureSessions } from "./sessions.mjs";

test("independent pre-login and application sessions",()=>{
    const store=new FixtureSessions();
    const a=store.create(),b=store.create();
    assert.notEqual(a.id,b.id);
    assert.notEqual(a.csrf,b.csrf);
    assert.equal(store.begin(a.id,b.csrf),null);
    const ta=store.begin(a.id,a.csrf),tb=store.begin(b.id,b.csrf);
    assert.notEqual(ta.state,tb.state);
    assert.notEqual(ta.verifier,tb.verifier);
    assert.notEqual(ta.nonce,tb.nonce);
    assert.equal(store.begin(a.id,a.csrf),null);
    assert.equal(store.consume(a.id,tb.state).status,400);
    assert.equal(store.consume(undefined,ta.state).status,403);
    assert.equal(store.consume(a.id,ta.state).status,200);
    assert.equal(store.consume(a.id,ta.state).status,403);
    assert.equal(store.consume(b.id,tb.state).status,200);
    const sa=store.establish("synthetic-a"),sb=store.establish("synthetic-b");
    assert.notEqual(sa,sb);
    assert.equal(store.subject(sa),"synthetic-a");
    assert.equal(store.subject(sb),"synthetic-b");
    assert.equal(store.subject(a.id),undefined);
    assert.equal(store.subject("invalid"),undefined);
});
test("bounded capacity and expiration fail closed",()=>{
    let now=0;
    const store=new FixtureSessions({now:()=>now,limit:2});
    const a=store.create(),b=store.create();
    assert.equal(store.create(),null);
    assert.equal(store.establish("a"),null);
    const tx=store.begin(a.id,a.csrf);
    now=120000;
    assert.equal(store.consume(a.id,tx.state).status,403);
    assert.equal(store.begin(b.id,b.csrf),null);
    const session=store.establish("a");
    assert.equal(store.subject(session),"a");
    now+=300000;
    assert.equal(store.subject(session),undefined);
    assert(store.create());
});

test("local termination requires session-bound CSRF and preserves other sessions",()=>{
    let now=0;
    const store=new FixtureSessions({now:()=>now});
    const a=store.establish("synthetic-a"),b=store.establish("synthetic-b");
    const ta=store.logoutToken(a),tb=store.logoutToken(b);
    assert(ta && tb && ta!==tb);
    assert.equal(store.logoutToken(undefined),undefined);
    assert.equal(store.terminate(a,tb),false);
    assert.equal(store.terminate(undefined,ta),false);
    assert.equal(store.subject(a),"synthetic-a");
    assert.equal(store.terminate(a,ta),true);
    assert.equal(store.subject(a),undefined);
    assert.equal(store.terminate(a,ta),false);
    assert.equal(store.subject(b),"synthetic-b");
    const fresh=store.establish("synthetic-a");
    assert.notEqual(fresh,a);
    assert.notEqual(store.logoutToken(fresh),ta);
    assert.equal(store.terminate(fresh,ta),false);
    now+=300000;
    assert.equal(store.terminate(b,tb),false);
    assert.equal(store.logoutToken(b),undefined);
});

test("fresh authentication mode is bound to the one-time server transaction",()=>{
    const store=new FixtureSessions();
    const normal=store.create(), fresh=store.create({fresh:true});
    assert.equal(store.begin(normal.id,normal.csrf).fresh,false);
    const tx=store.begin(fresh.id,fresh.csrf);
    assert.equal(tx.fresh,true);
    tx.fresh=false;
    assert.equal(store.consume(fresh.id,tx.state).tx.fresh,true);
    assert.throws(()=>store.create({fresh:"true"}));
});

test("replacement pre-login cancels stale transactions but preserves independent users",()=>{
    const store=new FixtureSessions({limit:3});
    const a=store.create(),b=store.create(),c=store.establish("synthetic-c");
    const tx=store.begin(a.id,a.csrf),other=store.begin(b.id,b.csrf);
    assert.equal(store.create(),null);
    const replacement=store.create({previous:a.id});
    assert(replacement && replacement.id!==a.id);
    assert.equal(store.consume(a.id,tx.state).status,403);
    assert.equal(store.begin(replacement.id,a.csrf),null);
    assert(store.begin(replacement.id,replacement.csrf));
    assert.equal(store.consume(b.id,other.state).status,200);
    assert.equal(store.subject(c),"synthetic-c");
    assert(store.create({previous:c}));
    assert.equal(store.subject(c),"synthetic-c");
});

test("alternate route requires a server-authorized pre-login record",()=>{
    const store=new FixtureSessions();
    const normal=store.create(), allowed=store.create({alternateAllowed:true});
    assert.equal(store.begin(normal.id,normal.csrf,{alternate:true}),null);
    assert.equal(store.begin(allowed.id,normal.csrf,{alternate:true}),null);
    assert.equal(store.begin(allowed.id,allowed.csrf,{alternate:"true"}),null);
    const tx=store.begin(allowed.id,allowed.csrf,{alternate:true});
    assert.equal(tx.fresh,true);
    assert.equal(store.begin(allowed.id,allowed.csrf),null);
    assert.equal(store.consume(allowed.id,tx.state).tx.fresh,true);
    assert.equal(store.begin(normal.id,normal.csrf).fresh,false);
    assert.throws(()=>store.create({fresh:true,alternateAllowed:true}));
    assert.throws(()=>store.create({alternateAllowed:"true"}));
});
