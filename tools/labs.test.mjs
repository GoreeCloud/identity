// SPDX-License-Identifier: Apache-2.0
// What GoreeCloud Labs promises about its choices, with invented ideas.
import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";

const kept = new Map();
globalThis.document = { querySelector: () => null };
globalThis.localStorage = { getItem: name => kept.get(name) ?? null, setItem: (name, value) => kept.set(name, value) };
const { choices, about } = await import("../deploy/entrance/page/labs.js");
const idea = id => ({ id, name: id, does: "", risk: "" }), open = (...ids) => choices("here", ids.map(idea));
beforeEach(() => kept.clear());

test("everything is off until somebody turns it on, and it stays so", () => {
    assert.equal(open("a", "b").on("a"), false);
    open("a", "b").turn("a", true);
    assert.deepEqual(["a", "b"].map(open("a", "b").on), [true, false]);
    open("a", "b").turn("a", false);
    assert.equal(open("a", "b").on("a"), false);
});
test("an update never turns one on, and one that is gone does nothing", () => {
    open("a").turn("a", true);
    assert.equal(open("a", "new").on("new"), false);
    assert.equal(open("new").on("a"), false);
});
test("one step turns all of them off", () => {
    const labs = open("a", "b");
    labs.turn("a", true);
    labs.turn("b", true);
    labs.allOff();
    assert.deepEqual(["a", "b"].map(open("a", "b").on), [false, false]);
});
test("the dot is there for new ones only, and never when somebody does not want it", () => {
    assert.equal(open("a").fresh(), 1);
    open("a").looked();
    assert.equal(open("a").fresh(), 0);
    assert.equal(open("a", "b").fresh(), 1);
    open("a", "b").tell = false;
    assert.equal(open("a", "b").fresh(), 0);
    assert.deepEqual(about(open("a", "b")), ["Two are there to try", false]);
    assert.deepEqual(about(open()), ["Nothing to try right now", false]);
});
test("a browser that keeps nothing, or something broken, still works", () => {
    kept.set("here", "{broken");
    const labs = open("a");
    globalThis.localStorage.setItem = () => { throw Error("full"); };
    labs.turn("a", true);
    assert.equal(labs.on("a"), true);
});
