import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import plugin, { createContextHandler } from "./index.js";

test("opencode shim fails open when recast is absent and injects once when active", () => {
  assert.equal(plugin.id, "recast");
  assert.equal(typeof plugin.setup, "function");
  const dir = mkdtempSync(join(tmpdir(), "recast-oc-"));
  try {
    const warnings = [];
    const missing = createContextHandler({
      root: dir,
      recastBin: "recast-nonexistent-bin",
      warn: (msg) => warnings.push(msg),
    });
    const ev1 = { system: [] };
    missing(ev1);
    missing(ev1);
    assert.deepEqual(ev1.system, []);
    assert.equal(warnings.length, 1);

    let hookCalls = 0;
    const stub = createContextHandler({
      root: dir,
      invokeHook: () => {
        hookCalls += 1;
        return JSON.stringify({ context: "<RECAST-STATE>active</RECAST-STATE>" });
      },
    });
    const ev2 = { system: [] };
    stub(ev2);
    stub(ev2);
    assert.equal(hookCalls, 1);
    assert.equal(ev2.system.length, 1);
    assert.match(ev2.system[0].text, /<RECAST-STATE>active<\/RECAST-STATE>/);

    const invalidWarnings = [];
    const invalidJson = createContextHandler({
      root: dir,
      invokeHook: () => "{not-json",
      warn: (msg) => invalidWarnings.push(msg),
    });
    const ev3 = { system: [] };
    invalidJson(ev3);
    assert.deepEqual(ev3.system, []);
    assert.equal(invalidWarnings.length, 1);

    const registered = {};
    const hooks = plugin.setup({
      directory: dir,
      on(eventName, fn) {
        registered[eventName] = fn;
      },
    });
    assert.equal(typeof registered["experimental.chat.system.transform"], "function");
    assert.equal(typeof hooks["experimental.chat.system.transform"], "function");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
