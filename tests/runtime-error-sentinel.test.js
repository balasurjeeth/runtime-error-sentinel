const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

test("deduplicates volatile browser errors and bounds keepalive payloads", async () => {
  const listeners = {};
  const requests = [];
  const browser = {
    location: { href: "https://app.example.test/page?session=secret#section" },
    addEventListener(name, handler) {
      listeners[name] = handler;
    },
    removeEventListener() {},
    Blob,
    URL,
    console
  };
  const context = {
    window: browser,
    Blob,
    URL,
    fetch(url, options) {
      requests.push({ url, options });
      return Promise.resolve({ ok: true });
    }
  };

  vm.runInNewContext(
    fs.readFileSync("web/runtime-error-sentinel.js", "utf8"),
    context
  );
  browser.RuntimeErrorSentinel.init({
    endpoint: "https://sentinel.example.test",
    ingestKey: "ingest"
  });

  function fire(message, stack) {
    listeners.error({ error: { message, stack } });
  }

  fire(
    "Failure for user 4912 at 0x7ffeefbff5c0, 550e8400-e29b-41d4-a716-446655440000 at 2026-11-15T19:49:00Z https://cdn.example.test/app.a1b2c3d4.js?v=one",
    "at render (https://cdn.example.test/app.a1b2c3d4.js?v=one:12:34)"
  );
  fire(
    "Failure for user 8831 at 0x7ffeed001234, 6ba7b810-9dad-41d1-80b4-00c04fd430c8 at 2026-11-16T08:01:02Z https://cdn.example.test/app.fedcba98.js?v=two",
    "at render (https://cdn.example.test/app.fedcba98.js?v=two:12:34)"
  );

  await new Promise(setImmediate);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].options.keepalive, true);
  assert.equal(requests[0].options.headers["X-Ingest-Key"], "ingest");
  assert.equal(JSON.parse(requests[0].options.body).url, "https://app.example.test/page");

  fire("Large stack", "\u0000".repeat(3000));
  await new Promise(setImmediate);
  assert.equal(requests.length, 2);
  assert.ok(new Blob([requests[1].options.body]).size <= 16 * 1024);
});
