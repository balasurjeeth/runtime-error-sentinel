const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

function createBrowser(fetchImpl) {
  const listeners = {};
  const documentListeners = {};
  const storage = new Map();
  const beacons = [];
  let timerCallback = null;
  function FakeXhr() {
    this.handlers = {};
    this.status = 201;
  }
  FakeXhr.prototype.addEventListener = function (name, handler) {
    this.handlers[name] = handler;
  };
  FakeXhr.prototype.open = function (method, url) {
    this.method = method;
    this.url = url;
  };
  FakeXhr.prototype.send = function () {
    this.handlers.loadend();
  };
  const browser = {
    location: { href: "https://app.example.test/page?session=secret#section" },
    document: {
      visibilityState: "visible",
      addEventListener(name, handler) {
        documentListeners[name] = handler;
      },
      removeEventListener() {}
    },
    navigator: {
      sendBeacon(url, body) {
        beacons.push({ url, body });
        return true;
      }
    },
    localStorage: {
      getItem(key) {
        return storage.has(key) ? storage.get(key) : null;
      },
      setItem(key, value) {
        storage.set(key, value);
      }
    },
    addEventListener(name, handler) {
      listeners[name] = handler;
    },
    removeEventListener() {},
    setTimeout(callback) {
      timerCallback = callback;
      return 1;
    },
    clearTimeout() {
      timerCallback = null;
    },
    Blob,
    URL,
    XMLHttpRequest: FakeXhr,
    console: { warn() {} },
    fetch: fetchImpl || (() => Promise.resolve({ ok: true, status: 202 }))
  };
  vm.runInNewContext(
    fs.readFileSync("web/runtime-error-sentinel.js", "utf8"),
    { window: browser, Blob, URL }
  );
  return {
    browser,
    listeners,
    documentListeners,
    storage,
    beacons,
    runTimer() {
      if (timerCallback) timerCallback();
    }
  };
}

test("deduplicates errors and attaches bounded sanitized breadcrumbs", async () => {
  const requests = [];
  const harness = createBrowser((url, options) => {
    if (url.includes("/v1/errors")) requests.push({ url, options });
    return Promise.resolve({ ok: true, status: 202 });
  });
  const { browser, listeners, documentListeners } = harness;
  browser.RuntimeErrorSentinel.init({
    endpoint: "https://sentinel.example.test",
    projectToken: "ingest-test-key-for-unit-tests-only-32"
  });

  for (let index = 0; index < 23; index += 1) {
    documentListeners.click({ target: { tagName: "BUTTON" } });
  }
  browser.console.warn("token=warning-secret");
  await browser.fetch("https://api.example.test/items?token=url-secret", {
    method: "GET"
  });
  const xhr = new browser.XMLHttpRequest();
  xhr.open("POST", "https://api.example.test/legacy?cookie=url-secret");
  xhr.send();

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
  const request = requests[0];
  assert.equal(request.options.keepalive, true);
  assert.equal(request.options.headers["X-Sentinel-Key"], "ingest-test-key-for-unit-tests-only-32");
  const payload = JSON.parse(request.options.body);
  assert.equal(payload.url, "https://app.example.test/page");
  assert.equal(payload.breadcrumbs.length, 20);
  assert.equal(payload.breadcrumbs.at(-3).type, "console.warn");
  assert.equal(payload.breadcrumbs.at(-3).message, "token=[REDACTED]");
  assert.equal(payload.breadcrumbs.at(-2).type, "fetch");
  assert.equal(payload.breadcrumbs.at(-2).status, 202);
  assert.equal(payload.breadcrumbs.at(-1).type, "xhr");
  assert.equal(payload.breadcrumbs.at(-1).url, "https://api.example.test/legacy");
  assert.ok(!request.options.body.includes("warning-secret"));

  browser.RuntimeErrorSentinel.destroy();
});

test("captures unhandled rejections and trims oversized payloads", async () => {
  const requests = [];
  const harness = createBrowser((url, options) => {
    requests.push({ url, options });
    return Promise.resolve({ ok: true, status: 202 });
  });
  const { browser, listeners } = harness;
  browser.RuntimeErrorSentinel.init({
    endpoint: "https://sentinel.example.test",
    projectToken: "ingest-test-key-for-unit-tests-only-32"
  });
  listeners.unhandledrejection({ reason: { message: "promise failed", stack: "\u0000".repeat(16000) } });
  await new Promise(setImmediate);
  assert.equal(requests.length, 1);
  assert.equal(JSON.parse(requests[0].options.body).kind, "browser.unhandledrejection");
  assert.ok(new Blob([requests[0].options.body]).size <= 48 * 1024);
  browser.RuntimeErrorSentinel.destroy();
});

test("queues failed reports and retries them with sendBeacon on page hide", async () => {
  const harness = createBrowser(() => Promise.reject(new Error("network unavailable")));
  const { browser, listeners, storage, beacons } = harness;
  browser.RuntimeErrorSentinel.init({
    endpoint: "https://sentinel.example.test",
    projectToken: "ingest-test-key-for-unit-tests-only-32"
  });
  listeners.error({ message: "fatal during navigation" });
  await new Promise(setImmediate);

  const queueKey = "__runtime_error_sentinel_queue_v1";
  const scopedQueueKey = Array.from(storage.keys()).find((key) => key.startsWith(queueKey + ":"));
  assert.equal(JSON.parse(storage.get(scopedQueueKey)).length, 1);
  listeners.pagehide();
  assert.equal(beacons.length, 1);
  assert.equal(beacons[0].url, "https://sentinel.example.test/v1/errors/beacon");
  const payload = JSON.parse(await beacons[0].body.text());
  assert.equal(payload.project_token, "ingest-test-key-for-unit-tests-only-32");
  assert.equal(payload.message, "fatal during navigation");
  assert.deepEqual(JSON.parse(storage.get(scopedQueueKey)), []);
  browser.RuntimeErrorSentinel.destroy();
});
