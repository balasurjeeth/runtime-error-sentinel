(function (global) {
  "use strict";

  var activeConfig = null;
  var listeners = [];
  var recentReports = new Map();
  var DEDUPE_WINDOW_MS = 10000;
  var MAX_RECENT_REPORTS = 256;
  var MAX_PAYLOAD_BYTES = 16 * 1024;

  function normalize(value) {
    return String(value || "")
      .replace(/https?:\/\/[^\s"'<>]+/gi, function (url) {
        var punctuation = "";
        while (/[).,;}\]]$/.test(url)) {
          punctuation = url.slice(-1) + punctuation;
          url = url.slice(0, -1);
        }
        var position = "";
        var positionMatch = url.match(/:\d+:\d+$/);
        if (positionMatch) {
          position = positionMatch[0];
          url = url.slice(0, -position.length);
        }
        try {
          var parsed = new URL(url);
          parsed.search = "";
          parsed.hash = "";
          url = parsed.href;
        } catch (_error) {
          url = url.replace(/[?#].*$/, "");
        }
        return url.replace(/[.-][0-9a-f]{8,}(?=\.[a-z0-9]+$)/gi, ".[hash]") +
          position + punctuation;
      })
      .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, "<uuid>")
      .replace(/\b\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:?\d{2})?\b/g, "<timestamp>")
      .replace(/\b\d{10}(?:\d{3})?\b/g, function (digits) {
        var number = Number(digits);
        return (number >= 946684800 && number <= 4102444799) ||
          (number >= 946684800000 && number <= 4102444799999)
          ? "<timestamp>"
          : digits;
      })
      .replace(/\s+/g, " ")
      .trim()
      .toLowerCase();
  }

  function reportFingerprint(kind, message, stack) {
    return [
      normalize(kind),
      normalize(message),
      String(stack || "").split(/\r?\n/).slice(0, 5).map(normalize).join("\n")
    ].join("\n");
  }

  function shouldReport(fingerprint) {
    var now = Date.now();
    recentReports.forEach(function (timestamp, key) {
      if (now - timestamp >= DEDUPE_WINDOW_MS) recentReports.delete(key);
    });
    if (recentReports.has(fingerprint)) return false;
    if (recentReports.size >= MAX_RECENT_REPORTS) {
      recentReports.delete(recentReports.keys().next().value);
    }
    recentReports.set(fingerprint, now);
    return true;
  }

  function pageUrl() {
    if (!global.location) return null;
    try {
      var url = new URL(global.location.href);
      url.search = "";
      url.hash = "";
      return url.href.slice(0, 512);
    } catch (_error) {
      return null;
    }
  }

  function payloadSize(body) {
    if (global.Blob) return new global.Blob([body]).size;
    if (global.TextEncoder) return new global.TextEncoder().encode(body).length;
    return encodeURIComponent(body).length;
  }

  function report(kind, message, stack) {
    if (!activeConfig) return;
    message = String(message || "Unknown runtime error").slice(0, 1000);
    stack = String(stack || "").slice(0, 3000);
    if (!shouldReport(reportFingerprint(kind, message, stack))) return;
    var payload = {
      kind: kind,
      message: message,
      stack: stack || null,
      url: pageUrl(),
      environment: String(activeConfig.environment || "").slice(0, 80) || null,
      release: String(activeConfig.release || "").slice(0, 120) || null
    };
    var body = JSON.stringify(payload);
    while (payloadSize(body) > MAX_PAYLOAD_BYTES && stack.length > 0) {
      stack = stack.slice(0, Math.floor(stack.length * 0.75));
      payload.stack = stack || null;
      body = JSON.stringify(payload);
    }
    fetch(activeConfig.endpoint.replace(/\/+$/, "") + "/v1/errors", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Ingest-Key": activeConfig.ingestKey
      },
      body: body,
      credentials: "omit",
      keepalive: true
    }).then(function (response) {
      if (!response.ok) {
        throw new Error("Sentinel returned HTTP " + response.status);
      }
    }).catch(function (error) {
      if (global.console && global.console.warn) {
        global.console.warn("Runtime Error Sentinel could not send an error report", error);
      }
    });
  }

  function onError(event) {
    var error = event.error;
    report(
      "browser.error",
      error && error.message ? error.message : event.message,
      error && error.stack
    );
  }

  function onRejection(event) {
    var reason = event.reason;
    report(
      "browser.unhandledrejection",
      reason && reason.message ? reason.message : String(reason),
      reason && reason.stack
    );
  }

  global.RuntimeErrorSentinel = {
    init: function (config) {
      if (!config || !config.endpoint || !config.ingestKey) {
        throw new Error("RuntimeErrorSentinel requires endpoint and ingestKey");
      }
      this.destroy();
      activeConfig = config;
      recentReports.clear();
      global.addEventListener("error", onError);
      global.addEventListener("unhandledrejection", onRejection);
      listeners = [
        ["error", onError],
        ["unhandledrejection", onRejection]
      ];
    },
    destroy: function () {
      listeners.forEach(function (item) {
        global.removeEventListener(item[0], item[1]);
      });
      listeners = [];
      activeConfig = null;
      recentReports.clear();
    }
  };
})(window);
