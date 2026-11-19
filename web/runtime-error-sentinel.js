(function (global) {
  "use strict";

  var activeConfig = null;
  var listeners = [];
  var recentReports = new Map();
  var breadcrumbs = [];
  var pendingReports = [];
  var queueFlushInProgress = false;
  var queueRetryTimer = null;
  var originalWarn = null;
  var originalFetch = null;
  var originalXhrOpen = null;
  var originalXhrSend = null;
  var xhrMetadata = typeof WeakMap === "function" ? new WeakMap() : null;
  var DEDUPE_WINDOW_MS = 10000;
  var MAX_RECENT_REPORTS = 256;
  var MAX_BREADCRUMBS = 20;
  var MAX_PAYLOAD_BYTES = 48 * 1024;
  var MAX_QUEUE_ITEMS = 20;
  var QUEUE_KEY = "__runtime_error_sentinel_queue_v1";

  function scrub(value) {
    return String(value || "").replace(
      /(["']?(?:password|token|authorization|cookie|secret)["']?\s*[:=]\s*)([^\r\n,;}\]]+)/gi,
      "$1[REDACTED]"
    );
  }

  function normalize(value) {
    return scrub(value)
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
      .replace(/\b0x[0-9a-f]+\b/gi, "<address>")
      .replace(/\b[0-9a-f]{12,}\b/gi, "<address>")
      .replace(/\d+/g, "<number>")
      .replace(/\s+/g, " ")
      .trim()
      .toLowerCase();
  }

  function reportFingerprint(kind, message, stack) {
    return [
      normalize(kind),
      normalize(message),
      String(stack || "").split(/\r?\n/).slice(0, 3).map(normalize).join("\n")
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

  function cleanUrl(value) {
    if (!value) return null;
    try {
      var url = new URL(value, global.location && global.location.href);
      url.search = "";
      url.hash = "";
      return scrub(url.href).slice(0, 512);
    } catch (_error) {
      return null;
    }
  }

  function pageUrl() {
    return global.location ? cleanUrl(global.location.href) : null;
  }

  function addBreadcrumb(type, values) {
    if (!activeConfig) return;
    var item = { type: type };
    if (values.message) item.message = scrub(values.message).slice(0, 500);
    if (values.url) item.url = cleanUrl(values.url);
    if (values.method) item.method = scrub(values.method).slice(0, 16);
    if (typeof values.status === "number" && values.status >= 100) {
      item.status = Math.min(599, values.status);
    }
    breadcrumbs.push(item);
    if (breadcrumbs.length > MAX_BREADCRUMBS) breadcrumbs.shift();
  }

  function isSentinelRequest(url) {
    return activeConfig && String(url || "").startsWith(activeConfig.endpoint);
  }

  function payloadSize(body) {
    if (global.Blob) return new global.Blob([body]).size;
    if (global.TextEncoder) return new global.TextEncoder().encode(body).length;
    return encodeURIComponent(body).length;
  }

  function queueRead(scope) {
    if (!scope) return [];
    try {
      var key = QUEUE_KEY + ":" + scope;
      var value = global.localStorage && global.localStorage.getItem(key);
      var entries = value ? JSON.parse(value) : [];
      return Array.isArray(entries)
        ? entries.filter(function (entry) {
            return entry && typeof entry.endpoint === "string" &&
              typeof entry.body === "string" &&
              entry.body.length <= MAX_PAYLOAD_BYTES * 2;
          }).slice(-MAX_QUEUE_ITEMS)
        : [];
    } catch (_error) {
      return [];
    }
  }

  function queueWrite(entries, scope) {
    if (!scope) return;
    try {
      if (global.localStorage) {
        global.localStorage.setItem(
          QUEUE_KEY + ":" + scope,
          JSON.stringify(entries.slice(-MAX_QUEUE_ITEMS))
        );
      }
    } catch (_error) {
      // Storage can be disabled or full; reporting remains best-effort.
    }
  }

  function queueFailed(entry) {
    var entries = queueRead(entry.queueScope);
    entries.push(entry);
    queueWrite(entries, entry.queueScope);
  }

  function sendFetch(entry) {
    return global.fetch(entry.endpoint + "/v1/errors", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Sentinel-Key": activeConfig.projectToken
      },
      body: entry.body,
      credentials: "omit",
      keepalive: true
    });
  }

  function removePending(entry) {
    pendingReports = pendingReports.filter(function (candidate) {
      return candidate !== entry;
    });
  }

  function responseIsRetryable(response) {
    return response.status === 429 || response.status >= 500;
  }

  function scheduleQueueRetry(endpoint, scope) {
    if (
      !activeConfig ||
      activeConfig.endpoint !== endpoint ||
      activeConfig.queueScope !== scope
    ) return;
    if (!queueRetryTimer && global.setTimeout) {
      queueRetryTimer = global.setTimeout(function () {
        queueRetryTimer = null;
        if (
          activeConfig &&
          activeConfig.endpoint === endpoint &&
          activeConfig.queueScope === scope
        ) {
          flushQueueWithFetch();
        }
      }, 5000);
    }
  }

  function sendEntry(entry, isQueued) {
    return Promise.resolve().then(function () {
      return sendFetch(entry);
    }).then(function (response) {
      if (!response.ok && responseIsRetryable(response)) {
        if (!isQueued) queueFailed(entry);
      }
      if (isQueued && (response.ok || !responseIsRetryable(response))) {
        var remaining = queueRead(entry.queueScope).filter(function (candidate) {
          return candidate.body !== entry.body || candidate.endpoint !== entry.endpoint;
        });
        queueWrite(remaining, entry.queueScope);
      }
      return response.ok;
    }).catch(function () {
      if (!isQueued) queueFailed(entry);
      return false;
    }).then(function (delivered) {
      if (!isQueued) removePending(entry);
      if (!delivered && queueRead(entry.queueScope).some(function (candidate) {
        return candidate.endpoint === entry.endpoint;
      })) {
        scheduleQueueRetry(entry.endpoint, entry.queueScope);
      }
      return delivered;
    });
  }

  function flushQueueWithFetch() {
    if (!activeConfig || queueFlushInProgress) return;
    queueFlushInProgress = true;
    var currentEndpoint = activeConfig.endpoint.replace(/\/+$/, "");
    var currentScope = activeConfig.queueScope;
    var entries = queueRead(currentScope).filter(function (entry) {
      return entry.endpoint === currentEndpoint;
    });
    Promise.all(entries.map(function (entry) {
      entry.queueScope = currentScope;
      return sendEntry(entry, true);
    })).then(function () {
      queueFlushInProgress = false;
      var hasRetryable = queueRead(currentScope).some(function (entry) {
        return entry.endpoint === currentEndpoint;
      });
      if (hasRetryable) scheduleQueueRetry(currentEndpoint, currentScope);
    });
  }

  function sendBeaconEntry(entry) {
    if (!global.navigator || !global.navigator.sendBeacon || !global.Blob) {
      return false;
    }
    if (entry.queueScope !== activeConfig.queueScope) return false;
    var payload;
    try {
      payload = JSON.parse(entry.body);
      payload.project_token = activeConfig.projectToken;
    } catch (_error) {
      return false;
    }
    var body = JSON.stringify(payload);
    if (payloadSize(body) > MAX_PAYLOAD_BYTES) return false;
    try {
      return global.navigator.sendBeacon(
        entry.endpoint + "/v1/errors/beacon",
        new global.Blob([body], { type: "application/json" })
      );
    } catch (_error) {
      return false;
    }
  }

  function flushOnPageHide() {
    if (!activeConfig) return;
    var endpoint = activeConfig.endpoint.replace(/\/+$/, "");
    var scope = activeConfig.queueScope;
    pendingReports.slice().forEach(function (entry) {
      if (entry.endpoint === endpoint && entry.queueScope === scope) {
        if (!sendBeaconEntry(entry)) queueFailed(entry);
        removePending(entry);
      }
    });
    var queued = queueRead(scope);
    var keep = [];
    queued.forEach(function (entry) {
      if (entry.endpoint !== endpoint || !sendBeaconEntry(entry)) keep.push(entry);
    });
    queueWrite(keep, scope);
  }

  function report(kind, message, stack) {
    if (!activeConfig) return;
    message = scrub(String(message || "Unknown runtime error")).slice(0, 1000);
    stack = scrub(String(stack || "")).slice(0, 12000);
    if (!shouldReport(reportFingerprint(kind, message, stack))) return;
    var payload = {
      kind: scrub(kind).slice(0, 80),
      message: message,
      stack: stack || null,
      url: pageUrl(),
      environment: scrub(activeConfig.environment || "").slice(0, 80) || null,
      release: scrub(activeConfig.release || "").slice(0, 120) || null,
      breadcrumbs: breadcrumbs.slice()
    };
    var body = JSON.stringify(payload);
    while (payloadSize(body) > MAX_PAYLOAD_BYTES && payload.breadcrumbs.length > 0) {
      payload.breadcrumbs.shift();
      body = JSON.stringify(payload);
    }
    while (payloadSize(body) > MAX_PAYLOAD_BYTES && stack.length > 0) {
      stack = stack.slice(0, Math.floor(stack.length * 0.75));
      payload.stack = stack || null;
      body = JSON.stringify(payload);
    }
    var entry = {
      endpoint: activeConfig.endpoint.replace(/\/+$/, ""),
      body: body,
      queueScope: activeConfig.queueScope
    };
    pendingReports.push(entry);
    sendEntry(entry, false);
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

  function onClick(event) {
    var target = event.target;
    addBreadcrumb("click", {
      message: target && target.tagName ? String(target.tagName).toLowerCase() : "element"
    });
  }

  function installBreadcrumbs() {
    if (global.document && global.document.addEventListener) {
      global.document.addEventListener("click", onClick, true);
      listeners.push([global.document, "click", onClick, true]);
    }
    if (global.console && typeof global.console.warn === "function") {
      originalWarn = global.console.warn;
      global.console.warn = function () {
        var message = Array.prototype.map.call(arguments, function (value) {
          try {
            return typeof value === "string" ? value : JSON.stringify(value);
          } catch (_error) {
            return "[unserializable]";
          }
        }).join(" ").slice(0, 500);
        addBreadcrumb("console.warn", { message: message });
        return originalWarn.apply(this, arguments);
      };
    }
    if (typeof global.fetch === "function") {
      originalFetch = global.fetch;
      global.fetch = function (input, init) {
        var url = typeof input === "string" ? input : input && input.url;
        var method = (init && init.method) || (input && input.method) || "GET";
        var result = originalFetch.apply(this, arguments);
        return result.then(function (response) {
          if (!isSentinelRequest(url)) {
            addBreadcrumb("fetch", {
              method: method,
              url: url,
              status: response.status
            });
          }
          return response;
        }, function (error) {
          if (!isSentinelRequest(url)) {
            addBreadcrumb("fetch", {
              method: method,
              url: url,
              message: "network error"
            });
          }
          throw error;
        });
      };
    }
    if (global.XMLHttpRequest && global.XMLHttpRequest.prototype && xhrMetadata) {
      var prototype = global.XMLHttpRequest.prototype;
      originalXhrOpen = prototype.open;
      originalXhrSend = prototype.send;
      prototype.open = function (method, url) {
        xhrMetadata.set(this, { method: method, url: url });
        return originalXhrOpen.apply(this, arguments);
      };
      prototype.send = function () {
        var xhr = this;
        xhr.addEventListener("loadend", function () {
          var metadata = xhrMetadata.get(xhr) || {};
          if (!isSentinelRequest(metadata.url)) {
            addBreadcrumb("xhr", {
              method: metadata.method,
              url: metadata.url,
              status: xhr.status
            });
          }
        }, { once: true });
        return originalXhrSend.apply(this, arguments);
      };
    }
  }

  function restoreBreadcrumbs() {
    listeners.forEach(function (item) {
      item[0].removeEventListener(item[1], item[2], item[3]);
    });
    listeners = [];
    if (originalWarn && global.console) global.console.warn = originalWarn;
    if (originalFetch) global.fetch = originalFetch;
    if (originalXhrOpen && global.XMLHttpRequest) {
      global.XMLHttpRequest.prototype.open = originalXhrOpen;
      global.XMLHttpRequest.prototype.send = originalXhrSend;
    }
    originalWarn = null;
    originalFetch = null;
    originalXhrOpen = null;
    originalXhrSend = null;
  }

  function onVisibilityChange() {
    if (global.document && global.document.visibilityState === "hidden") {
      flushOnPageHide();
    }
  }

  global.RuntimeErrorSentinel = {
    init: function (config) {
      if (!config || !config.endpoint || !config.projectToken) {
        throw new Error("RuntimeErrorSentinel requires endpoint and projectToken");
      }
      this.destroy();
      activeConfig = config;
      var endpoint = config.endpoint.replace(/\/+$/, "");
      var scopeInput = endpoint + "|" + config.projectToken;
      var scopeA = 2166136261;
      var scopeB = 2246822519;
      for (var index = 0; index < scopeInput.length; index += 1) {
        scopeA = Math.imul(scopeA ^ scopeInput.charCodeAt(index), 16777619) >>> 0;
        scopeB = Math.imul(scopeB ^ scopeInput.charCodeAt(index), 3266489917) >>> 0;
      }
      activeConfig = {
        endpoint: endpoint,
        projectToken: config.projectToken,
        environment: config.environment,
        release: config.release,
        queueScope: scopeA.toString(16) + scopeB.toString(16)
      };
      recentReports.clear();
      breadcrumbs = [];
      global.addEventListener("error", onError);
      global.addEventListener("unhandledrejection", onRejection);
      global.addEventListener("pagehide", flushOnPageHide);
      if (global.document && global.document.addEventListener) {
        global.document.addEventListener("visibilitychange", onVisibilityChange);
        listeners.push([global.document, "visibilitychange", onVisibilityChange]);
      }
      listeners.push(
        [global, "error", onError],
        [global, "unhandledrejection", onRejection],
        [global, "pagehide", flushOnPageHide]
      );
      installBreadcrumbs();
      if (global.addEventListener) {
        global.addEventListener("online", flushQueueWithFetch);
        listeners.push([global, "online", flushQueueWithFetch]);
      }
      flushQueueWithFetch();
    },
    destroy: function () {
      listeners.forEach(function (item) {
        item[0].removeEventListener(item[1], item[2], item[3]);
      });
      listeners = [];
      restoreBreadcrumbs();
      activeConfig = null;
      recentReports.clear();
      breadcrumbs = [];
      pendingReports = [];
      if (queueRetryTimer && global.clearTimeout) {
        global.clearTimeout(queueRetryTimer);
      }
      queueRetryTimer = null;
    }
  };
})(window);
