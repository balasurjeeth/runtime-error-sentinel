(function (global) {
  "use strict";

  var activeConfig = null;
  var listeners = [];

  function report(kind, message, stack) {
    if (!activeConfig) return;
    var payload = {
      kind: kind,
      message: String(message || "Unknown runtime error").slice(0, 2000),
      stack: String(stack || "").slice(0, 16000) || null,
      url: global.location ? global.location.href : null,
      environment: activeConfig.environment || null,
      release: activeConfig.release || null
    };
    fetch(activeConfig.endpoint.replace(/\/+$/, "") + "/v1/errors", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Ingest-Key": activeConfig.ingestKey
      },
      body: JSON.stringify(payload),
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
    }
  };
})(window);
