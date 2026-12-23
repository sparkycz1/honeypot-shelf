// Trusted Types, enforced (`require-trusted-types-for 'script';
// trusted-types default` in app/core/security_headers.py).
//
// The browser refuses a plain string at every DOM sink that can turn text
// into markup or code (innerHTML, script text and src, eval and the like)
// unless a policy vouches for it. The one policy here, `default`, is asked
// about every such string and vouches for exactly two sinks. Both parse a
// same-origin, server-rendered and autoescaped answer into an inert
// document, where no script runs:
//
// - `Document parseHTMLUnsafe`, or `DOMParser parseFromString` in a browser
//   without it: how htmx reads every fragment it swaps in, and how
//   live-list.js reads the page it fetches.
//
// There is no createScript and no createScriptURL: a <script> arriving in a
// swapped fragment can never run (see htmx-hardening.js).
//
// Loaded first and synchronously in <head>, before htmx.
(() => {
  "use strict";
  if (!window.trustedTypes || !window.trustedTypes.createPolicy) return;
  const ALLOWED_HTML_SINKS = new Set(["Document parseHTMLUnsafe", "DOMParser parseFromString"]);
  window.trustedTypes.createPolicy("default", {
    createHTML: (input, _type, sink) => (ALLOWED_HTML_SINKS.has(sink) ? input : null),
  });
})();
