// Says so when something the viewer clicked could not be done. htmx keeps
// the page as it is when a request fails (`noSwap` in base.html), which
// without this looks like a button that does nothing. Background refreshes
// stay silent: they try again by themselves.
//
// The texts come translated on this script's own tag (base.html).
(() => {
  "use strict";

  const { failed, offline, close } = document.currentScript.dataset;
  const VISIBLE_MS = 8000;
  let box = null;
  let timer = null;

  function hide() {
    window.clearTimeout(timer);
    if (box) box.remove();
    box = null;
  }

  function show(message) {
    hide();
    box = document.createElement("div");
    box.className = "request-error alert alert-error";
    box.setAttribute("role", "alert");
    const text = document.createElement("p");
    text.textContent = message;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "link-button";
    button.textContent = close;
    button.addEventListener("click", hide);
    box.append(text, button);
    document.body.append(box);
    // A manual popover, so it also shows above an open modal.
    box.popover = "manual";
    box.showPopover();
    timer = window.setTimeout(hide, VISIBLE_MS);
  }

  const isBackground = (ctx) => {
    const type = ctx && ctx.sourceEvent ? ctx.sourceEvent.type : "every";
    return type === "every" || type === "load" || type.startsWith("live-");
  };

  // The server doesn't count such a request as activity, so a page left
  // open still signs out when nobody uses it (session-idle.js).
  document.addEventListener("htmx:config:request", ({ detail }) => {
    if (isBackground(detail.ctx)) detail.ctx.request.headers["X-Background-Refresh"] = "1";
  });

  document.addEventListener("htmx:response:error", ({ detail }) => {
    if (!isBackground(detail.ctx)) show(failed.replace("{status}", detail.ctx.response.status));
  });
  document.addEventListener("htmx:error", ({ detail }) => {
    // Also fired for a script error, which has no request to speak of.
    if (detail.ctx && !detail.ctx.response && !isBackground(detail.ctx)) show(offline);
  });
})();
