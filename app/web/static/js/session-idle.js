// The browser's side of "sign out after inactivity" (Settings -> Security):
// warns shortly before it happens, and leaves for the sign-in page once it
// has, so no customer data stays on an abandoned screen. The server decides
// on its own; nothing here can keep a session alive that it has ended.
//
// Typing, clicking and scrolling count as activity even when they load
// nothing; the server hears about them through /account/activity. A panel
// refreshing itself doesn't count (request-errors.js marks those requests).
// The time of the last activity is shared by all open tabs.
//
// The timeout and the translated texts come on this script's own tag.
(() => {
  "use strict";

  const { seconds, warning, stay } = document.currentScript.dataset;
  const IDLE_MS = Number(seconds) * 1000;
  const WARN_MS = Math.min(120000, IDLE_MS / 4);
  const REPORT_MS = Math.min(60000, IDLE_MS / 10);
  const KEY = "honeypotshelf-last-activity";
  const URL = "/account/activity";

  let box = null;
  let timer = null;
  let reported = Date.now(); // loading this page was a request already
  let last = reported;

  function store(time) {
    last = time;
    try {
      localStorage.setItem(KEY, String(time));
    } catch {
      // Storage switched off: this tab counts for itself.
    }
  }

  function lastActivity() {
    try {
      last = Math.max(last, Number(localStorage.getItem(KEY)) || 0);
    } catch {
      // As above.
    }
    return last;
  }

  function ask(background) {
    const headers = { Accept: "application/json" };
    if (background) headers["X-Background-Refresh"] = "1";
    return fetch(URL, { credentials: "same-origin", headers });
  }

  function leave() {
    const here = window.location.pathname + window.location.search;
    window.location.assign("/login?next=" + encodeURIComponent(here));
  }

  async function report() {
    reported = Date.now();
    try {
      if ((await ask(false)).status === 401) leave();
    } catch {
      // Offline for a moment; the next activity reports again.
    }
  }

  function hide() {
    if (box) box.remove();
    box = null;
  }

  function show() {
    if (box) return;
    box = document.createElement("div");
    box.className = "request-error alert alert-warn";
    box.setAttribute("role", "alert");
    const text = document.createElement("p");
    text.textContent = warning;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "link-button";
    button.textContent = stay;
    box.append(text, button);
    document.body.append(box);
    // A manual popover, so it also shows above an open dialog.
    box.popover = "manual";
    box.showPopover();
  }

  function onActivity() {
    const now = Date.now();
    if (box || now - last >= 1000) store(now);
    if (box || now - reported >= REPORT_MS) report();
    if (box) {
      hide();
      schedule();
    }
  }

  async function check() {
    const left = lastActivity() + IDLE_MS - Date.now();
    if (left > WARN_MS) {
      hide();
    } else if (left > 0) {
      show();
    } else {
      try {
        if ((await ask(true)).status === 401) {
          leave();
          return;
        }
      } catch {
        // Offline: tried again below.
      }
    }
    schedule();
  }

  function schedule() {
    window.clearTimeout(timer);
    const left = last + IDLE_MS - Date.now();
    // Until the next thing to do, but never longer than a minute: another
    // tab may have moved the time, and a sleeping laptop stops the clock.
    const wait = left > WARN_MS ? left - WARN_MS : left > 0 ? left : 30000;
    timer = window.setTimeout(check, Math.min(Math.max(wait, 1000), 60000));
  }

  store(reported);
  for (const type of ["pointerdown", "keydown", "wheel", "touchmove"]) {
    document.addEventListener(type, onActivity, { capture: true, passive: true });
  }
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") check();
  });
  schedule();
})();
