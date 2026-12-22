// monitoring-chart.js is shared word for word with debcontrol, which is
// still on htmx 2, and listens for that version's `htmx:beforeSwap` and
// `htmx:afterSwap` on the element being replaced. htmx 4 renamed both, so
// this repeats its events under the old names. Goes away once debcontrol
// moves to htmx 4 as well; new code listens for the htmx 4 events.
(() => {
  "use strict";

  const repeat = (target, name) =>
    target.dispatchEvent(new CustomEvent(name, { bubbles: true, detail: { target } }));

  // The bubble phase of `window`, after every listener on the document has
  // had its chance to call the swap off (quiet-swap.js).
  window.addEventListener("htmx:before:swap", (event) => {
    if (event.defaultPrevented) return;
    for (const { type, target, swapSpec } of event.detail.tasks) {
      if (type === "main" && target instanceof Element && swapSpec.style !== "none") {
        repeat(target, "htmx:beforeSwap");
      }
    }
  });

  document.addEventListener("htmx:after:settle", (event) => {
    if (event.detail.task.type === "main") repeat(event.target, "htmx:afterSwap");
  });
})();
