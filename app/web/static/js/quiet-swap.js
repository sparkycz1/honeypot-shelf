// Panels that re-fetch themselves on a timer or a live push, and what the
// viewer notices of it.
//
// A panel mostly gets back exactly what it already shows. Swapping that in
// anyway rebuilds every chart and table in it — on a whole-page panel
// (Dashboard, Map, Audit log, Companies) the page visibly ripples for
// nothing. So for a target marked `data-quiet-swap` or `data-flash-swap`,
// a response identical to the previous one is dropped instead of swapped.
//
// `data-flash-swap` is for the smaller panels: when what they *say* really
// changed, the new content gets a brief highlight (`.swap-flash` in
// style.css). A whole-page panel refreshing itself is not news worth
// tinting the entire page for, hence the two attributes.
//
// htmx 4 fires `htmx:before:swap` on the element that made the request,
// not on the target — the targets are in `detail.tasks` — while
// `htmx:after:settle` fires on what is on the page once the swap is done.
(() => {
  "use strict";

  const FLASH_MS = 900; // the length of the animation in style.css
  const PANEL = "[data-quiet-swap], [data-flash-swap]";

  const lastResponse = new WeakMap(); // panel -> the response it shows
  const pending = new WeakMap(); // swap task -> what to do once it is done

  // What a panel says, without its charts (monitoring-chart.js adds its
  // own text to those) and `<noscript>` (which reads differently in the
  // page as first loaded and in a swapped-in part).
  function words(panel) {
    const copy = panel.cloneNode(true);
    for (const el of copy.querySelectorAll("[data-chart], noscript")) el.remove();
    return copy.textContent.replace(/\s+/g, " ").trim();
  }

  document.addEventListener("htmx:before:swap", (event) => {
    const { ctx, tasks } = event.detail;
    const main = tasks.find((task) => task.type === "main" && task.swapSpec.style !== "none");
    const panel = main && main.target instanceof Element && main.target.matches(PANEL);
    if (panel && lastResponse.get(main.target) === ctx.text) {
      event.preventDefault();
      return;
    }
    // Anything else swapped into a panel (one of its own buttons, an
    // out-of-band update) means it no longer shows its last response.
    for (const { target } of tasks) {
      for (let el = target instanceof Element ? target : null; el; el = el.parentElement) {
        lastResponse.delete(el);
      }
    }
    if (panel) {
      const flash = main.target.hasAttribute("data-flash-swap");
      pending.set(main, { text: ctx.text, before: flash ? words(main.target) : null });
    }
  });

  document.addEventListener("htmx:after:settle", (event) => {
    const done = pending.get(event.detail.task);
    const panel = event.target;
    if (!done || !(panel instanceof Element) || !panel.matches(PANEL)) return;
    lastResponse.set(panel, done.text);
    if (done.before === null || done.before === words(panel)) return;
    panel.classList.add("swap-flash");
    window.setTimeout(() => panel.classList.remove("swap-flash"), FLASH_MS);
  });
})();
