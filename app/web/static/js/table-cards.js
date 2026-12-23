// On a phone a table of more than two columns is read as a list of cards,
// one per row (`.table-cards` in style.css), instead of being dragged
// sideways. Each cell then needs the name of its column next to it, which
// is copied here from the table's own header, so no template repeats it.
// Without this script the table simply scrolls inside its own box.
//
// Left alone: the honeypot list (it has its own cards) and the tables whose
// headers sort, which need them.
(() => {
  "use strict";

  const TABLES =
    ".data-table:not(.honeypot-table, .modal-body *, :has(th[data-sort]))";

  function label(table) {
    const head = table.tHead && table.tHead.rows.length === 1 ? table.tHead.rows[0] : null;
    if (!head || head.cells.length < 3) return;
    const names = Array.from(head.cells, (cell) =>
      // A tick box above the column names no column.
      cell.querySelector("input") ? "" : cell.textContent.trim(),
    );
    table.classList.add("table-cards");
    // Laid out as blocks, a table loses its role; said aloud it stays one.
    table.setAttribute("role", "table");
    for (const body of table.tBodies) {
      body.setAttribute("role", "rowgroup");
      for (const row of body.rows) {
        row.setAttribute("role", "row");
        if (row.cells.length !== names.length) continue;
        Array.from(row.cells, (cell, index) => {
          if (cell.tagName === "TD") cell.setAttribute("role", "cell");
          if (names[index]) cell.setAttribute("data-label", names[index]);
          cell.classList.toggle(
            "cell-empty",
            !cell.firstElementChild && ["", "—"].includes(cell.textContent.trim()),
          );
          return cell;
        });
      }
    }
  }

  function labelAll(root) {
    if (!(root instanceof Element)) return;
    if (root.matches(TABLES)) label(root);
    for (const table of root.querySelectorAll(TABLES)) label(table);
    const around = root.closest(TABLES);
    if (around) label(around);
  }

  labelAll(document.body);
  document.addEventListener("htmx:after:settle", (event) => labelAll(event.target));

  // The tabs scroll sideways on a phone: bring the current one into view.
  for (const tab of document.querySelectorAll(".tab-nav a.active")) {
    const strip = tab.parentElement;
    strip.scrollLeft = tab.offsetLeft - (strip.clientWidth - tab.offsetWidth) / 2;
  }
})();
