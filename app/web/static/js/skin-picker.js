// The Config tab's lists of skins (`skin_picker` in
// opencanary_templates/_skins.html). Choosing one fills in the settings it
// stands for, which stay editable; editing them by hand moves the list to
// "own settings". Nothing reaches the honeypot before the form is saved.
(() => {
  "use strict";

  const settingsOf = (option) => JSON.parse(option.dataset.settings || "{}");

  function describe(select) {
    const option = select.selectedOptions[0];
    const box = select.closest(".skin-picker");
    const source = box.querySelector("[data-skin-source]");
    const preview = box.querySelector("[data-skin-preview]");
    source.hidden = !option.dataset.source;
    source.textContent = option.dataset.source || "";
    const ours = "ours" in option.dataset;
    source.classList.toggle("badge-shelf", ours);
    source.classList.toggle("badge-plain", !ours);
    preview.hidden = !option.dataset.preview;
    if (option.dataset.preview) preview.href = option.dataset.preview;
  }

  function fillIn(select) {
    const fields = select.form.elements;
    for (const [name, value] of Object.entries(settingsOf(select.selectedOptions[0]))) {
      const field = fields[name];
      if (!field || field === select) continue;
      // HTTP and HTTPS send the same Server header; HTTP's page decides it.
      if (select.name === "https.skin" && fields["http.enabled"].checked) continue;
      field.value = value;
    }
  }

  function matching(select) {
    const fields = select.form.elements;
    return Array.from(select.options).find(
      (option) =>
        option.dataset.settings &&
        Object.entries(settingsOf(option)).every(
          ([name, value]) => fields[name] && fields[name].value === String(value),
        ),
    );
  }

  for (const select of document.querySelectorAll("select[data-skin-picker]")) {
    select.addEventListener("change", () => {
      fillIn(select);
      describe(select);
    });
    if (select.name) continue;
    select.closest(".opencanary-module-body").addEventListener("input", (event) => {
      if (event.target === select) return;
      const option = matching(select);
      select.value = option ? option.value : "";
      describe(select);
    });
  }
})();
