"use strict";

// Runs before the page is drawn, so that a chosen theme does not flash. "system" keeps nothing in the browser.
(() => {
  const root = document.documentElement;
  const apply = (t) => { if (t === "light" || t === "dark") root.dataset.theme = t; else delete root.dataset.theme; };
  try { apply(localStorage.getItem("theme")); } catch (_e) { /* storage is blocked: the system's theme */ }
  document.addEventListener("DOMContentLoaded", () => {
    const select = document.getElementById("theme");
    if (!select) return;
    select.value = root.dataset.theme || "system";
    select.addEventListener("change", () => {
      apply(select.value);
      try {
        if (select.value === "system") localStorage.removeItem("theme"); else localStorage.setItem("theme", select.value);
      } catch (_e) { /* it holds until the page is closed */ }
    });
  });
})();
