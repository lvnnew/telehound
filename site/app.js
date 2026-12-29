(() => {
  const root = document.documentElement;
  const stored = localStorage.getItem("telehound-theme");
  // Dark by default; remember explicit user choice only.
  const initial = stored === "light" || stored === "dark" ? stored : "dark";
  root.setAttribute("data-theme", initial);

  const themeBtn = document.getElementById("theme-toggle");
  if (themeBtn) {
    const syncLabel = () => {
      const dark = root.getAttribute("data-theme") === "dark";
      themeBtn.textContent = dark ? "Light" : "Dark";
      themeBtn.setAttribute("aria-pressed", dark ? "true" : "false");
    };
    syncLabel();
    themeBtn.addEventListener("click", () => {
      const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      localStorage.setItem("telehound-theme", next);
      syncLabel();
    });
  }

  const tabs = Array.from(document.querySelectorAll("[data-install-tab]"));
  const panels = Array.from(document.querySelectorAll("[data-install-panel]"));
  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      const id = tab.getAttribute("data-install-tab");
      tabs.forEach((t) => t.setAttribute("aria-selected", String(t === tab)));
      panels.forEach((p) => {
        p.hidden = p.getAttribute("data-install-panel") !== id;
      });
    });
  });

  document.querySelectorAll("[data-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const target = document.querySelector(btn.getAttribute("data-copy"));
      if (!target) return;
      const text = target.innerText.trim();
      const live = btn.parentElement && btn.parentElement.querySelector("[data-live]");
      try {
        await navigator.clipboard.writeText(text);
        const prev = btn.textContent;
        btn.textContent = "Copied";
        if (live) live.textContent = "Copied to clipboard";
        setTimeout(() => {
          btn.textContent = prev;
          if (live) live.textContent = "";
        }, 1400);
      } catch {
        btn.textContent = "Select & copy";
        if (live) live.textContent = "Clipboard unavailable — select the code and copy manually";
      }
    });
  });

  // Year in footer
  const y = document.getElementById("year");
  if (y) y.textContent = String(new Date().getFullYear());
})();
