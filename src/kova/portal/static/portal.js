// Kova portal: small progressive enhancements. Every form also works without this script.
{
  const csrf = document.querySelector('meta[name="csrf"]')?.content || "";
  const toast = document.createElement("div");
  toast.className = "toast";
  toast.setAttribute("role", "status");
  document.body.append(toast);
  let timer;
  const say = (text) => {
    toast.textContent = text;
    toast.classList.add("show");
    clearTimeout(timer);
    timer = setTimeout(() => toast.classList.remove("show"), 2200);
  };

  // Access switches save immediately.
  for (const form of document.querySelectorAll("form.js-toggle")) {
    const box = form.querySelector('input[type="checkbox"]');
    form.querySelector("noscript")?.remove();
    box?.addEventListener("change", async () => {
      const data = new FormData(form);
      data.set("on", box.checked ? "1" : "0");
      box.disabled = true;
      try {
        const res = await fetch(form.action, { method: "POST", body: data, headers: { "X-CSRF": csrf, "Accept": "application/json" } });
        if (!res.ok) throw new Error();
        say(box.checked ? `${form.dataset.label} enabled` : `${form.dataset.label} disabled`);
      } catch {
        box.checked = !box.checked;
        say("Couldn't save. Try again.");
      } finally {
        box.disabled = false;
      }
    });
  }

  // Copy buttons.
  for (const btn of document.querySelectorAll("[data-copy]")) {
    btn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(btn.dataset.copy);
        say("Copied");
      } catch {
        say("Select the text and copy it");
      }
    });
  }

  // Confirm destructive actions in a proper dialog.
  const dialog = document.getElementById("confirm");
  let pending = null;
  for (const form of document.querySelectorAll("form[data-confirm]")) {
    form.addEventListener("submit", (e) => {
      if (form.dataset.confirmed === "1" || !dialog) return;
      e.preventDefault();
      pending = form;
      dialog.querySelector("h2").textContent = form.dataset.confirm;
      dialog.querySelector("p").textContent = form.dataset.detail || "";
      dialog.querySelector(".go").textContent = form.dataset.action || "Confirm";
      dialog.showModal();
    });
  }
  dialog?.querySelector(".go")?.addEventListener("click", () => {
    dialog.close();
    if (pending) { pending.dataset.confirmed = "1"; pending.requestSubmit(); }
  });
  dialog?.querySelector(".cancel")?.addEventListener("click", () => dialog.close());
}
