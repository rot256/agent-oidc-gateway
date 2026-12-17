for (const editor of document.querySelectorAll(".rename")) {
  const toggle = editor.querySelector("summary");
  const label = toggle.querySelector("bdi");
  const form = editor.querySelector("form");
  const input = form.elements.namedItem("name");
  const error = form.querySelector('[role="alert"]');
  editor.addEventListener("toggle", () => {
    if (editor.open) {
      input.focus();
      input.select();
    } else {
      form.reset();
      error.textContent = "";
    }
  });
  // Clicking the close control must not commit the edit on blur.
  toggle.addEventListener("mousedown", event => {
    if (editor.open) event.preventDefault();
  });
  input.addEventListener("keydown", event => {
    if (event.key === "Escape" && !input.readOnly) {
      editor.open = false;
      toggle.focus();
    }
  });
  input.addEventListener("blur", event => {
    if (editor.open && event.relatedTarget !== toggle) form.requestSubmit();
  });
  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (input.readOnly) return;
    const name = input.value.trim();
    if (name === input.defaultValue) {
      editor.open = false;
      return;
    }
    input.readOnly = true;
    error.textContent = "";
    const body = new URLSearchParams(new FormData(form));
    body.set("inline", "1");
    try {
      const response = await fetch(form.action, {method: "POST", body, redirect: "error", keepalive: true});
      if (response.status !== 204) throw new Error();
      input.defaultValue = name || label.title;
      label.textContent = input.defaultValue;
      const end = editor.closest(".agent-top")?.querySelector(".agent-end-form button");
      if (end) {
        end.title = "End Access for " + label.textContent;
        end.setAttribute("aria-label", end.title);
      }
      editor.open = false;
    } catch {
      error.textContent = "Name not saved. Press Enter to retry.";
    } finally {
      input.readOnly = false;
    }
  });
}
