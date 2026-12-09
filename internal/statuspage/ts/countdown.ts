(() => {
  if (document.querySelector("[data-close-tab]") !== null) {
    window.close();
    return;
  }

  const container = document.querySelector<HTMLElement>("[data-remaining-seconds]");
  if (container === null) {
    return;
  }
  const rawSeconds = container.dataset["remainingSeconds"];
  if (rawSeconds === undefined) {
    return;
  }
  const initialSeconds = Number(rawSeconds);
  if (!Number.isFinite(initialSeconds) || initialSeconds < 0) {
    return;
  }

  // Resolve the server-rendered refresh path the way the browser will and
  // accept it only if it stays on this origin under /approve/. Browsers
  // strip tabs and newlines and treat "\\" like "/", so prefix checks on
  // the raw string are not enough.
  const refreshUrl = sameOriginApprovePath(container.dataset["refreshUrl"] ?? "");

  const clock = container.querySelector<HTMLElement>(".countdown-clock") ?? container;
  const loadedAt = performance.now();
  const totalMs = initialSeconds * 1000;
  const warnMs = 2 * 60 * 1000;
  const submitPauseMs = 5 * 1000;
  let timer: number | undefined;
  let submitTimer: number | undefined;
  let submitting = false;

  const pad = (value: number): string => String(value).padStart(2, "0");

  const formatClock = (totalSeconds: number): string => {
    const hours = Math.floor(totalSeconds / 3600);
    const minutes = Math.floor((totalSeconds % 3600) / 60);
    const seconds = totalSeconds % 60;
    if (hours > 0) {
      return `${hours}:${pad(minutes)}:${pad(seconds)}`;
    }
    return `${minutes}:${pad(seconds)}`;
  };

  const clearTimer = (): void => {
    if (timer !== undefined) {
      window.clearTimeout(timer);
      timer = undefined;
    }
  };

  const clearSubmitPause = (): void => {
    submitting = false;
    if (submitTimer !== undefined) {
      window.clearTimeout(submitTimer);
      submitTimer = undefined;
    }
  };

  const tick = (): void => {
    timer = undefined;
    const remainingMs = totalMs - (performance.now() - loadedAt);
    if (remainingMs <= 0) {
      clock.textContent = "0:00";
      container.classList.toggle("warning-text", true);
      container.classList.toggle("muted", false);
      if (!submitting && refreshUrl !== "") {
        window.location.replace(refreshUrl);
      }
      return;
    }

    const totalSeconds = Math.ceil(remainingMs / 1000);
    clock.textContent = formatClock(totalSeconds);

    const soon = remainingMs < warnMs;
    container.classList.toggle("warning-text", soon);
    container.classList.toggle("muted", !soon);

    const nextDelay = remainingMs % 1000 || 1000;
    timer = window.setTimeout(tick, Math.min(nextDelay, remainingMs));
  };

  document.addEventListener("submit", (e: SubmitEvent) => {
    if (e.defaultPrevented) {
      return;
    }
    clearSubmitPause();
    submitting = true;
    submitTimer = window.setTimeout(() => {
      submitting = false;
      submitTimer = undefined;
      clearTimer();
      tick();
    }, submitPauseMs);
  });

  window.addEventListener("pageshow", () => {
    clearSubmitPause();
    clearTimer();
    tick();
  });

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) {
      clearTimer();
      tick();
    }
  });

  tick();

  function sameOriginApprovePath(raw: string): string {
    if (raw === "") {
      return "";
    }
    let resolved: URL;
    try {
      resolved = new URL(raw, window.location.href);
    } catch {
      return "";
    }
    if (resolved.origin !== window.location.origin || !resolved.pathname.startsWith("/approve/")) {
      return "";
    }
    return resolved.pathname + resolved.search;
  }
})();
