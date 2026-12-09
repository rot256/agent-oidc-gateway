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

  const clock = container.querySelector<HTMLElement>(".countdown-clock") ?? container;
  const loadedAt = performance.now();
  const totalMs = initialSeconds * 1000;
  const warnMs = 2 * 60 * 1000;
  let timer: number | undefined;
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

  const tick = (): void => {
    timer = undefined;
    if (submitting) {
      return;
    }
    const remainingMs = totalMs - (performance.now() - loadedAt);
    if (remainingMs <= 0) {
      clock.textContent = "0:00";
      window.location.reload();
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

  document.addEventListener("submit", () => {
    submitting = true;
    clearTimer();
  });

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && !submitting) {
      clearTimer();
      tick();
    }
  });

  tick();
})();
