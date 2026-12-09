(() => {
  if (document.querySelector("[data-close-tab]") !== null) {
    window.close();
    return;
  }

  const container = document.querySelector<HTMLElement>("[data-expires-at]");
  if (container === null) {
    return;
  }
  const rawDeadline = container.dataset["expiresAt"];
  if (rawDeadline === undefined) {
    return;
  }
  const deadline = Date.parse(rawDeadline);
  if (!Number.isFinite(deadline)) {
    return;
  }

  const clock = container.querySelector<HTMLElement>(".countdown-clock") ?? container;
  const warnMs = 2 * 60 * 1000;
  let timer: number | undefined;
  let lastMinuteLabel = "";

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

  const formatAccessible = (remainingMs: number): string => {
    if (remainingMs < 60 * 1000) {
      return "Request expires in less than 1 min";
    }
    const minutes = Math.ceil(remainingMs / (60 * 1000));
    return `Request expires in ${minutes} min`;
  };

  const leave = (): void => {
    if (timer !== undefined) {
      window.clearTimeout(timer);
      timer = undefined;
    }
    window.location.replace("/");
  };

  const tick = (): void => {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      clock.textContent = "0:00";
      leave();
      return;
    }

    const totalSeconds = Math.ceil(remainingMs / 1000);
    clock.textContent = formatClock(totalSeconds);

    const minuteLabel = formatAccessible(remainingMs);
    if (minuteLabel !== lastMinuteLabel) {
      lastMinuteLabel = minuteLabel;
      container.setAttribute("aria-label", minuteLabel);
    }

    const soon = remainingMs < warnMs;
    container.classList.toggle("warning-text", soon);
    container.classList.toggle("muted", !soon);

    const nextDelay = remainingMs % 1000 || 1000;
    timer = window.setTimeout(tick, Math.min(nextDelay, remainingMs));
  };

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) {
      if (timer !== undefined) {
        window.clearTimeout(timer);
        timer = undefined;
      }
      tick();
    }
  });

  tick();
})();
