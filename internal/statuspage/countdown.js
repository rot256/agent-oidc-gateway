// Code generated from ts/countdown.ts (sha256:fc6844652cc77a249ee499e54415096f77afbd8e3a55d88db564d7cbecb24fcb); DO NOT EDIT.
"use strict";
(() => {
    const container = document.querySelector("[data-expires-at]");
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
    const clock = container.querySelector(".countdown-clock") ?? container;
    const warnMs = 2 * 60 * 1000;
    let timer;
    let lastMinuteLabel = "";
    const pad = (value) => String(value).padStart(2, "0");
    const formatClock = (totalSeconds) => {
        const hours = Math.floor(totalSeconds / 3600);
        const minutes = Math.floor((totalSeconds % 3600) / 60);
        const seconds = totalSeconds % 60;
        if (hours > 0) {
            return `${hours}:${pad(minutes)}:${pad(seconds)}`;
        }
        return `${minutes}:${pad(seconds)}`;
    };
    const formatAccessible = (remainingMs) => {
        if (remainingMs < 60 * 1000) {
            return "Request expires in less than 1 min";
        }
        const minutes = Math.ceil(remainingMs / (60 * 1000));
        return `Request expires in ${minutes} min`;
    };
    const leave = () => {
        if (timer !== undefined) {
            window.clearTimeout(timer);
            timer = undefined;
        }
        window.location.replace("/");
    };
    const tick = () => {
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
