// Code generated from ts/countdown.ts (src:sha256:fc785136ca4605581de2fb303588d6398a1ff64f062487918aac49b076554aec out:sha256:cc62b1234ab3b5c5db126f9116f037d2ad52126e1238e61dc4421a81a5283c9f); DO NOT EDIT.
"use strict";
(() => {
    if (document.querySelector("[data-close-tab]") !== null) {
        window.close();
        return;
    }
    const container = document.querySelector("[data-remaining-seconds]");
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
    const rawRefreshUrl = container.dataset["refreshUrl"] ?? "";
    const refreshUrl = rawRefreshUrl.startsWith("/") && rawRefreshUrl[1] !== "/" && rawRefreshUrl[1] !== "\\"
        ? rawRefreshUrl
        : "";
    const clock = container.querySelector(".countdown-clock") ?? container;
    const loadedAt = performance.now();
    const totalMs = initialSeconds * 1000;
    const warnMs = 2 * 60 * 1000;
    const submitPauseMs = 5 * 1000;
    let timer;
    let submitTimer;
    let submitting = false;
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
    const clearTimer = () => {
        if (timer !== undefined) {
            window.clearTimeout(timer);
            timer = undefined;
        }
    };
    const clearSubmitPause = () => {
        submitting = false;
        if (submitTimer !== undefined) {
            window.clearTimeout(submitTimer);
            submitTimer = undefined;
        }
    };
    const tick = () => {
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
    document.addEventListener("submit", (e) => {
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
})();
