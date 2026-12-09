// Code generated from ts/countdown.ts (src:sha256:2a818ef065441817f9d3da7c41d53dbd29af1a9fd6b3cdb0dd775fa360e93046 out:sha256:2837f3c919f80dc9e4076f969fd878c22f208281891440a7c0aeb619fbb134ee); DO NOT EDIT.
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
    const refreshUrl = sameOriginApprovePath(container.dataset["refreshUrl"] ?? "");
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
    function sameOriginApprovePath(raw) {
        if (raw === "") {
            return "";
        }
        let resolved;
        try {
            resolved = new URL(raw, window.location.href);
        }
        catch {
            return "";
        }
        if (resolved.origin !== window.location.origin || !resolved.pathname.startsWith("/approve/")) {
            return "";
        }
        return resolved.pathname + resolved.search;
    }
})();
