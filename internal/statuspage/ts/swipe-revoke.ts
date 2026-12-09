(() => {
  const rows = document.querySelectorAll<HTMLElement>("[data-swipe-revoke]");
  if (rows.length === 0) {
    return;
  }

  const LOCK_PX = 10;
  const HORIZONTAL_RATIO = 1.5;
  const CLOSE_FALLBACK_MS = 240;
  const SUPPRESS_CLICK_MS = 80;

  interface Gesture {
    row: HTMLElement;
    pointerId: number;
    startX: number;
    startY: number;
    wasOpen: boolean;
    isRTL: boolean;
    actionWidth: number;
    state: "pending" | "horizontal" | "vertical";
    currentOffset: number;
  }

  const buttons = new WeakMap<HTMLElement, HTMLButtonElement>();
  const closeTimers = new WeakMap<HTMLElement, number>();
  const closeHandlers = new WeakMap<HTMLElement, (e: TransitionEvent) => void>();

  let openRow: HTMLElement | null = null;
  let gesture: Gesture | null = null;
  let suppressClickRow: HTMLElement | null = null;
  let suppressClickTimer: number | undefined;

  const prefersReducedMotion = (): boolean =>
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const getForm = (row: HTMLElement): HTMLFormElement | null =>
    row.querySelector<HTMLFormElement>("form.revoke-form");

  const getXButton = (row: HTMLElement): HTMLButtonElement | null =>
    row.querySelector<HTMLButtonElement>("form.revoke-form button[type='submit']");

  const clearSuppressClick = (): void => {
    suppressClickRow = null;
    if (suppressClickTimer !== undefined) {
      window.clearTimeout(suppressClickTimer);
      suppressClickTimer = undefined;
    }
  };

  const scheduleSuppressClick = (row: HTMLElement): void => {
    clearSuppressClick();
    suppressClickRow = row;
    suppressClickTimer = window.setTimeout(() => {
      suppressClickRow = null;
      suppressClickTimer = undefined;
    }, SUPPRESS_CLICK_MS);
  };

  const ensureButton = (row: HTMLElement): HTMLButtonElement | null => {
    const existing = buttons.get(row);
    if (existing !== undefined) {
      return existing;
    }
    const form = getForm(row);
    if (form === null) {
      return null;
    }
    const xBtn = getXButton(row);
    const label = xBtn?.getAttribute("aria-label") ?? "Revoke";
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "swipe-revoke-btn";
    btn.textContent = row.dataset["swipeRevoke"] === "Revoke Grant" ? "Revoke Grant" : "Revoke";
    btn.setAttribute("aria-label", label);
    btn.hidden = true;
    btn.addEventListener("click", (e: MouseEvent) => {
      e.stopPropagation();
      // Only a row that is fully open may submit: during a re-drag of an
      // open row, openRow still points at it but swipe-open is removed.
      if (row !== openRow || !row.classList.contains("swipe-open")) {
        return;
      }
      if (typeof form.requestSubmit === "function") {
        form.requestSubmit();
      } else {
        form.submit();
      }
    });
    row.appendChild(btn);
    buttons.set(row, btn);
    return btn;
  };

  const clearPendingClose = (row: HTMLElement): void => {
    const timer = closeTimers.get(row);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      closeTimers.delete(row);
    }
    const handler = closeHandlers.get(row);
    const btn = buttons.get(row);
    if (handler !== undefined && btn !== undefined) {
      btn.removeEventListener("transitionend", handler);
      closeHandlers.delete(row);
    }
    row.classList.remove("swipe-closing");
  };

  const finishClose = (row: HTMLElement): void => {
    clearPendingClose(row);
    row.classList.remove("swipe-open", "swipe-dragging", "swipe-rtl");
    row.style.removeProperty("--swipe-x");
    const btn = buttons.get(row);
    if (btn !== undefined) {
      btn.hidden = true;
      btn.removeAttribute("tabindex");
      btn.removeAttribute("aria-hidden");
    }
  };

  const closeRow = (row: HTMLElement, animate: boolean): void => {
    if (openRow === row) {
      openRow = null;
    }
    clearPendingClose(row);
    const btn = buttons.get(row);
    row.classList.remove("swipe-open", "swipe-dragging");
    if (!animate || prefersReducedMotion() || btn === undefined || btn.hidden) {
      finishClose(row);
      return;
    }
    btn.tabIndex = -1;
    btn.setAttribute("aria-hidden", "true");
    row.classList.add("swipe-closing");
    row.style.removeProperty("--swipe-x");
    const onEnd = (e: TransitionEvent): void => {
      if (e.target === btn && e.propertyName === "transform") {
        finishClose(row);
      }
    };
    closeHandlers.set(row, onEnd);
    btn.addEventListener("transitionend", onEnd);
    closeTimers.set(
      row,
      window.setTimeout(() => {
        finishClose(row);
      }, CLOSE_FALLBACK_MS),
    );
  };

  const setRowOpen = (row: HTMLElement, isRTL: boolean, actionWidth: number): void => {
    if (openRow !== null && openRow !== row) {
      closeRow(openRow, true);
    }
    clearPendingClose(row);
    const btn = ensureButton(row);
    if (btn === null) {
      return;
    }
    btn.hidden = false;
    btn.removeAttribute("tabindex");
    btn.removeAttribute("aria-hidden");
    const sign = isRTL ? 1 : -1;
    row.classList.toggle("swipe-rtl", isRTL);
    row.classList.remove("swipe-dragging");
    row.classList.add("swipe-open");
    row.style.setProperty("--swipe-x", `${sign * actionWidth}px`);
    openRow = row;
  };

  const detachGestureListeners = (): void => {
    window.removeEventListener("pointermove", onPointerMove);
    window.removeEventListener("pointerup", onPointerUp);
    window.removeEventListener("pointercancel", onPointerCancel);
  };

  const onPointerMove = (e: PointerEvent): void => {
    if (gesture === null || e.pointerId !== gesture.pointerId) {
      return;
    }
    if (gesture.state === "vertical") {
      return;
    }

    const dx = e.clientX - gesture.startX;
    const dy = e.clientY - gesture.startY;
    const absX = Math.abs(dx);
    const absY = Math.abs(dy);
    const sign = gesture.isRTL ? 1 : -1;
    const revealDelta = dx * sign;

    if (gesture.state === "pending") {
      if (absX > LOCK_PX && absX > absY * HORIZONTAL_RATIO) {
        if (!gesture.wasOpen && revealDelta <= 0) {
          gesture.state = "vertical";
          return;
        }
        if (openRow !== null && openRow !== gesture.row) {
          closeRow(openRow, true);
        }
        clearPendingClose(gesture.row);
        const btn = ensureButton(gesture.row);
        if (btn === null) {
          gesture.state = "vertical";
          return;
        }
        gesture.state = "horizontal";
        gesture.row.classList.toggle("swipe-rtl", gesture.isRTL);
        gesture.row.classList.remove("swipe-open");
        gesture.row.classList.add("swipe-dragging");
        btn.hidden = false;
        btn.tabIndex = -1;
        btn.setAttribute("aria-hidden", "true");
        const measured = btn.offsetWidth;
        gesture.actionWidth = measured > 0 ? measured : 76;
        try {
          gesture.row.setPointerCapture(e.pointerId);
        } catch {
          // Ignore when capture is unavailable.
        }
      } else if (absY > LOCK_PX) {
        gesture.state = "vertical";
        return;
      } else {
        return;
      }
    }

    const base = gesture.wasOpen ? gesture.actionWidth : 0;
    const offset = Math.max(0, Math.min(gesture.actionWidth, base + revealDelta));
    gesture.currentOffset = offset;
    if (!prefersReducedMotion()) {
      gesture.row.style.setProperty("--swipe-x", `${sign * offset}px`);
    }
  };

  const endGesture = (e: PointerEvent, canceled: boolean): void => {
    if (gesture === null || e.pointerId !== gesture.pointerId) {
      return;
    }
    const g = gesture;
    gesture = null;
    detachGestureListeners();
    try {
      if (g.row.hasPointerCapture(e.pointerId)) {
        g.row.releasePointerCapture(e.pointerId);
      }
    } catch {
      // Ignore if capture was already released.
    }

    if (g.state === "horizontal") {
      scheduleSuppressClick(g.row);
      if (canceled) {
        if (g.wasOpen) {
          setRowOpen(g.row, g.isRTL, g.actionWidth);
        } else {
          closeRow(g.row, !prefersReducedMotion() && g.currentOffset > 0);
        }
        return;
      }
      const openThreshold = Math.min(g.actionWidth * 0.4, 32);
      const closeThreshold = Math.min(g.actionWidth * 0.35, 24);
      const shouldOpen = g.wasOpen
        ? g.currentOffset > g.actionWidth - closeThreshold
        : g.currentOffset >= openThreshold;
      if (shouldOpen) {
        setRowOpen(g.row, g.isRTL, g.actionWidth);
      } else {
        closeRow(g.row, !prefersReducedMotion() && g.currentOffset > 0);
      }
      return;
    }

    if (!canceled && g.state === "pending" && g.wasOpen) {
      const target = e.target instanceof Element ? e.target : null;
      if (target === null || target.closest("button, a, input, summary, .pill-tip") === null) {
        closeRow(g.row, true);
      }
    }
  };

  const onPointerUp = (e: PointerEvent): void => {
    endGesture(e, false);
  };

  const onPointerCancel = (e: PointerEvent): void => {
    endGesture(e, true);
  };

  const onRowPointerDown = (e: PointerEvent): void => {
    if (!e.isPrimary || (e.pointerType !== "touch" && e.pointerType !== "pen")) {
      return;
    }
    const row = e.currentTarget;
    if (!(row instanceof HTMLElement)) {
      return;
    }
    if (e.target instanceof Element && e.target.closest(".swipe-revoke-btn") !== null) {
      return;
    }
    if (getForm(row) === null) {
      return;
    }
    if (gesture !== null) {
      detachGestureListeners();
      if (gesture.state === "horizontal") {
        closeRow(gesture.row, false);
      }
      gesture = null;
    }
    const isRTL = window.getComputedStyle(row).direction === "rtl";
    const wasOpen = openRow === row;
    const existingBtn = buttons.get(row);
    const width = existingBtn !== undefined && !existingBtn.hidden ? existingBtn.offsetWidth : 0;
    gesture = {
      row,
      pointerId: e.pointerId,
      startX: e.clientX,
      startY: e.clientY,
      wasOpen,
      isRTL,
      actionWidth: width,
      state: "pending",
      currentOffset: wasOpen ? width : 0,
    };
    window.addEventListener("pointermove", onPointerMove);
    window.addEventListener("pointerup", onPointerUp);
    window.addEventListener("pointercancel", onPointerCancel);
  };

  const onRowClickCapture = (e: MouseEvent): void => {
    const row = e.currentTarget;
    if (row instanceof HTMLElement && suppressClickRow === row) {
      clearSuppressClick();
      e.preventDefault();
      e.stopPropagation();
    }
  };

  rows.forEach((row) => {
    row.addEventListener("pointerdown", onRowPointerDown);
    row.addEventListener("click", onRowClickCapture, true);
  });

  document.addEventListener(
    "pointerdown",
    (e: PointerEvent) => {
      clearSuppressClick();
      if (openRow === null) {
        return;
      }
      if (e.target instanceof Node && openRow.contains(e.target)) {
        return;
      }
      closeRow(openRow, true);
    },
    true,
  );

  document.addEventListener("keydown", (e: KeyboardEvent) => {
    if (e.key !== "Escape" || openRow === null) {
      return;
    }
    const row = openRow;
    const btn = buttons.get(row);
    const hadFocus = btn !== undefined && document.activeElement === btn;
    closeRow(row, true);
    if (hadFocus) {
      getXButton(row)?.focus();
    }
    e.preventDefault();
  });

  document.addEventListener(
    "toggle",
    (e: Event) => {
      if (openRow === null || !(e.target instanceof HTMLDetailsElement) || e.target.open) {
        return;
      }
      if (e.target.contains(openRow)) {
        closeRow(openRow, false);
      }
    },
    true,
  );

  window.addEventListener("resize", () => {
    if (openRow !== null) {
      closeRow(openRow, false);
    }
  });
})();
