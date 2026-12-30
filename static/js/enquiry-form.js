/**
 * Client-side validation, accessible error announcements, and AJAX submission
 * for the Interior Design Studio customer enquiry form.
 */
(() => {
  "use strict";

  const form = document.getElementById("enquiry-form");
  if (!form) return;

  const submitBtn = document.getElementById("submit-btn");
  const successBanner = document.getElementById("form-success");
  const successText = document.getElementById("form-success-text");
  const errorSummary = document.getElementById("form-error-summary");
  const errorSummaryText = document.getElementById("form-error-summary-text");
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');

  // Disable native tooltip bubbles so our inline messages and focus routing run consistently.
  form.noValidate = true;

  const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
  const PHONE_ALLOWED_RE = /^[0-9+\-\s().]+$/;
  const CONTROL_CHAR_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;
  const LETTER_RE = /\p{L}/u;

  const supportsUserInvalid = CSS.supports("selector(:user-invalid)");
  const dirtyState = new WeakMap();
  const flagged = new WeakSet();
  const announced = new WeakSet();

  // Single polite live region for announcing errors on blur/change.
  const announcer = document.createElement("div");
  announcer.setAttribute("aria-live", "polite");
  announcer.classList.add("visually-hidden");
  document.body.append(announcer);

  let announceTimer;
  let announcedField;

  const controls = Array.from(form.querySelectorAll("input, select, textarea")).filter(
    (el) => el.type !== "hidden" && el.name !== "website"
  );

  function getErrorElement(el) {
    const id = el.dataset.error;
    return id ? document.getElementById(id) : null;
  }

  function setErrorText(el, message) {
    const errorEl = getErrorElement(el);
    if (!errorEl) return;
    const textEl = errorEl.querySelector(".error-text");
    if (textEl) {
      textEl.textContent = message;
    } else {
      errorEl.textContent = message;
    }
  }

  function setErrorVisible(el, shown) {
    const errorEl = getErrorElement(el);
    if (!errorEl) return;
    if (shown) {
      errorEl.dataset.visible = "true";
    } else {
      delete errorEl.dataset.visible;
    }
  }

  function linkError(el, shown) {
    const errorId = el.dataset.error;
    if (!errorId) return;
    const ids = (el.getAttribute("aria-describedby") || "")
      .split(/\s+/)
      .filter((id) => id && id !== errorId);
    if (shown) ids.push(errorId);
    if (ids.length) el.setAttribute("aria-describedby", ids.join(" "));
    else el.removeAttribute("aria-describedby");
  }

  function spokenLabel(el) {
    const labelEl = el.labels?.[0];
    if (!labelEl) return "";
    const copy = labelEl.cloneNode(true);
    copy.querySelectorAll('[aria-hidden="true"]').forEach((node) => node.remove());
    return copy.textContent.replace(/\s+/g, " ").trim();
  }

  function announceError(el) {
    const errorEl = getErrorElement(el);
    if (!errorEl) return;
    const label = spokenLabel(el);
    const message = errorEl.textContent.replace(/\s+/g, " ").trim();
    clearTimeout(announceTimer);
    announcer.textContent = "";
    announcedField = el;
    announceTimer = setTimeout(() => {
      announcer.textContent = label ? `${label}: ${message}` : message;
    }, 500);
  }

  function validateField(el) {
    const raw = typeof el.value === "string" ? el.value : "";
    let message = "";

    switch (el.name) {
      case "name": {
        const value = raw.replace(/\s+/g, " ").trim();
        if (!value) {
          message = "Please enter your full name.";
        } else if (value.length < 2 || value.length > 100) {
          message = "Name must be between 2 and 100 characters.";
        } else if (CONTROL_CHAR_RE.test(value)) {
          message = "Name contains invalid control characters.";
        } else if (!LETTER_RE.test(value)) {
          message = "Please enter a valid name containing letters.";
        }
        break;
      }

      case "phone": {
        const value = raw.replace(/\s+/g, " ").trim();
        const digits = value.replace(/\D/g, "");
        if (!value) {
          message = "Please enter your phone number.";
        } else if (value.length > 25 || !PHONE_ALLOWED_RE.test(value)) {
          message = "Use digits and optional +, -, spaces, or parentheses only.";
        } else if (digits.length < 7 || digits.length > 15) {
          message = "Enter a valid phone number containing 7 to 15 digits.";
        }
        break;
      }

      case "email": {
        const value = raw.replace(/\s+/g, " ").trim();
        if (!value) {
          message = "Please enter your email address.";
        } else if (
          value.length > 254 ||
          CONTROL_CHAR_RE.test(value) ||
          !EMAIL_RE.test(value)
        ) {
          message = "Enter an email address in the format name@example.com.";
        }
        break;
      }

      case "service": {
        if (!raw.trim()) {
          message = "Please select an interior design service.";
        }
        break;
      }

      case "message": {
        const value = raw.replace(/\r\n/g, "\n").trim();
        if (!value) {
          message = "Please share a brief description of your project.";
        } else if (value.length < 10) {
          message = "Please provide at least 10 characters about your enquiry.";
        } else if (value.length > 2000) {
          message = "Message must be 2,000 characters or fewer.";
        } else if (CONTROL_CHAR_RE.test(value)) {
          message = "Message contains invalid control characters.";
        }
        break;
      }

      default:
        break;
    }

    el.setCustomValidity(message);
    if (message) {
      setErrorText(el, message);
    }
    return message === "";
  }

  function applyFieldState(el, { isValid, showVisual, announce }) {
    if (!isValid && showVisual) {
      el.classList.add("user-invalid-fallback");
      el.classList.remove("user-valid-fallback");
      el.setAttribute("aria-invalid", "true");
      linkError(el, true);
      setErrorVisible(el, true);
      flagged.add(el);

      if (announce && !announced.has(el)) {
        announceError(el);
        announced.add(el);
      }
    } else if (isValid) {
      el.classList.remove("user-invalid-fallback", "server-invalid");
      if (showVisual) {
        el.classList.add("user-valid-fallback");
      }
      el.setAttribute("aria-invalid", "false");
      linkError(el, false);
      setErrorVisible(el, false);
      flagged.delete(el);
      announced.delete(el);
      if (announcedField === el) {
        clearTimeout(announceTimer);
        announcer.textContent = "";
      }
    } else if (flagged.has(el) || el.getAttribute("aria-invalid") !== "true") {
      el.setAttribute("aria-invalid", "false");
      linkError(el, false);
      setErrorVisible(el, false);
    }
  }

  function hideFeedbackBanners() {
    if (successBanner) successBanner.hidden = true;
    if (errorSummary) errorSummary.hidden = true;
  }

  function showSuccess(message, referenceId) {
    if (errorSummary) errorSummary.hidden = true;
    if (!successBanner || !successText) return;
    successText.textContent = referenceId
      ? `${message} Reference #${referenceId}.`
      : message;
    successBanner.hidden = false;
    successBanner.focus();
  }

  function showErrorSummary(message) {
    if (successBanner) successBanner.hidden = true;
    if (!errorSummary || !errorSummaryText) return;
    errorSummaryText.textContent = message;
    errorSummary.hidden = false;
    errorSummary.focus();
  }

  function clearAllFieldStates() {
    controls.forEach((el) => {
      dirtyState.delete(el);
      flagged.delete(el);
      announced.delete(el);
      el.setCustomValidity("");
      el.classList.remove("user-invalid-fallback", "user-valid-fallback", "server-invalid");
      el.setAttribute("aria-invalid", "false");
      linkError(el, false);
      setErrorVisible(el, false);
    });
  }

  // Initialize ARIA state without prematurely flagging untouched required fields.
  controls.forEach((el) => {
    if (el.classList.contains("server-invalid")) {
      flagged.add(el);
      el.setAttribute("aria-invalid", "true");
      linkError(el, true);
      setErrorVisible(el, true);
    } else {
      el.setAttribute("aria-invalid", "false");
    }
  });

  // Validate gently on blur/change after interaction; clear errors as soon as fixed.
  controls.forEach((el) => {
    el.addEventListener("input", () => {
      const state = dirtyState.get(el) || { interacted: false, blurred: false };
      state.interacted = true;
      dirtyState.set(el, state);

      el.classList.remove("server-invalid");
      const isValid = validateField(el);

      // Clear error immediately once corrected; only show errors on input if already flagged.
      if (isValid) {
        applyFieldState(el, { isValid: true, showVisual: state.blurred, announce: false });
      } else if (flagged.has(el)) {
        applyFieldState(el, { isValid: false, showVisual: true, announce: false });
      }
    });

    el.addEventListener("change", () => {
      const state = dirtyState.get(el) || { interacted: false, blurred: false };
      state.interacted = true;
      state.blurred = true;
      dirtyState.set(el, state);

      el.classList.remove("server-invalid");
      const isValid = validateField(el);
      applyFieldState(el, {
        isValid,
        showVisual: !isValid || state.interacted,
        announce: !isValid,
      });
    });

    el.addEventListener("blur", () => {
      const state = dirtyState.get(el) || { interacted: false, blurred: false };
      state.blurred = true;
      dirtyState.set(el, state);

      if (!state.interacted && !flagged.has(el)) {
        return;
      }

      const isValid = validateField(el);
      const showVisual = supportsUserInvalid
        ? !isValid && (el.matches(":user-invalid") || state.interacted)
        : !isValid;

      applyFieldState(el, {
        isValid,
        showVisual: isValid ? state.interacted : showVisual,
        announce: !isValid,
      });
    });
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    hideFeedbackBanners();

    let firstInvalid = null;

    controls.forEach((el) => {
      dirtyState.set(el, { interacted: true, blurred: true });
      const isValid = validateField(el);
      if (!isValid) {
        announced.add(el); // Focus moving to the first invalid control announces it.
        applyFieldState(el, { isValid: false, showVisual: true, announce: false });
        if (!firstInvalid) firstInvalid = el;
      } else {
        applyFieldState(el, { isValid: true, showVisual: true, announce: false });
      }
    });

    if (firstInvalid) {
      firstInvalid.focus();
      return;
    }

    const originalLabel = submitBtn.textContent;
    submitBtn.disabled = true;
    submitBtn.textContent = "Submitting…";

    const payload = {
      name: form.elements.name.value,
      phone: form.elements.phone.value,
      email: form.elements.email.value,
      service: form.elements.service.value,
      message: form.elements.message.value,
      website: form.elements.website ? form.elements.website.value : "",
      form_token: form.elements.form_token ? form.elements.form_token.value : "",
    };

    try {
      const response = await fetch("/api/enquiries", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "X-CSRF-Token": csrfMeta ? csrfMeta.getAttribute("content") : "",
        },
        body: JSON.stringify(payload),
      });

      const data = await response.json().catch(() => ({}));

      if (response.ok) {
        form.reset();
        clearAllFieldStates();
        showSuccess(
          data.message || "Thank you for your enquiry. Our studio team will be in touch shortly.",
          data.id
        );
        return;
      }

      if (response.status === 400 && data.field_errors) {
        let firstServerInvalid = null;
        Object.entries(data.field_errors).forEach(([fieldName, message]) => {
          const field = form.elements[fieldName];
          if (!field) return;
          field.classList.add("server-invalid");
          field.setCustomValidity(message);
          setErrorText(field, message);
          announced.add(field);
          applyFieldState(field, { isValid: false, showVisual: true, announce: false });
          if (!firstServerInvalid) firstServerInvalid = field;
        });

        if (firstServerInvalid) {
          firstServerInvalid.focus();
          return;
        }
      }

      showErrorSummary(
        data.error || "We could not submit your enquiry. Please check your details and try again."
      );
    } catch (_err) {
      showErrorSummary(
        "A network error prevented your enquiry from being sent. Please check your connection and try again."
      );
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = originalLabel;
    }
  });
})();
