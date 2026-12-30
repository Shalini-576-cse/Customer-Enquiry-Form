/** Accessible password visibility and admin registration validation. */
(() => {
  "use strict";

  document.querySelectorAll("[data-toggle-password]").forEach((button) => {
    button.addEventListener("click", () => {
      const targetId = button.dataset.togglePassword;
      const input = targetId ? document.getElementById(targetId) : null;
      if (!input) return;

      const showing = input.type === "text";
      input.type = showing ? "password" : "text";
      button.setAttribute("aria-pressed", showing ? "false" : "true");
      button.textContent = showing ? "Show" : "Hide";
      button.setAttribute("aria-label", showing ? "Show password" : "Hide password");
      input.focus({ preventScroll: true });
    });
  });

  const registrationForm = document.querySelector("[data-registration-form]");
  if (registrationForm) {
    const password = registrationForm.querySelector("#register_password");
    const confirmation = registrationForm.querySelector("#confirm_password");
    registrationForm.addEventListener("submit", (event) => {
      if (password.value !== confirmation.value) {
        event.preventDefault();
        confirmation.setCustomValidity("Passwords do not match.");
        confirmation.reportValidity();
      }
    });
    confirmation.addEventListener("input", () => confirmation.setCustomValidity(""));
  }
})();
