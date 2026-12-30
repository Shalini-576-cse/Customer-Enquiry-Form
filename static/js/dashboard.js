/**
 * Owner dashboard interactions: search, status filter, inline status updates,
 * safe plain-text DOM rendering, and native <dialog> delete confirmation.
 */
(() => {
  "use strict";

  const tbody = document.getElementById("enquiries-tbody");
  const tableWrapper = document.getElementById("enquiries-table-wrapper");
  const emptyState = document.getElementById("empty-state");
  const emptyStateTitle = document.getElementById("empty-state-title");
  const emptyStateText = document.getElementById("empty-state-text");
  const filterForm = document.getElementById("filter-form");
  const searchInput = document.getElementById("search-input");
  const statusFilter = document.getElementById("status-filter");
  const clearFiltersBtn = document.getElementById("clear-filters-btn");
  const resultsSummary = document.getElementById("results-summary");
  const noticeBanner = document.getElementById("dashboard-notice");
  const deleteDialog = document.getElementById("delete-dialog");
  const deleteDialogName = document.getElementById("delete-dialog-name");
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');

  if (!tbody || !filterForm) return;

  // Progressively hide per-row Save button now that JS auto-saves status updates.
  document.documentElement.classList.add("js-enhanced");

  const STATUSES = ["New", "Contacted", "Closed"];
  let pendingDelete = null;
  let searchTimer = null;
  let fetchController = null;
  let noticeTimer = null;

  function getCsrfToken() {
    return csrfMeta ? csrfMeta.getAttribute("content") || "" : "";
  }

  function showNotice(message, type = "success") {
    if (!noticeBanner) return;
    clearTimeout(noticeTimer);
    noticeBanner.textContent = message;
    noticeBanner.className = `banner dashboard-notice banner--${type}`;
    noticeBanner.hidden = false;

    if (type === "success") {
      noticeTimer = setTimeout(() => {
        noticeBanner.hidden = true;
      }, 4500);
    }
  }

  function updateSummary(count, hasFilters) {
    if (!resultsSummary) return;
    const noun = count === 1 ? "enquiry" : "enquiries";
    resultsSummary.textContent = hasFilters
      ? `Showing ${count} ${noun} matching your current filters, newest first.`
      : `Showing ${count} ${noun}, newest first.`;
  }

  function updateEmptyState(count, hasFilters) {
    if (tableWrapper) tableWrapper.hidden = count === 0;
    if (emptyState) emptyState.hidden = count > 0;
    if (count > 0) return;

    if (emptyStateTitle) {
      emptyStateTitle.textContent = hasFilters ? "No matching enquiries" : "No enquiries yet";
    }
    if (emptyStateText) {
      emptyStateText.textContent = hasFilters
        ? "Try adjusting your search term or selecting a different status filter."
        : "New submissions from the customer enquiry form will appear here automatically.";
    }
  }

  function updateClearButton() {
    if (!clearFiltersBtn) return;
    const hasFilters = Boolean(searchInput.value.trim() || statusFilter.value);
    clearFiltersBtn.hidden = !hasFilters;
  }

  function statusClassFor(status) {
    const normalized = String(status || "New").toLowerCase();
    return `status-select status-select--${normalized}`;
  }

  function syncUrl(q, status) {
    const params = new URLSearchParams();
    if (q) params.set("q", q);
    if (status) params.set("status", status);
    const queryString = params.toString();
    const target = queryString ? `/dashboard?${queryString}` : "/dashboard";
    window.history.replaceState({}, "", target);
  }

  /**
   * Build a table row using DOM nodes and textContent exclusively so
   * customer-provided content is ALWAYS rendered as plain text (never HTML).
   */
  function createEnquiryRow(enquiry) {
    const tr = document.createElement("tr");
    tr.dataset.enquiryId = String(enquiry.id);

    // Name (row header)
    const thName = document.createElement("th");
    thName.scope = "row";
    thName.className = "cell-name";
    thName.textContent = enquiry.name;
    tr.append(thName);

    // Phone
    const tdPhone = document.createElement("td");
    tdPhone.className = "cell-phone";
    const phoneSpan = document.createElement("span");
    phoneSpan.className = "cell-value";
    phoneSpan.textContent = enquiry.phone;
    tdPhone.append(phoneSpan);
    tr.append(tdPhone);

    // Email
    const tdEmail = document.createElement("td");
    tdEmail.className = "cell-email";
    const emailSpan = document.createElement("span");
    emailSpan.className = "cell-value";
    emailSpan.textContent = enquiry.email;
    tdEmail.append(emailSpan);
    tr.append(tdEmail);

    // Service
    const tdService = document.createElement("td");
    tdService.className = "cell-service";
    const serviceSpan = document.createElement("span");
    serviceSpan.className = "cell-value";
    serviceSpan.textContent = enquiry.service;
    tdService.append(serviceSpan);
    tr.append(tdService);

    // Message
    const tdMessage = document.createElement("td");
    tdMessage.className = "cell-message";
    const messageP = document.createElement("p");
    messageP.className = "message-text";
    messageP.textContent = enquiry.message;
    tdMessage.append(messageP);
    tr.append(tdMessage);

    // Submitted date
    const tdDate = document.createElement("td");
    tdDate.className = "cell-date";
    const timeEl = document.createElement("time");
    timeEl.dateTime = enquiry.created_at;
    timeEl.textContent = enquiry.created_display;
    tdDate.append(timeEl);
    tr.append(tdDate);

    // Status select
    const tdStatus = document.createElement("td");
    tdStatus.className = "cell-status";
    const statusForm = document.createElement("form");
    statusForm.className = "status-form";
    statusForm.method = "POST";
    statusForm.action = `/dashboard/enquiries/${enquiry.id}/status`;

    const select = document.createElement("select");
    select.className = statusClassFor(enquiry.status);
    select.name = "status";
    select.setAttribute("aria-label", `Status for ${enquiry.name}`);
    select.dataset.enquiryId = String(enquiry.id);
    select.dataset.enquiryName = enquiry.name;
    select.dataset.previousStatus = enquiry.status;

    STATUSES.forEach((optionLabel) => {
      const option = document.createElement("option");
      option.value = optionLabel;
      option.textContent = optionLabel;
      if (enquiry.status === optionLabel) option.selected = true;
      select.append(option);
    });

    const saveBtn = document.createElement("button");
    saveBtn.type = "submit";
    saveBtn.className = "btn btn--secondary btn--mini status-save-btn";
    saveBtn.textContent = "Save";

    statusForm.append(select, saveBtn);
    tdStatus.append(statusForm);
    tr.append(tdStatus);

    // Delete action
    const tdAction = document.createElement("td");
    tdAction.className = "cell-action";
    const deleteLink = document.createElement("a");
    deleteLink.className = "btn btn--danger-outline btn--mini delete-trigger";
    deleteLink.href = `/dashboard/enquiries/${enquiry.id}/delete`;
    deleteLink.dataset.enquiryId = String(enquiry.id);
    deleteLink.dataset.enquiryName = enquiry.name;
    deleteLink.setAttribute("aria-label", `Delete enquiry from ${enquiry.name}`);
    deleteLink.textContent = "Delete";
    tdAction.append(deleteLink);
    tr.append(tdAction);

    return tr;
  }

  function renderEnquiries(enquiries, hasFilters) {
    tbody.replaceChildren(...enquiries.map(createEnquiryRow));
    updateSummary(enquiries.length, hasFilters);
    updateEmptyState(enquiries.length, hasFilters);
  }

  async function loadEnquiries({ silent = false } = {}) {
    const q = searchInput.value.trim();
    const status = statusFilter.value;
    const hasFilters = Boolean(q || status);

    updateClearButton();
    syncUrl(q, status);

    if (fetchController) fetchController.abort();
    fetchController = new AbortController();

    const params = new URLSearchParams();
    if (q) params.set("q", q);
    if (status) params.set("status", status);

    const url = params.toString() ? `/api/enquiries?${params.toString()}` : "/api/enquiries";

    try {
      const response = await fetch(url, {
        headers: { Accept: "application/json" },
        signal: fetchController.signal,
      });

      const data = await response.json().catch(() => ({}));
      if (response.status === 401) {
        window.location.assign("/login?next=/dashboard");
        return;
      }
      if (!response.ok) {
        if (!silent) {
          showNotice(data.error || "Unable to load enquiries.", "error");
        }
        return;
      }

      renderEnquiries(data.enquiries || [], hasFilters);
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (!silent) {
        showNotice("Network error while refreshing enquiries. Please try again.", "error");
      }
    }
  }

  // Search & Filter Events
  filterForm.addEventListener("submit", (event) => {
    event.preventDefault();
    clearTimeout(searchTimer);
    loadEnquiries();
  });

  searchInput.addEventListener("input", () => {
    updateClearButton();
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      loadEnquiries();
    }, 220);
  });

  statusFilter.addEventListener("change", () => {
    clearTimeout(searchTimer);
    loadEnquiries();
  });

  if (clearFiltersBtn) {
    clearFiltersBtn.addEventListener("click", (event) => {
      event.preventDefault();
      clearTimeout(searchTimer);
      searchInput.value = "";
      statusFilter.value = "";
      loadEnquiries();
      searchInput.focus();
    });
  }

  // Inline Status Update via PATCH
  tbody.addEventListener("change", async (event) => {
    const select = event.target.closest(".status-select");
    if (!select) return;

    const enquiryId = select.dataset.enquiryId;
    const enquiryName = select.dataset.enquiryName || "customer";
    const previousStatus = select.dataset.previousStatus || "New";
    const newStatus = select.value;

    select.disabled = true;
    select.classList.add("is-saving");

    try {
      const response = await fetch(`/api/enquiries/${encodeURIComponent(enquiryId)}/status`, {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "X-CSRF-Token": getCsrfToken(),
        },
        body: JSON.stringify({ status: newStatus }),
      });

      const data = await response.json().catch(() => ({}));
      if (response.status === 401) {
        window.location.assign("/login?next=/dashboard");
        return;
      }
      if (!response.ok) {
        select.value = previousStatus;
        select.className = statusClassFor(previousStatus);
        showNotice(data.error || "Could not update enquiry status.", "error");
        return;
      }

      const savedStatus = data.enquiry?.status || newStatus;
      select.dataset.previousStatus = savedStatus;
      select.className = statusClassFor(savedStatus);
      showNotice(`Status for ${enquiryName} updated to ${savedStatus}.`, "success");

      // Refresh the list if a status filter is active so rows stay consistent with the filter.
      if (statusFilter.value && statusFilter.value !== savedStatus) {
        await loadEnquiries({ silent: true });
      }
    } catch (_err) {
      select.value = previousStatus;
      select.className = statusClassFor(previousStatus);
      showNotice("Network error while updating status. Please try again.", "error");
    } finally {
      select.disabled = false;
      select.classList.remove("is-saving");
    }
  });

  // Delete Confirmation Modal (native <dialog>)
  tbody.addEventListener("click", (event) => {
    const trigger = event.target.closest(".delete-trigger");
    if (!trigger) return;
    if (!deleteDialog || typeof deleteDialog.showModal !== "function") {
      return; // Falls back cleanly to href confirmation page.
    }

    event.preventDefault();
    pendingDelete = {
      id: trigger.dataset.enquiryId,
      name: trigger.dataset.enquiryName || "this customer",
    };

    if (deleteDialogName) {
      deleteDialogName.textContent = pendingDelete.name;
    }
    deleteDialog.showModal();
  });

  if (deleteDialog) {
    // Pointer-position light-dismiss fallback for browsers without <dialog closedby>.
    if (!("closedBy" in HTMLDialogElement.prototype)) {
      const outside = (e, dialog) => {
        const rect = dialog.getBoundingClientRect();
        return (
          e.clientX < rect.left ||
          e.clientX > rect.right ||
          e.clientY < rect.top ||
          e.clientY > rect.bottom
        );
      };
      let pressedOutside = false;
      deleteDialog.addEventListener("pointerdown", (e) => {
        pressedOutside = outside(e, deleteDialog);
      });
      deleteDialog.addEventListener("pointerup", (e) => {
        if (pressedOutside && outside(e, deleteDialog)) {
          deleteDialog.close();
        }
      });
    }

    deleteDialog.addEventListener("close", async () => {
      const decision = deleteDialog.returnValue;
      // Reset returnValue so Esc or future dismissals never reuse a stale decision.
      deleteDialog.returnValue = "";

      const target = pendingDelete;
      pendingDelete = null;

      if (decision !== "confirm" || !target) return;

      try {
        const response = await fetch(`/api/enquiries/${encodeURIComponent(target.id)}`, {
          method: "DELETE",
          headers: {
            Accept: "application/json",
            "X-CSRF-Token": getCsrfToken(),
          },
        });

        const data = await response.json().catch(() => ({}));
        if (response.status === 401) {
          window.location.assign("/login?next=/dashboard");
          return;
        }
        if (!response.ok) {
          showNotice(data.error || "Could not delete enquiry.", "error");
          return;
        }

        const row = tbody.querySelector(`tr[data-enquiry-id="${CSS.escape(target.id)}"]`);
        if (row) row.remove();

        const remaining = tbody.querySelectorAll("tr").length;
        const hasFilters = Boolean(searchInput.value.trim() || statusFilter.value);
        updateSummary(remaining, hasFilters);
        updateEmptyState(remaining, hasFilters);
        showNotice(`Enquiry from ${target.name} was permanently deleted.`, "success");
      } catch (_err) {
        showNotice("Network error while deleting enquiry. Please try again.", "error");
      }
    });
  }
})();
