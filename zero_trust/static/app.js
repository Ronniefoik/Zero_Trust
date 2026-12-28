(function () {
  "use strict";

  // Token CSRF przechowywany wyłącznie w pamięci RAM domknięcia (Zero Trust).
  let csrfToken = null;
  let busyRefresh = false;
  let busyAction = false;
  let currentAlertFilter = "all";
  let cachedSecurityAlerts = [];

  const SERVICE_LABELS = {
    idp: "Keycloak (IdP)",
    proxy: "Nginx (brama)",
    application: "Pośrednik BFF",
    api: "FastAPI (zasoby)"
  };

  function byId(id) {
    return document.getElementById(id);
  }

  function createEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function setBadge(el, variant, text) {
    if (!el) {
      return;
    }
    el.className = "badge " + variant;
    el.textContent = text;
  }

  function formatUtc(isoString) {
    if (!isoString || typeof isoString !== "string") {
      return "—";
    }
    const parsed = new Date(isoString);
    if (Number.isNaN(parsed.getTime())) {
      return isoString;
    }
    return parsed.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC").replace(/Z$/, " UTC");
  }

  function formatPercent(value) {
    if (typeof value !== "number" || !Number.isFinite(value)) {
      return "—";
    }
    return (value * 100).toFixed(2).replace(".", ",") + "%";
  }

  function formatDecimal(value, digits) {
    if (typeof value !== "number" || !Number.isFinite(value)) {
      return "—";
    }
    return value.toFixed(digits).replace(".", ",");
  }

  function setCallout(container, variant, title, message) {
    if (!container) {
      return;
    }
    container.className = "callout " + variant;
    const content = createEl("div", "callout-content");
    if (title) {
      content.appendChild(createEl("strong", "callout-title", title));
    }
    content.appendChild(createEl("p", "callout-text", message));
    container.replaceChildren(content);
    container.hidden = false;
  }

  function hideGlobalBanner() {
    const banner = byId("global-banner");
    if (banner) {
      banner.hidden = true;
    }
  }

  function showSessionExpiredBanner(detail) {
    csrfToken = null;
    setBadge(byId("session-badge"), "badge-danger", "Sesja wygasła (HTTP 401)");
    setBadge(byId("access-badge"), "badge-neutral", "Wymagane logowanie");
    const banner = byId("global-banner");
    const title = byId("global-banner-title");
    const text = byId("global-banner-text");
    const csrfBtn = byId("refresh-csrf-btn");
    if (banner && title && text) {
      banner.className = "callout callout-critical";
      title.textContent = "Sesja uwierzytelniania wygasła lub jest nieprawidłowa (HTTP 401)";
      text.textContent = detail || "5-minutowa sesja bramy OAuth2-Proxy lub token dostępu JWT wygasły. Przejdź ponownie przez bramę logowania OIDC + TOTP, aby odnowić sesję i pobrać nowy token CSRF.";
      if (csrfBtn) {
        csrfBtn.hidden = true;
      }
      banner.hidden = false;
    }
  }

  function showCsrfBanner(message) {
    setBadge(byId("session-badge"), "badge-warning", "Wymagane odświeżenie CSRF");
    const banner = byId("global-banner");
    const title = byId("global-banner-title");
    const text = byId("global-banner-text");
    const csrfBtn = byId("refresh-csrf-btn");
    if (banner && title && text) {
      banner.className = "callout callout-warning";
      title.textContent = "Odrzucono weryfikację tokenu CSRF w BFF (HTTP 403 — csrf_failed)";
      text.textContent = message;
      if (csrfBtn) {
        csrfBtn.hidden = false;
      }
      banner.hidden = false;
    }
  }

  function syncButtonsDisabled() {
    const refreshBtn = byId("refresh-btn");
    const logoutBtn = byId("logout-btn");
    const ackBtn = byId("ack-alert-btn");
    if (refreshBtn) {
      refreshBtn.disabled = busyRefresh || busyAction;
    }
    if (logoutBtn) {
      logoutBtn.disabled = busyAction;
    }
    if (ackBtn) {
      ackBtn.disabled = busyAction;
    }
  }

  async function requestJson(path, options) {
    const opts = options || {};
    const method = opts.method || "GET";
    const headers = { "Accept": "application/json" };
    if (opts.csrf && csrfToken) {
      headers["X-CSRF-Token"] = csrfToken;
    }

    let response;
    try {
      response = await fetch(path, {
        method: method,
        headers: headers,
        credentials: "same-origin",
        cache: "no-store",
        redirect: "manual"
      });
    } catch (_networkError) {
      return { ok: false, status: 0, errorCode: "network_error", data: null };
    }

    if (response.type === "opaqueredirect" || response.redirected || (response.status >= 300 && response.status < 400)) {
      return { ok: false, status: 401, errorCode: "session_redirect", data: null };
    }

    const contentType = (response.headers.get("content-type") || "").toLowerCase();
    if (!contentType.includes("application/json")) {
      if (response.status === 401 || response.status === 403 || contentType.includes("text/html")) {
        return { ok: false, status: 401, errorCode: "session_redirect", data: null };
      }
      return { ok: false, status: response.status || 502, errorCode: "unexpected_response", data: null };
    }

    let payload = null;
    try {
      payload = await response.json();
    } catch (_parseError) {
      return { ok: false, status: response.status || 502, errorCode: "invalid_json", data: null };
    }

    const errorCode = payload && typeof payload.error === "string" ? payload.error : null;
    return {
      ok: response.ok,
      status: response.status,
      errorCode: errorCode,
      data: payload
    };
  }

  async function fetchSession() {
    setBadge(byId("session-badge"), "badge-neutral", "Odświeżanie sesji CSRF…");
    const result = await requestJson("/session", { method: "GET" });
    if (result.status === 401) {
      showSessionExpiredBanner();
      return false;
    }
    if (!result.ok || !result.data || typeof result.data.csrf_token !== "string" || !result.data.csrf_token) {
      csrfToken = null;
      setBadge(byId("session-badge"), "badge-danger", "Błąd sesji BFF");
      return false;
    }
    csrfToken = result.data.csrf_token;
    hideGlobalBanner();
    setBadge(byId("session-badge"), "badge-success", "Aktywna • CSRF w RAM");
    return true;
  }

  async function postWithCsrfRetry(path) {
    if (!csrfToken) {
      const initialized = await fetchSession();
      if (!initialized) {
        return { ok: false, status: 401, errorCode: "authentication_required", data: null, retriedCsrf: false };
      }
    }
    let result = await requestJson(path, { method: "POST", csrf: true });
    if (result.status === 403 && result.errorCode === "csrf_failed") {
      const refreshed = await fetchSession();
      if (!refreshed) {
        return { ok: false, status: 401, errorCode: "authentication_required", data: null, retriedCsrf: true };
      }
      result = await requestJson(path, { method: "POST", csrf: true });
      result.retriedCsrf = true;
      return result;
    }
    result.retriedCsrf = false;
    return result;
  }

  function describeServiceError(status, errorCode, sectionLabel) {
    if (status === 502 || errorCode === "api_unavailable") {
      return "HTTP 502 (api_unavailable): pośrednik BFF nie mógł połączyć się z prywatnym serwerem FastAPI przez mTLS dla sekcji „" + sectionLabel + "”.";
    }
    if (status === 503 && errorCode === "local_telemetry_unavailable") {
      return "HTTP 503 (local_telemetry_unavailable): lokalny adapter pliku telemetrii jest chwilowo niedostępny lub uszkodzony. Pozostałe sekcje panelu działają normalnie.";
    }
    if (status === 503 && errorCode === "analytics_unavailable") {
      return "HTTP 503 (analytics_unavailable): baza kolektora lub usługa analityki ML nie jest gotowa albo nie aktualizowała stanu od ponad 15 sekund.";
    }
    if (status === 0) {
      return "Brak połączenia sieciowego z bramą HTTPS / pośrednikiem BFF.";
    }
    return "HTTP " + status + (errorCode ? " (" + errorCode + ")" : "") + ": nie udało się pobrać danych sekcji „" + sectionLabel + "”.";
  }

  function renderTelemetry(result) {
    const loading = byId("telemetry-loading");
    const errorBox = byId("telemetry-error");
    const tableWrap = byId("telemetry-table-wrap");
    const tbody = byId("telemetry-tbody");
    const countBadge = byId("telemetry-count-badge");

    if (loading) {
      loading.hidden = true;
    }

    if (!result.ok || !result.data || !Array.isArray(result.data.items)) {
      if (tableWrap) {
        tableWrap.hidden = true;
      }
      setBadge(countBadge, "badge-warning", "Niedostępne (HTTP " + (result.status || "ERR") + ")");
      setCallout(
        errorBox,
        "callout-warning",
        "Telemetria segmentów niedostępna",
        describeServiceError(result.status, result.errorCode, "Telemetria segmentów")
      );
      return;
    }

    if (errorBox) {
      errorBox.hidden = true;
    }

    const items = result.data.items;
    setBadge(countBadge, "badge-success", items.length + (items.length === 1 ? " zasób" : " zasoby"));

    const rows = items.map(function (item) {
      const tr = document.createElement("tr");

      const tdId = createEl("td", "mono-value", item.id || "—");
      const tdState = document.createElement("td");
      const stateVal = String(item.stan || "nieznany");
      const isOnline = stateVal.toLowerCase() === "online" || stateVal.toLowerCase() === "ok";
      const stateBadge = createEl("span", "badge " + (isOnline ? "badge-success" : "badge-warning"), stateVal);
      tdState.appendChild(stateBadge);

      const tdSegment = createEl("td", null, item.segment || "—");
      const tdCheck = createEl("td", "mono-value", formatUtc(item.last_check));

      tr.append(tdId, tdState, tdSegment, tdCheck);
      return tr;
    });

    if (tbody) {
      tbody.replaceChildren.apply(tbody, rows);
    }
    if (tableWrap) {
      tableWrap.hidden = false;
    }
  }

  function applyOperationalAlertStatus(statusValue) {
    const isAck = statusValue === "potwierdzony";
    const variant = isAck ? "badge-success" : "badge-warning";
    setBadge(byId("op-alert-status-badge"), variant, "Status: " + statusValue);
    setBadge(byId("op-alert-state"), variant, statusValue);
  }

  function renderOperationalAlerts(result) {
    const loading = byId("op-alert-loading");
    const errorBox = byId("op-alert-error");
    const card = byId("op-alert-card");

    if (loading) {
      loading.hidden = true;
    }

    if (!result.ok || !result.data || !Array.isArray(result.data.items) || result.data.items.length === 0) {
      if (card) {
        card.hidden = true;
      }
      setBadge(byId("op-alert-status-badge"), "badge-warning", "Niedostępny");
      setCallout(
        errorBox,
        "callout-warning",
        "Nie udało się odczytać alertu operacyjnego",
        describeServiceError(result.status, result.errorCode, "Alert operacyjny")
      );
      return;
    }

    if (errorBox) {
      errorBox.hidden = true;
    }

    const alertItem = result.data.items[0];
    byId("op-alert-id").textContent = alertItem.id || "ALT-001";
    const sev = String(alertItem.severity || "medium");
    setBadge(byId("op-alert-severity"), sev === "high" || sev === "critical" ? "badge-danger" : "badge-warning", sev);
    byId("op-alert-summary").textContent = alertItem.summary || "—";
    applyOperationalAlertStatus(alertItem.status || "otwarty");

    if (card) {
      card.hidden = false;
    }
  }

  function renderMetricsSection(result) {
    const errorBox = byId("metrics-error");
    const body = byId("metrics-body");
    const badge = byId("metrics-state-badge");

    if (!result.ok || !result.data) {
      if (body) {
        body.hidden = true;
      }
      setBadge(badge, "badge-warning", "HTTP " + (result.status || "ERR"));
      setCallout(
        errorBox,
        "callout-warning",
        "Metryki analityki ML chwilowo niedostępne",
        describeServiceError(result.status, result.errorCode, "Metryki detekcji i analityki ML")
      );
      return;
    }

    if (errorBox) {
      errorBox.hidden = true;
    }

    const data = result.data;
    setBadge(badge, "badge-success", "Worker ML aktywny");

    byId("metric-collected-events").textContent = String(data.collected_events ?? 0);
    byId("metric-rule-alerts").textContent = String(data.rule_alerts ?? 0);
    byId("metric-ml-alerts").textContent = String(data.ml_alerts ?? 0);

    const counts = data.event_counts && typeof data.event_counts === "object" ? data.event_counts : {};
    const orderedServices = ["idp", "proxy", "application", "api"];
    Object.keys(counts).forEach(function (svc) {
      if (!orderedServices.includes(svc)) {
        orderedServices.push(svc);
      }
    });

    const tiles = orderedServices.map(function (svc) {
      const tile = createEl("div", "service-tile");
      const nameWrap = createEl("div", "service-name");
      nameWrap.appendChild(createEl("span", "mono-value", svc));
      nameWrap.appendChild(createEl("span", "service-desc", SERVICE_LABELS[svc] || "Źródło zdarzeń"));
      const countEl = createEl("strong", "service-count", counts[svc] ?? 0);
      tile.append(nameWrap, countEl);
      return tile;
    });
    byId("metric-events-breakdown").replaceChildren.apply(byId("metric-events-breakdown"), tiles);

    const analysis = data.analysis || {};
    byId("analysis-updated-at").textContent = formatUtc(analysis.updated_at);
    byId("analysis-last-event-id").textContent = String(analysis.last_event_id ?? 0);
    const pending = Number(analysis.pending_events ?? 0);
    setBadge(
      byId("analysis-pending-events"),
      pending > 0 ? "badge-warning" : "badge-success",
      String(pending)
    );
    byId("analysis-scored-events").textContent = String(analysis.scored_events ?? 0);
    byId("analysis-skipped-events").textContent = String(analysis.skipped_events ?? 0);

    const quality = data.detection_quality || {};
    setBadge(byId("quality-model-version"), "badge-info mono-value", quality.model_version || "gaussian_naive_bayes");
    byId("quality-dataset-version").textContent = quality.dataset_version || "—";
    byId("quality-threshold").textContent = formatDecimal(quality.threshold, 2);
    byId("quality-training-size").textContent = String(quality.training_size ?? "—");
    byId("quality-sample-size").textContent = String(quality.sample_size ?? "—");

    byId("cm-tp").textContent = String(quality.true_positive ?? 0);
    byId("cm-fp").textContent = String(quality.false_positive ?? 0);
    byId("cm-tn").textContent = String(quality.true_negative ?? 0);
    byId("cm-fn").textContent = String(quality.false_negative ?? 0);

    byId("quality-accuracy").textContent = formatPercent(quality.accuracy);
    byId("quality-precision").textContent = formatPercent(quality.precision);
    byId("quality-recall").textContent = formatPercent(quality.recall);
    byId("quality-f1").textContent = formatPercent(quality.f1);
    byId("quality-note").textContent = quality.note || "Model uczony i walidowany na małym zbiorze syntetycznym.";

    if (body) {
      body.hidden = false;
    }
  }

  function renderSecurityAlertsTable() {
    const emptyBox = byId("sec-alerts-empty");
    const tableWrap = byId("sec-alerts-table-wrap");
    const tbody = byId("sec-alerts-tbody");
    const countBadge = byId("sec-alerts-count");

    const filtered = cachedSecurityAlerts.filter(function (item) {
      if (currentAlertFilter === "all") {
        return true;
      }
      return item.source === currentAlertFilter;
    });

    setBadge(
      countBadge,
      filtered.length > 0 ? "badge-warning" : "badge-neutral",
      filtered.length + " z " + cachedSecurityAlerts.length + " alertów"
    );

    if (filtered.length === 0) {
      if (tableWrap) {
        tableWrap.hidden = true;
      }
      if (emptyBox) {
        emptyBox.hidden = false;
      }
      return;
    }

    if (emptyBox) {
      emptyBox.hidden = true;
    }

    const rows = filtered.map(function (alertItem) {
      const tr = document.createElement("tr");
      const isMl = alertItem.source === "ml";

      const tdSourceId = document.createElement("td");
      const sourceStack = createEl("div", "cell-stack");
      sourceStack.appendChild(
        createEl("span", "badge " + (isMl ? "badge-admin" : "badge-info"), isMl ? "ML (ml)" : "Reguła (rule)")
      );
      sourceStack.appendChild(createEl("span", "mono-value", alertItem.id || "—"));
      tdSourceId.appendChild(sourceStack);

      const tdTime = createEl("td", "mono-value", formatUtc(alertItem.timestamp));

      const tdDetector = document.createElement("td");
      const detStack = createEl("div", "cell-stack");
      detStack.appendChild(createEl("span", "mono-value", alertItem.detector || "—"));
      if (isMl && alertItem.model_version) {
        detStack.appendChild(createEl("span", "muted-note mono-value", "model: " + alertItem.model_version));
      }
      tdDetector.appendChild(detStack);

      const tdSubject = createEl("td", "mono-value", alertItem.subject || "—");
      const tdDesc = createEl("td", null, alertItem.description || "—");

      const tdStatus = document.createElement("td");
      const statusStack = createEl("div", "cell-stack");
      statusStack.appendChild(createEl("span", "badge badge-warning", alertItem.severity || "warning"));
      statusStack.appendChild(createEl("span", "badge badge-neutral", (alertItem.status || "otwarty") + " • tylko odczyt"));
      tdStatus.appendChild(statusStack);

      const tdMl = document.createElement("td");
      if (isMl) {
        const mlBox = createEl("div", "ml-details");
        const scoreRow = createEl("div", "score-row");
        if (typeof alertItem.score === "number" && Number.isFinite(alertItem.score)) {
          const meter = document.createElement("meter");
          meter.className = "ml-meter";
          meter.min = 0;
          meter.max = 1;
          meter.low = 0.4;
          meter.high = 0.65;
          meter.optimum = 0.1;
          meter.value = Math.min(1, Math.max(0, alertItem.score));
          scoreRow.appendChild(meter);
          scoreRow.appendChild(createEl("strong", "mono-value", "score=" + formatDecimal(alertItem.score, 4)));
        } else {
          scoreRow.appendChild(createEl("span", "mono-value", "score=—"));
        }
        mlBox.appendChild(scoreRow);

        const features = alertItem.features && typeof alertItem.features === "object" ? alertItem.features : null;
        if (features) {
          const pills = createEl("div", "feature-pills");
          pills.appendChild(createEl("span", "feature-pill", "failed_60s: " + (features.failed_attempts_60s ?? 0)));
          pills.appendChild(createEl("span", "feature-pill", "users_60s: " + (features.distinct_users_60s ?? 0)));
          const offHours = Number(features.off_hours ?? 0);
          pills.appendChild(
            createEl("span", "feature-pill", "off_hours: " + offHours + (offHours === 1 ? " (noc UTC)" : " (dzień UTC)"))
          );
          mlBox.appendChild(pills);
        }
        tdMl.appendChild(mlBox);
      } else {
        tdMl.appendChild(createEl("span", "muted-note", "— (alert regułowy)"));
      }

      tr.append(tdSourceId, tdTime, tdDetector, tdSubject, tdDesc, tdStatus, tdMl);
      return tr;
    });

    if (tbody) {
      tbody.replaceChildren.apply(tbody, rows);
    }
    if (tableWrap) {
      tableWrap.hidden = false;
    }
  }

  function renderSecurityAlertsSection(result) {
    const errorBox = byId("sec-alerts-error");
    const emptyBox = byId("sec-alerts-empty");
    const tableWrap = byId("sec-alerts-table-wrap");
    const countBadge = byId("sec-alerts-count");

    if (!result.ok || !result.data || !Array.isArray(result.data.items)) {
      cachedSecurityAlerts = [];
      if (emptyBox) {
        emptyBox.hidden = true;
      }
      if (tableWrap) {
        tableWrap.hidden = true;
      }
      setBadge(countBadge, "badge-warning", "HTTP " + (result.status || "ERR"));
      setCallout(
        errorBox,
        "callout-warning",
        "Centralne alerty bezpieczeństwa niedostępne",
        describeServiceError(result.status, result.errorCode, "Centralne alerty bezpieczeństwa")
      );
      return;
    }

    if (errorBox) {
      errorBox.hidden = true;
    }

    cachedSecurityAlerts = result.data.items;
    renderSecurityAlertsTable();
  }

  function updateRecognizedAccessLevel(telemetryRes, alertsRes, secAlertsRes, metricsRes) {
    const adminDenied =
      secAlertsRes.status === 403 &&
      secAlertsRes.errorCode === "insufficient_scope" &&
      metricsRes.status === 403 &&
      metricsRes.errorCode === "insufficient_scope";

    const adminAuthorized =
      secAlertsRes.ok ||
      metricsRes.ok ||
      secAlertsRes.status === 503 ||
      metricsRes.status === 503;

    const sharedDenied =
      telemetryRes.status === 403 &&
      alertsRes.status === 403;

    if (adminAuthorized) {
      setBadge(byId("access-badge"), "badge-admin", "Widok administracyjny (admin)");
      setBadge(byId("admin-access-pill"), "badge-success", "Dostęp autoryzowany (admin)");
    } else if (adminDenied && !sharedDenied) {
      setBadge(byId("access-badge"), "badge-info", "Widok standardowy (user)");
      setBadge(byId("admin-access-pill"), "badge-warning", "HTTP 403 • wymagana rola admin");
    } else if (sharedDenied) {
      setBadge(byId("access-badge"), "badge-danger", "Brak przypisanej roli (HTTP 403)");
      setBadge(byId("admin-access-pill"), "badge-danger", "Odmowa dostępu (HTTP 403)");
    } else {
      setBadge(byId("access-badge"), "badge-warning", "Nieokreślony (problem z API)");
    }
  }

  async function loadDashboardData() {
    if (busyRefresh) {
      return;
    }
    busyRefresh = true;
    syncButtonsDisabled();
    document.body.setAttribute("aria-busy", "true");

    try {
      const sessionReady = await fetchSession();
      if (!sessionReady) {
        byId("telemetry-loading").hidden = true;
        byId("op-alert-loading").hidden = true;
        byId("admin-loading").hidden = true;
        return;
      }

      const results = await Promise.all([
        requestJson("/api/telemetry"),
        requestJson("/api/alerts"),
        requestJson("/api/security-alerts"),
        requestJson("/api/metrics")
      ]);

      const telemetryRes = results[0];
      const alertsRes = results[1];
      const secAlertsRes = results[2];
      const metricsRes = results[3];

      if ([telemetryRes, alertsRes, secAlertsRes, metricsRes].some(function (r) { return r.status === 401; })) {
        byId("telemetry-loading").hidden = true;
        byId("op-alert-loading").hidden = true;
        byId("admin-loading").hidden = true;
        showSessionExpiredBanner();
        return;
      }

      renderTelemetry(telemetryRes);
      renderOperationalAlerts(alertsRes);
      updateRecognizedAccessLevel(telemetryRes, alertsRes, secAlertsRes, metricsRes);

      const adminLoading = byId("admin-loading");
      const restrictedCard = byId("admin-restricted-card");
      const adminContent = byId("admin-content");
      if (adminLoading) {
        adminLoading.hidden = true;
      }

      const isAdminForbidden =
        secAlertsRes.status === 403 &&
        metricsRes.status === 403;

      if (isAdminForbidden) {
        if (adminContent) {
          adminContent.hidden = true;
        }
        if (restrictedCard) {
          restrictedCard.hidden = false;
        }
      } else {
        if (restrictedCard) {
          restrictedCard.hidden = true;
        }
        if (adminContent) {
          adminContent.hidden = false;
        }
        renderMetricsSection(metricsRes);
        renderSecurityAlertsSection(secAlertsRes);
      }

      byId("last-sync").textContent = formatUtc(new Date().toISOString());
    } finally {
      busyRefresh = false;
      document.body.removeAttribute("aria-busy");
      syncButtonsDisabled();
    }
  }

  async function handleAcknowledgeAlert() {
    if (busyAction) {
      return;
    }
    busyAction = true;
    syncButtonsDisabled();

    const ackBtn = byId("ack-alert-btn");
    const feedback = byId("ack-feedback");
    const originalLabel = ackBtn ? ackBtn.textContent : "Potwierdź alert ALT-001";
    if (ackBtn) {
      ackBtn.textContent = "Weryfikacja w FastAPI…";
    }

    try {
      const result = await postWithCsrfRetry("/api/alerts/ALT-001/ack");

      if (result.status === 401) {
        showSessionExpiredBanner();
        setCallout(
          feedback,
          "callout-critical",
          "Sesja wygasła przed potwierdzeniem alertu (HTTP 401)",
          "Uwierzytelnij się ponownie w bramie OIDC, aby kontynuować."
        );
        return;
      }

      if (result.ok && result.data && result.data.status === "potwierdzony") {
        applyOperationalAlertStatus("potwierdzony");
        setBadge(byId("access-badge"), "badge-admin", "Widok administracyjny (admin)");
        setCallout(
          feedback,
          "callout-success",
          "Operacja autoryzowana — alert ALT-001 potwierdzony (HTTP 200)",
          "Pośrednik BFF zweryfikował nagłówek X-CSRF-Token oraz Origin, a serwer zasobów FastAPI po weryfikacji podpisu JWT potwierdził rolę admin i zmienił status alertu na „potwierdzony”."
        );
        return;
      }

      if (result.status === 403 && result.errorCode === "csrf_failed") {
        const msg = "Pośrednik BFF odrzucił żądanie POST z kodem csrf_failed (również po automatycznej próbie odnowienia GET /session). Odśwież sesję CSRF i spróbuj ponownie.";
        showCsrfBanner(msg);
        setCallout(
          feedback,
          "callout-warning",
          "Błąd weryfikacji ochrony CSRF w BFF (HTTP 403 — csrf_failed)",
          msg
        );
        return;
      }

      if (result.status === 403) {
        setCallout(
          feedback,
          "callout-denied",
          "Odmowa dostępu Zero Trust (HTTP 403 — insufficient_scope)",
          "Pośrednik BFF zweryfikował sesję oraz token CSRF i przekazał żądanie przez mTLS, ale serwer zasobów FastAPI odrzucił operację POST /api/alerts/ALT-001/ack kodem HTTP 403. Zalogowane konto nie posiada roli admin (zasada najmniejszych uprawnień — rola user ma wyłącznie odczyt)."
        );
        return;
      }

      setCallout(
        feedback,
        "callout-warning",
        "Nie udało się potwierdzić alertu ALT-001",
        describeServiceError(result.status, result.errorCode, "Potwierdzenie alertu ALT-001")
      );
    } finally {
      busyAction = false;
      if (ackBtn) {
        ackBtn.textContent = originalLabel;
      }
      syncButtonsDisabled();
    }
  }

  async function handleLogout() {
    if (busyAction) {
      return;
    }
    busyAction = true;
    syncButtonsDisabled();

    const logoutBtn = byId("logout-btn");
    const originalLabel = logoutBtn ? logoutBtn.textContent : "Wyloguj";
    if (logoutBtn) {
      logoutBtn.textContent = "Wylogowywanie…";
    }

    try {
      const result = await postWithCsrfRetry("/logout");

      if (result.status === 401) {
        showSessionExpiredBanner("Sesja bramy wygasła już wcześniej. Przeładuj stronę, aby przejść do ekranu logowania Keycloak.");
        return;
      }

      if (result.status === 403 && result.errorCode === "csrf_failed") {
        showCsrfBanner("Nie udało się potwierdzić wylogowania z powodu niezgodności tokenu CSRF (csrf_failed). Odśwież sesję CSRF i ponów wylogowanie.");
        return;
      }

      const redirectUrl = result.data && typeof result.data.redirect_url === "string"
        ? result.data.redirect_url
        : "";

      if (!result.ok || !redirectUrl.startsWith("/oauth2/sign_out?")) {
        setCallout(
          byId("ack-feedback"),
          "callout-warning",
          "Błąd procedury wylogowania",
          "Serwer BFF nie zwrócił poprawnego adresu wylogowania bramy (/oauth2/sign_out?…)."
        );
        return;
      }

      csrfToken = null;
      window.location.assign(redirectUrl);
    } finally {
      busyAction = false;
      if (logoutBtn) {
        logoutBtn.textContent = originalLabel;
      }
      syncButtonsDisabled();
    }
  }

  function setAlertFilter(filterValue) {
    currentAlertFilter = filterValue;
    const buttons = [
      { id: "filter-all-btn", key: "all" },
      { id: "filter-rule-btn", key: "rule" },
      { id: "filter-ml-btn", key: "ml" }
    ];
    buttons.forEach(function (entry) {
      const btn = byId(entry.id);
      if (btn) {
        btn.className = entry.key === filterValue ? "chip chip-active" : "chip";
      }
    });
    renderSecurityAlertsTable();
  }

  function bindEvents() {
    byId("refresh-btn").addEventListener("click", function () {
      loadDashboardData();
    });
    byId("logout-btn").addEventListener("click", function () {
      handleLogout();
    });
    byId("ack-alert-btn").addEventListener("click", function () {
      handleAcknowledgeAlert();
    });
    byId("relogin-btn").addEventListener("click", function () {
      window.location.reload();
    });
    byId("refresh-csrf-btn").addEventListener("click", function () {
      fetchSession();
    });
    byId("filter-all-btn").addEventListener("click", function () {
      setAlertFilter("all");
    });
    byId("filter-rule-btn").addEventListener("click", function () {
      setAlertFilter("rule");
    });
    byId("filter-ml-btn").addEventListener("click", function () {
      setAlertFilter("ml");
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    bindEvents();
    loadDashboardData();
  });
})();
