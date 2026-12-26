const API_ENDPOINTS = {
  prod: "https://vibeguard-api-jbd8.onrender.com",
  local: "http://localhost:8000",
};

const WEB_ENDPOINTS = {
  prod: "https://vibe-guard-delta.vercel.app",
  local: "http://localhost:3000",
};

const STORAGE_KEY_ENV = "vibeguard_api_env";

const NON_REPO_GITHUB_OWNERS = new Set([
  "settings",
  "notifications",
  "explore",
  "marketplace",
  "orgs",
  "topics",
  "search",
  "login",
  "signup",
  "new",
  "issues",
  "pulls",
  "sponsors",
  "features",
  "pricing",
  "about",
  "enterprise",
  "collections",
  "events",
]);

const state = {
  apiEnv: "prod",
  target: null,
  isScanning: false,
  abortController: null,
  lastScanId: null,
};

const els = {
  refreshBtn: document.getElementById("refresh-tab-btn"),
  settingsBtn: document.getElementById("settings-toggle-btn"),
  settingsPanel: document.getElementById("settings-panel"),
  envProdBtn: document.getElementById("env-prod-btn"),
  envLocalBtn: document.getElementById("env-local-btn"),
  apiUrlDisplay: document.getElementById("api-url-display"),
  modeLabel: document.getElementById("mode-label"),
  targetDisplay: document.getElementById("target-display"),
  unsupportedNote: document.getElementById("unsupported-note"),
  runScanBtn: document.getElementById("run-scan-btn"),
  errorBox: document.getElementById("error-box"),
  errorText: document.getElementById("error-text"),
  progressPanel: document.getElementById("progress-panel"),
  progressStep: document.getElementById("progress-step"),
  progressPct: document.getElementById("progress-pct"),
  progressFill: document.getElementById("progress-fill"),
  progressMessage: document.getElementById("progress-message"),
  resultPanel: document.getElementById("result-panel"),
  resultGrade: document.getElementById("result-grade"),
  resultScore: document.getElementById("result-score"),
  resultCached: document.getElementById("result-cached"),
  severitySummary: document.getElementById("severity-summary"),
  findingsCount: document.getElementById("findings-count"),
  findingsList: document.getElementById("findings-list"),
  findingsEmpty: document.getElementById("findings-empty"),
  openFullBtn: document.getElementById("open-full-btn"),
};

function getApiBaseUrl() {
  return API_ENDPOINTS[state.apiEnv] || API_ENDPOINTS.prod;
}

function detectTargetFromUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") {
    return { supported: false, reason: "No active tab URL detected." };
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { supported: false, reason: "Current tab does not have a valid URL." };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      supported: false,
      reason: `Unsupported browser page (${parsed.protocol}//). Navigate to a public website or GitHub repository to scan.`,
      display: rawUrl,
    };
  }

  if (parsed.hostname.toLowerCase() === "github.com") {
    const segments = parsed.pathname.split("/").filter(Boolean);
    if (segments.length >= 2) {
      const owner = segments[0];
      const repo = segments[1].replace(/\.git$/i, "");
      if (!NON_REPO_GITHUB_OWNERS.has(owner.toLowerCase()) && repo) {
        return {
          supported: true,
          mode: "repo",
          modeLabel: "GitHub Repo",
          display: `${owner}/${repo}`,
          repoUrl: `https://github.com/${owner}/${repo}`,
        };
      }
    }
  }

  return {
    supported: true,
    mode: "url",
    modeLabel: "Live URL",
    display: rawUrl,
    targetUrl: rawUrl,
  };
}

function showError(message) {
  els.errorText.textContent = message;
  els.errorBox.hidden = false;
}

function clearError() {
  els.errorText.textContent = "";
  els.errorBox.hidden = true;
}

function updateProgress(step, progress, message) {
  els.progressPanel.hidden = false;
  els.progressStep.textContent = step || "running";
  const clamped = Math.max(0, Math.min(100, Number(progress) || 0));
  els.progressPct.textContent = `${clamped}%`;
  els.progressFill.style.width = `${clamped}%`;
  els.progressMessage.textContent = message || "Running security checks...";
}

function renderTarget(target) {
  state.target = target;
  if (!target.supported) {
    els.modeLabel.textContent = "Unsupported";
    els.targetDisplay.textContent = target.display || "Unavailable";
    els.unsupportedNote.textContent = target.reason;
    els.unsupportedNote.hidden = false;
    els.runScanBtn.disabled = true;
    return;
  }

  els.modeLabel.textContent = target.modeLabel;
  els.targetDisplay.textContent = target.display;
  els.unsupportedNote.hidden = true;
  els.runScanBtn.disabled = state.isScanning;
}

async function readActiveTab() {
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const activeTab = tabs && tabs[0];
    renderTarget(detectTargetFromUrl(activeTab ? activeTab.url : ""));
  } catch {
    renderTarget({
      supported: false,
      reason: "Unable to read the active tab URL.",
    });
  }
}

function applyApiEnvUi() {
  const isProd = state.apiEnv === "prod";
  els.envProdBtn.setAttribute("aria-checked", String(isProd));
  els.envLocalBtn.setAttribute("aria-checked", String(!isProd));
  els.apiUrlDisplay.textContent = getApiBaseUrl();
}

async function loadSettings() {
  try {
    const stored = await chrome.storage.local.get([STORAGE_KEY_ENV]);
    if (stored[STORAGE_KEY_ENV] === "local" || stored[STORAGE_KEY_ENV] === "prod") {
      state.apiEnv = stored[STORAGE_KEY_ENV];
    }
  } catch {
    state.apiEnv = "prod";
  }
  applyApiEnvUi();
}

async function setApiEnv(env) {
  state.apiEnv = env === "local" ? "local" : "prod";
  applyApiEnvUi();
  try {
    await chrome.storage.local.set({ [STORAGE_KEY_ENV]: state.apiEnv });
  } catch {
    // Ignore storage write errors in restricted contexts.
  }
}

function renderReport(report, cached) {
  const audit = report && report.security_audit ? report.security_audit : null;
  if (!audit) {
    showError("Scan completed without a valid security report.");
    return;
  }

  state.lastScanId = report.scan_id || state.lastScanId || null;

  const grade = (audit.grade || "F").toUpperCase();
  const score = Math.round(Number(audit.security_score ?? 0));

  els.resultGrade.textContent = grade;
  els.resultGrade.className = `grade-text grade-${grade.toLowerCase()}`;
  els.resultScore.textContent = String(score);
  els.resultCached.hidden = !cached;

  const findings = Array.isArray(audit.findings) ? audit.findings : [];
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const item of findings) {
    const sev = String(item.severity || "").toUpperCase();
    if (sev in counts) counts[sev] += 1;
  }

  els.severitySummary.replaceChildren();
  const summaryMeta = [
    { key: "CRITICAL", label: "CRIT", dot: "dot-critical" },
    { key: "HIGH", label: "HIGH", dot: "dot-high" },
    { key: "MEDIUM", label: "MED", dot: "dot-medium" },
    { key: "LOW", label: "LOW", dot: "dot-low" },
  ];

  summaryMeta.forEach((meta, idx) => {
    if (idx > 0) {
      const sep = document.createElement("span");
      sep.className = "sev-sep";
      sep.setAttribute("aria-hidden", "true");
      sep.textContent = "·";
      els.severitySummary.appendChild(sep);
    }
    const item = document.createElement("span");
    item.className = "sev-item";

    const dot = document.createElement("span");
    dot.className = `dot ${meta.dot}`;
    item.appendChild(dot);

    const lbl = document.createElement("span");
    lbl.textContent = meta.label;
    item.appendChild(lbl);

    const count = document.createElement("span");
    count.className = "sev-count";
    count.textContent = String(counts[meta.key]);
    item.appendChild(count);

    els.severitySummary.appendChild(item);
  });

  const topFindings = findings
    .filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH")
    .slice(0, 6);

  els.findingsCount.textContent = String(counts.CRITICAL + counts.HIGH);
  els.findingsList.replaceChildren();

  if (topFindings.length === 0) {
    els.findingsEmpty.textContent =
      findings.length === 0
        ? "No security vulnerabilities detected."
        : `No Critical or High findings (${counts.MEDIUM} medium, ${counts.LOW} low).`;
    els.findingsEmpty.hidden = false;
  } else {
    els.findingsEmpty.hidden = true;
    for (const finding of topFindings) {
      const li = document.createElement("li");
      li.className = "finding-row";

      const metaRow = document.createElement("div");
      metaRow.className = "finding-meta";

      const dot = document.createElement("span");
      dot.className = `dot ${finding.severity === "CRITICAL" ? "dot-critical" : "dot-high"}`;
      metaRow.appendChild(dot);

      const sevText = document.createElement("span");
      sevText.className =
        finding.severity === "CRITICAL" ? "sev-label-critical" : "sev-label-high";
      sevText.textContent = finding.severity;
      metaRow.appendChild(sevText);

      if (finding.cwe) {
        const sep = document.createElement("span");
        sep.className = "sev-sep";
        sep.textContent = "·";
        metaRow.appendChild(sep);

        const cwe = document.createElement("span");
        cwe.className = "muted";
        cwe.textContent = finding.cwe;
        metaRow.appendChild(cwe);
      }

      const title = document.createElement("div");
      title.className = "finding-title";
      title.textContent =
        (finding.title && finding.title.trim()) ||
        finding.category ||
        "Security Finding";

      li.appendChild(metaRow);
      li.appendChild(title);

      if (finding.source_file) {
        const src = document.createElement("div");
        src.className = "finding-source";
        src.textContent = finding.source_file;
        li.appendChild(src);
      }

      els.findingsList.appendChild(li);
    }
  }

  els.progressPanel.hidden = true;
  els.resultPanel.hidden = false;
}

async function consumeSseStream(streamUrl, signal, cached) {
  const response = await fetch(streamUrl, {
    headers: { Accept: "text/event-stream" },
    signal,
  });

  if (!response.ok || !response.body) {
    throw new Error(`Stream connection failed (HTTP ${response.status}).`);
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;

    buffer += decoder.decode(value, { stream: true });
    const frames = buffer.split("\n\n");
    buffer = frames.pop() || "";

    for (const frame of frames) {
      if (!frame.trim() || frame.startsWith(":")) continue;

      let eventName = "message";
      const dataLines = [];
      for (const line of frame.split("\n")) {
        if (line.startsWith("event:")) {
          eventName = line.slice(6).trim();
        } else if (line.startsWith("data:")) {
          dataLines.push(line.slice(5).trim());
        }
      }

      if (dataLines.length === 0) continue;
      let payload;
      try {
        payload = JSON.parse(dataLines.join("\n"));
      } catch {
        continue;
      }

      if (eventName === "progress") {
        updateProgress(payload.step, payload.progress, payload.message);
      } else if (eventName === "complete") {
        renderReport(payload, cached);
        return;
      } else if (eventName === "error") {
        throw new Error(payload.error || "Scan failed on worker.");
      }
    }
  }
}

async function runScan() {
  if (!state.target || !state.target.supported || state.isScanning) return;

  if (state.abortController) {
    state.abortController.abort();
  }
  state.abortController = new AbortController();
  const { signal } = state.abortController;

  state.isScanning = true;
  state.lastScanId = null;
  els.runScanBtn.disabled = true;
  els.runScanBtn.textContent = "Scanning...";
  els.resultPanel.hidden = true;
  clearError();
  updateProgress("queued", 5, "Submitting scan request...");

  const apiBase = getApiBaseUrl();

  try {
    let enqueueResponse;
    if (state.target.mode === "repo") {
      const formData = new FormData();
      formData.append("repo_url", state.target.repoUrl);
      enqueueResponse = await fetch(`${apiBase}/api/scans/repo`, {
        method: "POST",
        body: formData,
        signal,
      });
    } else {
      enqueueResponse = await fetch(`${apiBase}/api/scans/url`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: state.target.targetUrl }),
        signal,
      });
    }

    const enqueueData = await enqueueResponse.json().catch(() => null);
    if (!enqueueResponse.ok) {
      const detail =
        (enqueueData && enqueueData.detail) ||
        `Scan rejected (HTTP ${enqueueResponse.status}).`;
      throw new Error(detail);
    }

    if (enqueueData && (enqueueData.job_id || enqueueData.scan_id || enqueueData.id)) {
      state.lastScanId = enqueueData.job_id || enqueueData.scan_id || enqueueData.id;
    }

    const streamPath = enqueueData.stream_url;
    if (!streamPath) {
      throw new Error("API response missing stream_url.");
    }

    const fullStreamUrl = streamPath.startsWith("http")
      ? streamPath
      : `${apiBase}${streamPath}`;

    await consumeSseStream(fullStreamUrl, signal, Boolean(enqueueData.cached));
  } catch (err) {
    if (err && err.name === "AbortError") return;
    els.progressPanel.hidden = true;
    showError(
      err instanceof Error
        ? err.message
        : "Unable to reach VibeGuard API. Check Settings or network connectivity."
    );
  } finally {
    state.isScanning = false;
    els.runScanBtn.textContent = "Run Scan";
    els.runScanBtn.disabled = !(state.target && state.target.supported);
  }
}

els.refreshBtn.addEventListener("click", () => {
  void readActiveTab();
});

els.settingsBtn.addEventListener("click", () => {
  const nextOpen = els.settingsPanel.hidden;
  els.settingsPanel.hidden = !nextOpen;
  els.settingsBtn.setAttribute("aria-expanded", String(nextOpen));
});

els.envProdBtn.addEventListener("click", () => {
  void setApiEnv("prod");
});

els.envLocalBtn.addEventListener("click", () => {
  void setApiEnv("local");
});

els.runScanBtn.addEventListener("click", () => {
  void runScan();
});

els.openFullBtn.addEventListener("click", () => {
  const webBase = WEB_ENDPOINTS[state.apiEnv] || WEB_ENDPOINTS.prod;
  const targetUrl = state.lastScanId
    ? `${webBase}/?scan=${encodeURIComponent(state.lastScanId)}`
    : webBase;
  chrome.tabs.create({ url: targetUrl });
});

if (chrome.tabs && chrome.tabs.onActivated) {
  chrome.tabs.onActivated.addListener(() => {
    if (!state.isScanning) void readActiveTab();
  });
}

if (chrome.tabs && chrome.tabs.onUpdated) {
  chrome.tabs.onUpdated.addListener((_tabId, changeInfo, tab) => {
    if (
      !state.isScanning &&
      tab &&
      tab.active &&
      (changeInfo.url || changeInfo.status === "complete")
    ) {
      void readActiveTab();
    }
  });
}

void (async () => {
  els.progressPanel.hidden = true;
  els.resultPanel.hidden = true;
  els.errorBox.hidden = true;
  await loadSettings();
  await readActiveTab();
})();
