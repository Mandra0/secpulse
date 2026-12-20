const form = document.getElementById("scan-form");
const urlInput = document.getElementById("url-input");
const scanBtn = document.getElementById("scan-btn");
const errorBanner = document.getElementById("error-banner");
const emptyState = document.getElementById("empty-state");
const loadingState = document.getElementById("loading-state");
const loadingUrl = document.getElementById("loading-url");
const reportView = document.getElementById("report-view");

const gradeBadge = document.getElementById("grade-badge");
const scoreVal = document.getElementById("score-val");
const reportUrl = document.getElementById("report-url");
const metaStatus = document.getElementById("meta-status");
const metaLatency = document.getElementById("meta-latency");
const metaTls = document.getElementById("meta-tls");
const pdfBtn = document.getElementById("pdf-btn");
const categoryBars = document.getElementById("category-bars");
const findingsList = document.getElementById("findings-list");
const historyList = document.getElementById("history-list");
const historyCount = document.getElementById("history-count");

let currentReport = null;
let activeFilter = "all";

function gradeClass(score) {
  if (score >= 80) return "grade-good";
  if (score >= 55) return "grade-mid";
  return "grade-bad";
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showError(msg) {
  errorBanner.textContent = msg;
  errorBanner.hidden = false;
}

function clearError() {
  errorBanner.hidden = true;
  errorBanner.textContent = "";
}

function setLoading(isLoading, target = "") {
  scanBtn.disabled = isLoading;
  scanBtn.querySelector(".btn-label").textContent = isLoading ? "Scanning..." : "Run Audit";
  if (isLoading) {
    emptyState.hidden = true;
    reportView.hidden = true;
    loadingUrl.textContent = target;
    loadingState.hidden = false;
  } else {
    loadingState.hidden = true;
  }
}

function renderReport(report) {
  currentReport = report;
  activeFilter = "all";
  emptyState.hidden = true;
  loadingState.hidden = true;
  reportView.hidden = false;

  gradeBadge.textContent = report.grade;
  gradeBadge.className = `grade-badge ${gradeClass(report.score)}`;
  scoreVal.textContent = report.score;
  reportUrl.textContent = report.url;
  metaStatus.textContent = `HTTP ${report.status_code}`;
  metaLatency.textContent = `${report.elapsed_ms} ms`;
  metaTls.textContent = report.tls && report.tls.ok
    ? `${report.tls.protocol} (${report.tls.days_left ?? "?"}d)`
    : "No TLS";

  if (report.id) {
    pdfBtn.href = `/api/scans/${report.id}/pdf`;
    pdfBtn.hidden = false;
  } else {
    pdfBtn.hidden = true;
  }

  categoryBars.innerHTML = report.categories
    .map((c) => {
      const pct = c.max > 0 ? Math.round((c.score / c.max) * 100) : 0;
      const color = pct >= 80 ? "var(--pass)" : pct >= 50 ? "var(--warn)" : "var(--fail)";
      return `
        <div class="cat-box">
          <div class="cat-top">
            <span class="cat-name">${escapeHtml(c.name)}</span>
            <span class="cat-pts">${c.score}/${c.max}</span>
          </div>
          <div class="cat-track">
            <div class="cat-fill" style="width:${pct}%;background:${color}"></div>
          </div>
        </div>
      `;
    })
    .join("");

  document.getElementById("cnt-all").textContent = report.findings.length;
  document.getElementById("cnt-fail").textContent = report.counts.fail;
  document.getElementById("cnt-warn").textContent = report.counts.warn;
  document.getElementById("cnt-pass").textContent = report.counts.pass;

  document.querySelectorAll(".filter-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.filter === "all");
  });

  renderFindings();
}

function renderFindings() {
  if (!currentReport) return;
  const items = currentReport.findings.filter(
    (f) => activeFilter === "all" || f.status === activeFilter
  );

  if (items.length === 0) {
    findingsList.innerHTML = `<div class="finding-row"><p class="finding-detail">No findings match this filter.</p></div>`;
    return;
  }

  findingsList.innerHTML = items
    .map((f, idx) => {
      const fixKeys = Object.keys(f.fixes || {});
      let fixHtml = "";
      if (fixKeys.length > 0) {
        const firstKey = fixKeys[0];
        const tabs = fixKeys
          .map(
            (k, i) =>
              `<button type="button" class="fix-tab ${i === 0 ? "active" : ""}" data-idx="${idx}" data-lang="${k}">${k}</button>`
          )
          .join("");
        fixHtml = `
          <div class="fix-box" data-finding-idx="${idx}">
            <div class="fix-bar">
              <div class="fix-tabs">${tabs}</div>
              <button type="button" class="copy-btn" data-idx="${idx}">Copy</button>
            </div>
            <pre class="fix-code" id="fix-code-${idx}">${escapeHtml(f.fixes[firstKey])}</pre>
          </div>
        `;
      }
      return `
        <article class="finding-row">
          <div class="finding-top">
            <div class="finding-title-wrap">
              <span class="status-tag tag-${f.status}">${f.status}</span>
              <span class="finding-title">${escapeHtml(f.title)}</span>
              <span class="finding-cat">${escapeHtml(f.category)}</span>
            </div>
            <span class="finding-pts">${f.points}/${f.max_points}</span>
          </div>
          <p class="finding-detail">${escapeHtml(f.detail)}</p>
          ${fixHtml}
        </article>
      `;
    })
    .join("");

  findingsList.querySelectorAll(".fix-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.dataset.idx);
      const lang = btn.dataset.lang;
      const box = btn.closest(".fix-box");
      box.querySelectorAll(".fix-tab").forEach((t) => t.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`fix-code-${idx}`).textContent = items[idx].fixes[lang];
    });
  });

  findingsList.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const idx = Number(btn.dataset.idx);
      const code = document.getElementById(`fix-code-${idx}`).textContent;
      try {
        await navigator.clipboard.writeText(code);
        btn.textContent = "Copied";
        setTimeout(() => (btn.textContent = "Copy"), 1400);
      } catch {
        btn.textContent = "Failed";
      }
    });
  });
}

async function loadHistory(activeId = null) {
  try {
    const res = await fetch("/api/scans?limit=15");
    if (!res.ok) return;
    const data = await res.json();
    const scans = data.scans || [];
    historyCount.textContent = scans.length;

    if (scans.length === 0) {
      historyList.innerHTML = `<p class="history-empty">No scans saved yet.</p>`;
      return;
    }

    historyList.innerHTML = scans
      .map((s) => {
        const dt = new Date(s.scanned_at);
        const timeStr = Number.isNaN(dt.getTime())
          ? ""
          : dt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
        return `
          <button type="button" class="history-item ${activeId === s.id ? "active" : ""}" data-id="${s.id}">
            <div style="min-width:0">
              <div class="history-domain">${escapeHtml(s.domain)}</div>
              <div class="history-time">${timeStr} · ${s.score}/100</div>
            </div>
            <span class="history-grade ${gradeClass(s.score)}">${escapeHtml(s.grade)}</span>
          </button>
        `;
      })
      .join("");

    historyList.querySelectorAll(".history-item").forEach((btn) => {
      btn.addEventListener("click", async () => {
        clearError();
        const id = Number(btn.dataset.id);
        const r = await fetch(`/api/scans/${id}`);
        if (!r.ok) {
          showError("Could not load saved scan.");
          return;
        }
        const rep = await r.json();
        urlInput.value = rep.url;
        renderReport(rep);
        loadHistory(id);
      });
    });
  } catch {
    // Ignore transient history fetch errors
  }
}

async function runScan(targetUrl) {
  clearError();
  setLoading(true, targetUrl);
  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: targetUrl }),
    });
    const data = await res.json();
    if (!res.ok) {
      setLoading(false);
      emptyState.hidden = !!currentReport;
      reportView.hidden = !currentReport;
      showError(data.detail || "Scan failed.");
      return;
    }
    renderReport(data);
    loadHistory(data.id);
  } catch (err) {
    setLoading(false);
    emptyState.hidden = !!currentReport;
    reportView.hidden = !currentReport;
    showError(`Network error: ${err.message}`);
  } finally {
    setLoading(false);
  }
}

form.addEventListener("submit", (e) => {
  e.preventDefault();
  const val = urlInput.value.trim();
  if (!val) {
    showError("Enter a URL such as https://example.com.");
    return;
  }
  runScan(val);
});

document.querySelectorAll(".preset-chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    urlInput.value = chip.dataset.url;
    runScan(chip.dataset.url);
  });
});

document.querySelectorAll(".filter-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    activeFilter = btn.dataset.filter;
    document.querySelectorAll(".filter-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    renderFindings();
  });
});

loadHistory();
