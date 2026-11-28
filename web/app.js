(() => {
  "use strict";

  const I18N = {
    fa: {
      appTitle: "تحلیلگر پورتیبل لاگ با Ollama",
      appSubtitle: "تحلیل کامل فایل‌های لاگ به‌صورت آفلاین و محلی بدون ارسال به اینترنت",
      ollamaUrlLabel: "آدرس Ollama",
      modelLabel: "مدل هوش مصنوعی",
      refreshBtn: "بروزرسانی",
      dropTitle: "فایل لاگ را اینجا بکشید و رها کنید یا کلیک کنید",
      dropHint: "پشتیبانی از فایل‌های حجیم (.log, .txt, .json, .out) — تحلیل ۱۰۰٪ خطوط به صورت محلی",
      chooseFileBtn: "انتخاب فایل لاگ",
      pasteBtn: "چسباندن متن لاگ",
      sampleBtn: "بارگذاری لاگ نمونه",
      loadPastedBtn: "پردازش متن لاگ",
      kpiLines: "کل خطوط",
      kpiPatterns: "الگوهای خطای یکتا",
      kpiHttp: "خطاهای HTTP 4xx/5xx",
      timelineTitle: "توزیع خطاها و هشدارها در طول فایل لاگ",
      timelineHint: "کلیک روی هر ستون برای مشاهده خطوط همان بخش",
      topIssuesTitle: "پرتکرارترین خطاها و هشدارهای کل لاگ",
      tabAi: "🤖 تحلیل هوشمند کل لاگ",
      tabExplorer: "🔍 مرورگر کامل لاگ",
      tabChat: "💬 پرسش و پاسخ از لاگ",
      presetLabel: "نوع تحلیل",
      strategyLabel: "استراتژی سرعت و عمق",
      stratSmart: "هوشمند و فوق‌سریع کل لاگ (توصیه‌شده - چند ثانیه)",
      stratErrors: "تمرکز سریع فقط روی خطاها و بحران‌ها",
      stratExhaustive: "بررسی خط‌به‌خط تمام بخش‌ها (موازی - زمان‌بر)",
      workersLabel: "پردازش موازی",
      presetComp: "تحلیل جامع کل لاگ (پیشنهادی)",
      presetErr: "عیب‌یابی خطاها و Stack Trace",
      presetSec: "بررسی امنیتی و دسترسی‌ها",
      presetPerf: "بررسی عملکرد، تاخیر و تایم‌اوت",
      presetCustom: "پرامپت سفارشی",
      reportLangLabel: "زبان گزارش",
      chunkSizeLabel: "حجم هر بخش (کاراکتر)",
      numCtxLabel: "پنجره کانتکست (num_ctx)",
      fastModeLabel: "حالت سریع (غیرفعال‌سازی Thinking پنهان — ۵ تا ۲۰ برابر سریع‌تر)",
      useGpuLabel: "حداکثر استفاده از GPU (num_gpu)",
      startAiBtn: "شروع تحلیل کامل با Ollama",
      stopAiBtn: "توقف تحلیل",
      copyReportBtn: "کپی گزارش",
      downloadMdBtn: "دانلود Markdown",
      chunkDetailsSummary: "مشاهده گزارش لحظه‌ای بخش‌های لاگ (Map Phase)",
      reportPlaceholder: "پس از بارگذاری فایل لاگ و انتخاب مدل Ollama، دکمه «شروع تحلیل کامل» را بزنید تا کل لاگ بررسی و گزارش نهایی تولید شود.",
      searchBtn: "جستجو",
      chatPlaceholder: "هر سوالی درباره محتوای این لاگ دارید بپرسید. پاسخ‌ها بر اساس خلاصه کل لاگ و خطوط مرتبط تولید می‌شوند.",
      sendBtn: "ارسال",
      connected: "متصل",
      disconnected: "قطع",
      noModels: "مدلی یافت نشد",
      analyzingDirect: "در حال تحلیل یکجای کل لاگ...",
      analyzingChunk: "در حال تحلیل بخش {i} از {total} (خطوط {s} تا {e})...",
      synthesizing: "در حال جمع‌بندی نهایی و تولید گزارش جامع کل لاگ...",
      doneIn: "تحلیل کامل در {sec} ثانیه انجام شد.",
      stopped: "تحلیل توسط کاربر متوقف شد.",
      copied: "گزارش در حافظه کپی شد!",
    },
    en: {
      appTitle: "Portable Ollama Full-Log Analyzer",
      appSubtitle: "100% local, offline log diagnostics powered by your local Ollama models",
      ollamaUrlLabel: "Ollama URL",
      modelLabel: "Model",
      refreshBtn: "Refresh",
      dropTitle: "Drag & drop a log file here, or click to select",
      dropHint: "Handles large files (.log, .txt, .json, .out) — analyzes 100% of lines locally",
      chooseFileBtn: "Select Log File",
      pasteBtn: "Paste Raw Log",
      sampleBtn: "Load Sample Log",
      loadPastedBtn: "Parse Pasted Log",
      kpiLines: "Total Lines",
      kpiPatterns: "Unique Issue Patterns",
      kpiHttp: "HTTP 4xx/5xx Errors",
      timelineTitle: "Error & Warning Density Across Entire Log",
      timelineHint: "Click any bar to inspect lines in that slice",
      topIssuesTitle: "Top Recurring Errors & Warnings",
      tabAi: "🤖 Full-Log AI Analysis",
      tabExplorer: "🔍 Log Explorer",
      tabChat: "💬 Chat with Log",
      presetLabel: "Analysis Mode",
      strategyLabel: "Speed & Coverage Strategy",
      stratSmart: "Smart Fast Full-Log Digest (Recommended - Seconds)",
      stratErrors: "Fast Errors & Criticals Only",
      stratExhaustive: "Exhaustive Line-by-Line (Parallel - Slower)",
      workersLabel: "Parallel Workers",
      presetComp: "Comprehensive Full-Log Report",
      presetErr: "Error & Stack Trace Deep-Dive",
      presetSec: "Security & Access Audit",
      presetPerf: "Performance & Timeout Analysis",
      presetCustom: "Custom Prompt",
      reportLangLabel: "Report Language",
      chunkSizeLabel: "Chunk Size (chars)",
      numCtxLabel: "Context Window (num_ctx)",
      fastModeLabel: "Fast Mode (disable hidden thinking — 5x–20x faster)",
      useGpuLabel: "Maximize GPU Offload (num_gpu)",
      startAiBtn: "Analyze Entire Log with Ollama",
      stopAiBtn: "Stop",
      copyReportBtn: "Copy Report",
      downloadMdBtn: "Download Markdown",
      chunkDetailsSummary: "View live chunk-by-chunk findings (Map Phase)",
      reportPlaceholder: "Upload a log file and select a local Ollama model, then click 'Analyze Entire Log with Ollama'.",
      searchBtn: "Search",
      chatPlaceholder: "Ask any question about this log. Answers combine the full-log summary with matching excerpts.",
      sendBtn: "Send",
      connected: "Connected",
      disconnected: "Disconnected",
      noModels: "No models found",
      analyzingDirect: "Analyzing entire log in one pass...",
      analyzingChunk: "Analyzing chunk {i}/{total} (lines {s}-{e})...",
      synthesizing: "Synthesizing final full-log report...",
      doneIn: "Full analysis completed in {sec}s.",
      stopped: "Analysis cancelled.",
      copied: "Report copied to clipboard!",
    },
  };

  const state = {
    uiLang: "fa",
    logId: null,
    summary: null,
    reportMarkdown: "",
    aiAbortController: null,
    chatAbortController: null,
    chatHistory: [],
    explorerOffset: 0,
    explorerLimit: 200,
    explorerTotal: 0,
    highlightLine: null,
    modelContextLength: null,
  };

  const $ = (id) => document.getElementById(id);

  function t(key, vars = {}) {
    let str = (I18N[state.uiLang] && I18N[state.uiLang][key]) || I18N.en[key] || key;
    for (const [k, v] of Object.entries(vars)) {
      str = str.replace(`{${k}}`, String(v));
    }
    return str;
  }

  function applyLanguage(lang) {
    state.uiLang = lang;
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
    $("reportLangSelect").value = lang;
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (key) el.textContent = t(key);
    });
  }

  function escapeHtml(text) {
    return String(text)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatInlineMarkdown(escapedText) {
    return escapedText
      .replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
      .replace(/\*([^*]+)\*/g, "<em>$1</em>")
      .replace(/\bL(\d+)\b/g, '<button type="button" class="line-ref-link" data-line="$1">L$1</button>');
  }

  function renderMarkdownSafe(mdText) {
    if (!mdText || !mdText.trim()) return "";
    const lines = mdText.replace(/\r\n/g, "\n").split("\n");
    const out = [];
    let inCode = false;
    let codeBuf = [];
    let listType = null;

    const closeList = () => {
      if (listType) {
        out.push(listType === "ol" ? "</ol>" : "</ul>");
        listType = null;
      }
    };

    for (const rawLine of lines) {
      if (rawLine.trim().startsWith("```")) {
        closeList();
        if (!inCode) {
          inCode = true;
          codeBuf = [];
        } else {
          out.push(`<pre><code>${escapeHtml(codeBuf.join("\n"))}</code></pre>`);
          inCode = false;
        }
        continue;
      }

      if (inCode) {
        codeBuf.push(rawLine);
        continue;
      }

      const trimmed = rawLine.trim();
      if (!trimmed) {
        closeList();
        continue;
      }

      const headingMatch = trimmed.match(/^(#{1,4})\s+(.+)$/);
      if (headingMatch) {
        closeList();
        const level = headingMatch[1].length;
        out.push(`<h${level}>${formatInlineMarkdown(escapeHtml(headingMatch[2]))}</h${level}>`);
        continue;
      }

      const ulMatch = trimmed.match(/^[-*•]\s+(.+)$/);
      if (ulMatch) {
        if (listType !== "ul") {
          closeList();
          out.push("<ul>");
          listType = "ul";
        }
        out.push(`<li>${formatInlineMarkdown(escapeHtml(ulMatch[1]))}</li>`);
        continue;
      }

      const olMatch = trimmed.match(/^\d+[.)]\s+(.+)$/);
      if (olMatch) {
        if (listType !== "ol") {
          closeList();
          out.push("<ol>");
          listType = "ol";
        }
        out.push(`<li>${formatInlineMarkdown(escapeHtml(olMatch[1]))}</li>`);
        continue;
      }

      closeList();
      out.push(`<p>${formatInlineMarkdown(escapeHtml(trimmed))}</p>`);
    }

    if (inCode && codeBuf.length) {
      out.push(`<pre><code>${escapeHtml(codeBuf.join("\n"))}</code></pre>`);
    }
    closeList();
    return `<div class="md-body">${out.join("\n")}</div>`;
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function setOllamaStatus(ok, text) {
    const pill = $("ollamaStatus");
    pill.classList.remove("status-checking", "status-ok", "status-err");
    pill.classList.add(ok ? "status-ok" : "status-err");
    $("ollamaStatusText").textContent = text;
  }

  function updateGpuBadge(psModels) {
    const pill = $("gpuStatus");
    const txt = $("gpuStatusText");
    if (!pill || !txt) return;
    if (!psModels || !psModels.length) {
      pill.classList.add("hidden");
      return;
    }
    const selected = $("modelSelect") ? $("modelSelect").value : "";
    const active = psModels.find((m) => m.name === selected) || psModels[0];
    const pct = typeof active.gpu_percent === "number" ? active.gpu_percent : 0;
    const vramGb = active.size_vram ? (active.size_vram / 1e9).toFixed(1) : "0";
    pill.classList.remove("hidden", "status-checking", "status-ok", "status-err");
    if (pct >= 90) {
      pill.classList.add("status-ok");
      txt.textContent = `${pct}% GPU (${vramGb} GB)`;
    } else if (pct > 0) {
      pill.classList.add("status-checking");
      txt.textContent = `${pct}% GPU / ${100 - pct}% CPU`;
    } else {
      pill.classList.add("status-err");
      txt.textContent = "CPU Only";
    }
  }

  async function refreshGpuStatus() {
    const url = $("ollamaUrl").value.trim() || "http://127.0.0.1:11434";
    try {
      const resp = await fetch(`/api/ollama/ps?url=${encodeURIComponent(url)}`);
      const data = await resp.json();
      if (resp.ok && data.ok) {
        updateGpuBadge(data.models || []);
      }
    } catch {
      // Non-fatal
    }
  }

  async function refreshOllamaModels() {
    const url = $("ollamaUrl").value.trim() || "http://127.0.0.1:11434";
    const select = $("modelSelect");
    try {
      const resp = await fetch(`/api/ollama/tags?url=${encodeURIComponent(url)}`);
      const data = await resp.json();
      if (!resp.ok || !data.ok) {
        throw new Error(data.error || "Cannot reach Ollama");
      }
      const models = data.models || [];
      select.innerHTML = "";
      if (models.length === 0) {
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = t("noModels");
        select.appendChild(opt);
        setOllamaStatus(true, `${t("connected")} (0 models)`);
        return;
      }

      // Put chat-capable models ahead of embedding-only models
      const sorted = [...models].sort((a, b) => {
        const aEmb = /embed/i.test(a.name) ? 1 : 0;
        const bEmb = /embed/i.test(b.name) ? 1 : 0;
        return aEmb - bEmb;
      });

      const prevValue = select.dataset.lastSelected || "";
      for (const m of sorted) {
        const opt = document.createElement("option");
        opt.value = m.name;
        const sizeGb = m.size ? ` (${(m.size / 1e9).toFixed(1)} GB)` : "";
        opt.textContent = `${m.name}${sizeGb}`;
        select.appendChild(opt);
      }

      if (prevValue && sorted.some((m) => m.name === prevValue)) {
        select.value = prevValue;
      } else {
        select.value = sorted[0].name;
      }

      setOllamaStatus(true, `${t("connected")} (${models.length})`);
      updateGpuBadge(data.ps || []);
      await inspectSelectedModel();
    } catch (err) {
      select.innerHTML = `<option value="">--</option>`;
      setOllamaStatus(false, `${t("disconnected")}`);
      $("modelCtxHint").textContent = err.message;
    }
  }

  async function inspectSelectedModel() {
    const model = $("modelSelect").value;
    const ollamaUrl = $("ollamaUrl").value.trim();
    if (!model) return;
    $("modelSelect").dataset.lastSelected = model;
    try {
      const resp = await fetch("/api/ollama/show", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ model, ollama_url: ollamaUrl }),
      });
      const data = await resp.json();
      if (data.ok && data.context_length) {
        state.modelContextLength = data.context_length;
        const suggestedCtx = Math.min(8192, Math.max(4096, data.context_length));
        $("numCtxInput").value = suggestedCtx;
        $("chunkCharsInput").value = suggestedCtx >= 8192 ? 16000 : 10000;
        updateChunkHint();
      }
    } catch {
      // Non-fatal
    }
  }

  function updateChunkHint() {
    const parts = [];
    if (state.modelContextLength) {
      parts.push(`Model max ctx: ${state.modelContextLength.toLocaleString()}`);
    }
    if (state.summary) {
      const strat = $("strategySelect") ? $("strategySelect").value : "smart";
      const chunkChars = Math.max(4000, parseInt($("chunkCharsInput").value, 10) || 24000);
      if (strat === "smart") {
        const sc = state.summary.smart_digest_chars || state.summary.char_count;
        const est = Math.max(1, Math.ceil(sc / chunkChars));
        parts.push(`Smart Digest: ${formatBytes(state.summary.size_bytes)} → ${formatBytes(sc)} (${est} fast pass${est > 1 ? "es" : ""})`);
      } else if (strat === "errors_only") {
        const est = Math.max(1, state.summary.errors_digest_chunks || 1);
        parts.push(`Errors Focus: ~${est} fast pass${est > 1 ? "es" : ""}`);
      } else {
        const estChunks = Math.max(1, Math.ceil((state.summary.char_count + state.summary.total_lines * 7) / chunkChars));
        parts.push(`Exhaustive Map-Reduce: ~${estChunks} chunks`);
      }
    }
    $("modelCtxHint").textContent = parts.join(" • ");
  }

  function setUploadProgress(visible, label = "", percent = 0, meta = "") {
    const wrap = $("uploadProgressWrap");
    if (!wrap) return;
    if (!visible) {
      wrap.classList.add("hidden");
      return;
    }
    wrap.classList.remove("hidden");
    $("uploadProgressLabel").textContent = label;
    $("uploadProgressBar").style.width = `${Math.max(0, Math.min(100, percent))}%`;
    $("uploadProgressMeta").textContent = meta || `${percent}%`;
  }

  async function uploadLogPayload(filename, contentOrFile) {
    let summary = null;

    if (contentOrFile instanceof File && contentOrFile.size > 4 * 1024 * 1024) {
      // Chunked streaming upload + SSE parse progress for large multi-hundred-MB / 1GB+ files
      const totalBytes = contentOrFile.size;
      const chunkBytes = 8 * 1024 * 1024;
      setUploadProgress(true, `${filename} — ${formatBytes(totalBytes)}`, 1, "0%");

      try {
        const initResp = await fetch("/api/log/upload/init", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ filename, size_bytes: totalBytes }),
        });
        const initData = await initResp.json();
        if (!initResp.ok || !initData.ok) {
          throw new Error(initData.error || "Failed to initialize upload");
        }
        const uploadId = initData.upload_id;

        let offset = 0;
        while (offset < totalBytes) {
          const end = Math.min(totalBytes, offset + chunkBytes);
          const slice = contentOrFile.slice(offset, end);
          const chunkResp = await fetch(`/api/log/upload/chunk?upload_id=${encodeURIComponent(uploadId)}`, {
            method: "POST",
            headers: { "Content-Type": "application/octet-stream" },
            body: slice,
          });
          const chunkData = await chunkResp.json().catch(() => ({}));
          if (!chunkResp.ok || !chunkData.ok) {
            throw new Error(chunkData.error || `Upload chunk failed (HTTP ${chunkResp.status})`);
          }
          offset = end;
          const upPct = Math.round((offset / totalBytes) * 50);
          setUploadProgress(
            true,
            `Uploading ${filename}...`,
            upPct,
            `${Math.round((offset / totalBytes) * 100)}% (${formatBytes(offset)} / ${formatBytes(totalBytes)})`
          );
        }

        setUploadProgress(true, `Parsing ${filename}...`, 52, "0%");
        const finResp = await fetch("/api/log/upload/finish", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ upload_id: uploadId }),
        });
        if (!finResp.ok) {
          const errData = await finResp.json().catch(() => ({}));
          throw new Error(errData.error || `HTTP ${finResp.status}`);
        }

        await readSseStream(finResp, (event, data) => {
          if (event === "progress") {
            const p = data.percent || 0;
            setUploadProgress(
              true,
              `Parsing ${filename}...`,
              50 + Math.round(p * 0.5),
              `${p}% (${formatBytes(data.bytes_read || 0)} / ${formatBytes(totalBytes)})`
            );
          } else if (event === "done") {
            summary = data.summary;
          } else if (event === "error") {
            throw new Error(data.error || "Failed to parse log");
          }
        });
      } finally {
        setUploadProgress(false);
      }

      if (!summary) {
        throw new Error("Parsing did not return a log summary");
      }
    } else {
      let resp;
      if (contentOrFile instanceof File) {
        resp = await fetch("/api/log/analyze-static", {
          method: "POST",
          headers: {
            "Content-Type": "application/octet-stream",
            "X-Filename": encodeURIComponent(filename),
          },
          body: contentOrFile,
        });
      } else {
        resp = await fetch("/api/log/analyze-static", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ filename, content: contentOrFile }),
        });
      }

      const data = await resp.json();
      if (!resp.ok || !data.ok) {
        throw new Error(data.error || "Failed to parse log");
      }
      summary = data.summary;
    }

    state.logId = summary.log_id;
    state.summary = summary;
    state.reportMarkdown = "";
    state.chatHistory = [];
    state.explorerOffset = 0;
    state.highlightLine = null;

    renderOverview(summary);
    resetAiAndChatPanels();
    await loadExplorerLines();
  }

  function renderOverview(s) {
    $("overviewSection").classList.remove("hidden");
    $("fileBanner").classList.remove("hidden");
    $("metaFilename").textContent = s.filename;
    $("metaSize").textContent = formatBytes(s.size_bytes);
    $("metaEncoding").textContent = `enc: ${s.encoding}`;
    $("metaTimeSpan").textContent = s.first_timestamp
      ? `${s.first_timestamp} → ${s.last_timestamp || s.first_timestamp}`
      : "No timestamps detected";

    $("kpiTotalLines").textContent = s.total_lines.toLocaleString();
    $("kpiFatal").textContent = s.levels.FATAL.toLocaleString();
    $("kpiError").textContent = s.levels.ERROR.toLocaleString();
    $("kpiWarn").textContent = s.levels.WARN.toLocaleString();
    $("kpiPatterns").textContent = s.unique_issue_patterns.toLocaleString();

    const httpErrCount = (s.top_http_errors || []).reduce((acc, x) => acc + x.count, 0);
    $("kpiHttpErrors").textContent = httpErrCount.toLocaleString();

    renderTimeline(s.timeline_buckets || []);
    renderTopIssues(s.top_issues || []);
    updateChunkHint();
  }

  function renderTimeline(buckets) {
    const container = $("timelineChart");
    container.innerHTML = "";
    if (!buckets.length) return;

    const maxTotal = Math.max(1, ...buckets.map((b) => b.total));
    for (const b of buckets) {
      const bar = document.createElement("div");
      bar.className = "t-bar";
      const totalH = Math.max(8, Math.round((b.total / maxTotal) * 100));
      const fatalPct = b.total ? Math.round((b.fatal / b.total) * totalH) : 0;
      const errPct = b.total ? Math.round((b.error / b.total) * totalH) : 0;
      const warnPct = b.total ? Math.round((b.warn / b.total) * totalH) : 0;
      const okPct = Math.max(0, totalH - fatalPct - errPct - warnPct);

      bar.title = `Lines ${b.start_line}-${b.end_line}\nFATAL: ${b.fatal} | ERROR: ${b.error} | WARN: ${b.warn}${b.start_ts ? `\n${b.start_ts}` : ""}`;
      bar.innerHTML = `
        ${fatalPct ? `<div class="t-seg-fatal" style="height:${fatalPct}%"></div>` : ""}
        ${errPct ? `<div class="t-seg-error" style="height:${errPct}%"></div>` : ""}
        ${warnPct ? `<div class="t-seg-warn" style="height:${warnPct}%"></div>` : ""}
        ${okPct ? `<div class="t-seg-ok" style="height:${okPct}%"></div>` : ""}
      `;
      bar.addEventListener("click", () => jumpToLine(b.start_line));
      container.appendChild(bar);
    }
  }

  function renderTopIssues(issues) {
    const list = $("topIssuesList");
    $("topIssuesCount").textContent = String(issues.length);
    list.innerHTML = "";
    if (!issues.length) {
      list.innerHTML = `<div class="muted-text" style="padding:12px;">No FATAL / ERROR / WARN patterns detected.</div>`;
      return;
    }

    for (const issue of issues) {
      const item = document.createElement("div");
      item.className = "issue-item";
      item.innerHTML = `
        <div class="issue-head">
          <div>
            <span class="badge badge-${issue.level}">${issue.level}</span>
            <span class="badge badge-neutral">×${issue.count}</span>
          </div>
          <button class="issue-link" type="button">L${issue.first_line}${issue.last_line !== issue.first_line ? `–L${issue.last_line}` : ""}</button>
        </div>
        <div class="issue-sample" dir="ltr" title="${escapeHtml(issue.sample)}">${escapeHtml(issue.sample)}</div>
      `;
      item.querySelector(".issue-link").addEventListener("click", () => jumpToLine(issue.first_line));
      list.appendChild(item);
    }
  }

  function resetAiAndChatPanels() {
    $("aiProgressWrap").classList.add("hidden");
    $("chunkStreamLog").textContent = "";
    $("aiReportContainer").innerHTML = `<div class="empty-state">${escapeHtml(t("reportPlaceholder"))}</div>`;
    $("copyReportBtn").disabled = true;
    $("downloadMdBtn").disabled = true;
    $("chatMessages").innerHTML = `<div class="empty-state">${escapeHtml(t("chatPlaceholder"))}</div>`;
  }

  function switchTab(tabId) {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tabId);
    });
    document.querySelectorAll(".tab-pane").forEach((pane) => {
      pane.classList.toggle("active", pane.id === tabId);
    });
  }

  async function loadExplorerLines() {
    if (!state.logId) return;
    const level = $("levelFilter").value;
    const q = $("logSearchInput").value.trim();
    const regex = $("regexToggle").checked ? "1" : "0";
    const url = `/api/log/lines?log_id=${encodeURIComponent(state.logId)}&level=${encodeURIComponent(level)}&q=${encodeURIComponent(q)}&regex=${regex}&offset=${state.explorerOffset}&limit=${state.explorerLimit}`;
    const resp = await fetch(url);
    const data = await resp.json();
    const viewer = $("logLinesViewer");

    if (data.error) {
      viewer.innerHTML = `<div class="empty-state">${escapeHtml(data.error)}</div>`;
      return;
    }

    state.explorerTotal = data.total;
    const totalPages = Math.max(1, Math.ceil(data.total / state.explorerLimit));
    const currentPage = Math.floor(state.explorerOffset / state.explorerLimit) + 1;
    $("explorerCountInfo").textContent = `${data.total.toLocaleString()} matching lines`;
    $("pageIndicator").textContent = `${currentPage} / ${totalPages}`;
    $("prevPageBtn").disabled = state.explorerOffset <= 0;
    $("nextPageBtn").disabled = state.explorerOffset + state.explorerLimit >= data.total;

    viewer.innerHTML = "";
    let targetRow = null;
    for (const row of data.items || []) {
      const div = document.createElement("div");
      div.className = "log-row" + (state.highlightLine === row.line_no ? " highlight-row" : "");
      div.innerHTML = `
        <span class="log-lno">L${row.line_no}</span>
        <span class="log-lvl lvl-${row.level}">${row.level}</span>
        <span class="log-txt">${escapeHtml(row.text)}</span>
      `;
      if (state.highlightLine === row.line_no) {
        targetRow = div;
      }
      viewer.appendChild(div);
    }

    if (targetRow) {
      targetRow.scrollIntoView({ block: "center", behavior: "smooth" });
    }
  }

  async function jumpToLine(lineNo) {
    if (!state.logId || !lineNo) return;
    const num = Math.max(1, parseInt(lineNo, 10) || 1);
    $("levelFilter").value = "ALL";
    $("logSearchInput").value = "";
    state.highlightLine = num;
    state.explorerOffset = Math.floor((num - 1) / state.explorerLimit) * state.explorerLimit;
    switchTab("explorerTab");
    await loadExplorerLines();
  }

  async function readSseStream(response, onEvent) {
    const reader = response.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      let sepIdx;
      while ((sepIdx = buffer.indexOf("\n\n")) !== -1) {
        const rawBlock = buffer.slice(0, sepIdx);
        buffer = buffer.slice(sepIdx + 2);
        let eventName = "message";
        const dataLines = [];
        for (const line of rawBlock.split("\n")) {
          if (line.startsWith("event:")) {
            eventName = line.slice(6).trim();
          } else if (line.startsWith("data:")) {
            dataLines.push(line.slice(5).trim());
          }
        }
        if (dataLines.length) {
          const payload = JSON.parse(dataLines.join("\n"));
          onEvent(eventName, payload);
        }
      }
    }
  }

  async function startAiAnalysis() {
    if (!state.logId) return;
    const model = $("modelSelect").value;
    if (!model) {
      alert("Please select an Ollama model first.");
      return;
    }

    if (state.aiAbortController) {
      state.aiAbortController.abort();
    }
    const controller = new AbortController();
    state.aiAbortController = controller;

    state.reportMarkdown = "";
    $("startAiBtn").disabled = true;
    $("stopAiBtn").classList.remove("hidden");
    $("copyReportBtn").disabled = true;
    $("downloadMdBtn").disabled = true;
    $("aiProgressWrap").classList.remove("hidden");
    $("aiProgressBar").style.width = "4%";
    $("aiProgressMeta").textContent = "0%";
    $("aiProgressLabel").textContent = t("analyzingDirect");
    $("chunkStreamLog").textContent = "";
    $("aiReportContainer").innerHTML = `<div class="empty-state">...</div>`;

    let totalChunks = 1;
    let renderScheduled = false;
    const scheduleRender = () => {
      if (renderScheduled) return;
      renderScheduled = true;
      requestAnimationFrame(() => {
        renderScheduled = false;
        $("aiReportContainer").innerHTML = renderMarkdownSafe(state.reportMarkdown);
      });
    };

    try {
      const resp = await fetch("/api/log/ai-analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          log_id: state.logId,
          model,
          ollama_url: $("ollamaUrl").value.trim(),
          preset: $("presetSelect").value,
          strategy: $("strategySelect").value,
          custom_prompt: $("customPromptInput").value.trim(),
          lang: $("reportLangSelect").value,
          chunk_chars: parseInt($("chunkCharsInput").value, 10) || 16000,
          num_ctx: parseInt($("numCtxInput").value, 10) || 8192,
          parallel_workers: parseInt($("parallelWorkersInput").value, 10) || 1,
          think: $("fastModeToggle") ? !$("fastModeToggle").checked : false,
          use_gpu: $("useGpuToggle") ? $("useGpuToggle").checked : true,
        }),
      });

      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        throw new Error(errData.error || `HTTP ${resp.status}`);
      }

      await readSseStream(resp, (event, data) => {
        if (event === "init") {
          totalChunks = data.total_chunks || 1;
          $("chunkStreamDetails").open = totalChunks > 1;
          if (data.original_chars && data.analyzed_chars && data.analyzed_chars < data.original_chars) {
            $("chunkStreamLog").textContent = `Compacted ${formatBytes(data.original_chars)} → ${formatBytes(data.analyzed_chars)} (${totalChunks} slice${totalChunks > 1 ? "s" : ""}) preserving 100% of errors, warnings, stack traces & milestones.\n`;
          }
        } else if (event === "phase") {
          $("aiProgressLabel").textContent = data.phase === "reduce" ? t("synthesizing") : t("analyzingDirect");
          if (data.phase === "reduce") {
            $("aiProgressBar").style.width = "88%";
            $("aiProgressMeta").textContent = "88%";
          }
        } else if (event === "chunk_start") {
          $("aiProgressLabel").textContent = t("analyzingChunk", {
            i: data.index,
            total: data.total,
            s: data.start_line,
            e: data.end_line,
          });
        } else if (event === "chunk_token") {
          const logEl = $("chunkStreamLog");
          logEl.textContent += data.token;
          logEl.scrollTop = logEl.scrollHeight;
        } else if (event === "chunk_done") {
          const completed = data.completed || data.index;
          const pct = Math.max(8, Math.round((completed / totalChunks) * 85));
          $("aiProgressBar").style.width = `${pct}%`;
          $("aiProgressMeta").textContent = `${pct}%`;
          if (data.note_preview) {
            const logEl = $("chunkStreamLog");
            logEl.textContent += `\n=== Slice ${data.index}/${totalChunks} (L${data.start_line}-L${data.end_line}) ===\n${data.note_preview}\n`;
            logEl.scrollTop = logEl.scrollHeight;
          }
        } else if (event === "token") {
          state.reportMarkdown += data.token;
          scheduleRender();
        } else if (event === "done") {
          $("aiProgressBar").style.width = "100%";
          $("aiProgressMeta").textContent = "100%";
          const extras = [];
          if (data.tok_per_sec) extras.push(`${data.tok_per_sec} tok/s`);
          if (typeof data.gpu_percent === "number") extras.push(`${data.gpu_percent}% GPU`);
          const suffix = extras.length ? ` (${extras.join(" • ")})` : "";
          $("aiProgressLabel").textContent = t("doneIn", { sec: data.elapsed_sec }) + suffix;
          if (data.ps) updateGpuBadge(data.ps);
          $("aiReportContainer").innerHTML = renderMarkdownSafe(state.reportMarkdown);
          $("copyReportBtn").disabled = !state.reportMarkdown;
          $("downloadMdBtn").disabled = !state.reportMarkdown;
        } else if (event === "error") {
          throw new Error(data.error || "Unknown Ollama error");
        }
      });
    } catch (err) {
      if (err.name === "AbortError") {
        $("aiProgressLabel").textContent = t("stopped");
      } else {
        $("aiProgressLabel").textContent = `Error: ${err.message}`;
        if (!state.reportMarkdown) {
          $("aiReportContainer").innerHTML = `<div class="empty-state" style="color:#fca5a5;">${escapeHtml(err.message)}</div>`;
        }
      }
    } finally {
      state.aiAbortController = null;
      $("startAiBtn").disabled = false;
      $("stopAiBtn").classList.add("hidden");
    }
  }

  async function sendChatQuestion(question) {
    if (!state.logId || !question.trim()) return;
    const model = $("modelSelect").value;
    if (!model) {
      alert("Please select an Ollama model first.");
      return;
    }

    const box = $("chatMessages");
    if (box.querySelector(".empty-state")) {
      box.innerHTML = "";
    }

    const userBubble = document.createElement("div");
    userBubble.className = "chat-bubble chat-user";
    userBubble.textContent = question;
    box.appendChild(userBubble);

    const assistantBubble = document.createElement("div");
    assistantBubble.className = "chat-bubble chat-assistant";
    assistantBubble.innerHTML = `<span class="muted-text">...</span>`;
    box.appendChild(assistantBubble);
    box.scrollTop = box.scrollHeight;

    $("sendChatBtn").disabled = true;
    const controller = new AbortController();
    state.chatAbortController = controller;
    let answer = "";

    try {
      const resp = await fetch("/api/log/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          log_id: state.logId,
          model,
          ollama_url: $("ollamaUrl").value.trim(),
          question,
          history: state.chatHistory,
          lang: $("reportLangSelect").value,
          num_ctx: parseInt($("numCtxInput").value, 10) || 8192,
          think: $("fastModeToggle") ? !$("fastModeToggle").checked : false,
          use_gpu: $("useGpuToggle") ? $("useGpuToggle").checked : true,
          analysis_context: state.reportMarkdown,
        }),
      });

      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        throw new Error(errData.error || `HTTP ${resp.status}`);
      }

      await readSseStream(resp, (event, data) => {
        if (event === "token") {
          answer += data.token;
          assistantBubble.innerHTML = renderMarkdownSafe(answer);
          box.scrollTop = box.scrollHeight;
        } else if (event === "error") {
          throw new Error(data.error || "Chat error");
        }
      });

      state.chatHistory.push({ role: "user", content: question });
      state.chatHistory.push({ role: "assistant", content: answer });
      refreshGpuStatus();
    } catch (err) {
      assistantBubble.innerHTML = `<span style="color:#fca5a5;">${escapeHtml(err.message)}</span>`;
    } finally {
      state.chatAbortController = null;
      $("sendChatBtn").disabled = false;
    }
  }

  function wireEvents() {
    $("langToggleBtn").addEventListener("click", () => {
      applyLanguage(state.uiLang === "fa" ? "en" : "fa");
    });

    $("refreshOllamaBtn").addEventListener("click", refreshOllamaModels);
    $("modelSelect").addEventListener("change", inspectSelectedModel);
    $("chunkCharsInput").addEventListener("input", updateChunkHint);
    $("strategySelect").addEventListener("change", updateChunkHint);

    // Drag & Drop + File Picker
    const dropZone = $("dropZone");
    const fileInput = $("fileInput");

    $("chooseFileBtn").addEventListener("click", (e) => {
      e.stopPropagation();
      fileInput.click();
    });

    dropZone.addEventListener("click", (e) => {
      if (e.target.closest("button")) return;
      fileInput.click();
    });

    dropZone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropZone.classList.add("dragover");
    });
    dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragover"));
    dropZone.addEventListener("drop", async (e) => {
      e.preventDefault();
      dropZone.classList.remove("dragover");
      const file = e.dataTransfer?.files?.[0];
      if (file) {
        await uploadLogPayload(file.name, file).catch((err) => alert(err.message));
      }
    });

    fileInput.addEventListener("change", async () => {
      const file = fileInput.files?.[0];
      if (file) {
        await uploadLogPayload(file.name, file).catch((err) => alert(err.message));
        fileInput.value = "";
      }
    });

    $("togglePasteBtn").addEventListener("click", (e) => {
      e.stopPropagation();
      $("pastePanel").classList.toggle("hidden");
    });

    $("analyzePastedBtn").addEventListener("click", async () => {
      const text = $("pasteTextarea").value;
      const filename = $("pasteFilename").value.trim() || "pasted.log";
      if (!text.trim()) return;
      await uploadLogPayload(filename, text).catch((err) => alert(err.message));
      $("pastePanel").classList.add("hidden");
    });

    $("loadSampleBtn").addEventListener("click", async (e) => {
      e.stopPropagation();
      const resp = await fetch("/api/log/sample");
      const data = await resp.json();
      await uploadLogPayload(data.filename, data.content).catch((err) => alert(err.message));
    });

    // Tabs
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    // Preset toggle
    $("presetSelect").addEventListener("change", () => {
      $("customPromptWrap").classList.toggle("hidden", $("presetSelect").value !== "custom");
    });

    // AI actions
    $("startAiBtn").addEventListener("click", startAiAnalysis);
    $("stopAiBtn").addEventListener("click", () => {
      if (state.aiAbortController) state.aiAbortController.abort();
    });

    $("copyReportBtn").addEventListener("click", async () => {
      if (!state.reportMarkdown) return;
      await navigator.clipboard.writeText(state.reportMarkdown);
      const old = $("copyReportBtn").textContent;
      $("copyReportBtn").textContent = t("copied");
      setTimeout(() => { $("copyReportBtn").textContent = old; }, 1600);
    });

    $("downloadMdBtn").addEventListener("click", () => {
      if (!state.reportMarkdown) return;
      const blob = new Blob([state.reportMarkdown], { type: "text/markdown;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      const base = (state.summary?.filename || "log").replace(/\.[^.]+$/, "");
      a.href = url;
      a.download = `${base}-analysis.md`;
      a.click();
      URL.revokeObjectURL(url);
    });

    // Delegate click on L123 links inside AI report and chat
    document.addEventListener("click", (e) => {
      const refBtn = e.target.closest(".line-ref-link");
      if (refBtn && refBtn.dataset.line) {
        jumpToLine(refBtn.dataset.line);
      }
    });

    // Explorer controls
    $("searchLogBtn").addEventListener("click", () => {
      state.explorerOffset = 0;
      state.highlightLine = null;
      loadExplorerLines();
    });
    $("levelFilter").addEventListener("change", () => {
      state.explorerOffset = 0;
      state.highlightLine = null;
      loadExplorerLines();
    });
    $("logSearchInput").addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        state.explorerOffset = 0;
        state.highlightLine = null;
        loadExplorerLines();
      }
    });
    $("prevPageBtn").addEventListener("click", () => {
      state.explorerOffset = Math.max(0, state.explorerOffset - state.explorerLimit);
      loadExplorerLines();
    });
    $("nextPageBtn").addEventListener("click", () => {
      if (state.explorerOffset + state.explorerLimit < state.explorerTotal) {
        state.explorerOffset += state.explorerLimit;
        loadExplorerLines();
      }
    });
    $("jumpLineBtn").addEventListener("click", () => {
      const val = $("jumpLineInput").value;
      if (val) jumpToLine(val);
    });

    // Chat
    $("chatForm").addEventListener("submit", (e) => {
      e.preventDefault();
      const input = $("chatInput");
      const q = input.value.trim();
      if (!q) return;
      input.value = "";
      sendChatQuestion(q);
    });

    $("chatSuggestions").addEventListener("click", (e) => {
      const chip = e.target.closest(".chip");
      if (chip && chip.dataset.q) {
        sendChatQuestion(chip.dataset.q);
      }
    });
  }

  async function init() {
    applyLanguage("fa");
    wireEvents();
    try {
      const resp = await fetch("/api/health");
      const health = await resp.json();
      if (health.default_ollama_url) {
        $("ollamaUrl").value = health.default_ollama_url;
      }
    } catch {
      // ignore
    }
    await refreshOllamaModels();
  }

  init();
})();
