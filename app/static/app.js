/* SentinelX analyst console — no third-party runtime dependencies. */
(function () {
  "use strict";

  function $(selector, root) {
    return (root || document).querySelector(selector);
  }

  function $all(selector, root) {
    return Array.prototype.slice.call((root || document).querySelectorAll(selector));
  }

  function readJSON(id, fallback) {
    var node = document.getElementById(id);
    if (!node) return fallback;
    try {
      return JSON.parse(node.textContent || "");
    } catch (err) {
      return fallback;
    }
  }

  function number(value, fallback) {
    var parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : fallback;
  }

  function formatCount(value) {
    var n = number(value, 0);
    if (n >= 1000000) return (n / 1000000).toFixed(n >= 10000000 ? 0 : 1) + "M";
    if (n >= 1000) return (n / 1000).toFixed(n >= 10000 ? 0 : 1) + "k";
    return String(Math.round(n));
  }

  function formatValue(value) {
    if (value === null || value === undefined) return "—";
    var n = Number(value);
    if (!Number.isFinite(n)) return "—";
    if (Math.abs(n) >= 1000) return n.toLocaleString(undefined, { maximumFractionDigits: 2 });
    return String(Math.round(n * 1000) / 1000);
  }

  function prefersReducedMotion() {
    return window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  }

  /* ------------------------------------------------------------------ tabs */
  function initTabs() {
    var tabs = $all(".tab[data-tab]");
    if (!tabs.length) return;

    function panelFor(name) {
      return document.getElementById("panel-" + name);
    }

    function activate(name, options) {
      var selected = null;
      tabs.forEach(function (tab) {
        var active = tab.getAttribute("data-tab") === name;
        tab.classList.toggle("active", active);
        tab.setAttribute("aria-selected", active ? "true" : "false");
        tab.tabIndex = active ? 0 : -1;
        var panel = panelFor(tab.getAttribute("data-tab"));
        if (panel) panel.classList.toggle("active", active);
        if (active) selected = tab;
      });
      if (!selected) return;
      if (options && options.updateHash !== false) {
        history.replaceState(null, "", "#" + name);
      }
      if (options && options.scroll) {
        selected.scrollIntoView({ behavior: prefersReducedMotion() ? "auto" : "smooth", block: "start" });
      }
    }

    tabs.forEach(function (tab, index) {
      tab.addEventListener("click", function () {
        activate(tab.getAttribute("data-tab"), { scroll: false });
      });
      tab.addEventListener("keydown", function (event) {
        var next = null;
        if (event.key === "ArrowRight") next = tabs[(index + 1) % tabs.length];
        if (event.key === "ArrowLeft") next = tabs[(index - 1 + tabs.length) % tabs.length];
        if (event.key === "Home") next = tabs[0];
        if (event.key === "End") next = tabs[tabs.length - 1];
        if (next) {
          event.preventDefault();
          activate(next.getAttribute("data-tab"), { scroll: false });
          next.focus();
        }
      });
    });

    $all("[data-open-tab]").forEach(function (link) {
      link.addEventListener("click", function (event) {
        event.preventDefault();
        activate(link.getAttribute("data-open-tab"), { scroll: true });
      });
    });

    var initial = (window.location.hash || "").replace(/^#/, "");
    if (initial && panelFor(initial)) {
      activate(initial, { updateHash: false });
    } else {
      activate(tabs[0].getAttribute("data-tab"), { updateHash: false });
    }
  }

  /* -------------------------------------------------------------- dropzone */
  function initDropzone() {
    var form = document.getElementById("upload-form");
    var input = document.getElementById("file-input");
    var dropzone = document.getElementById("dropzone");
    var hint = document.getElementById("file-hint");
    var note = document.getElementById("upload-note");
    var button = form ? form.querySelector('button[type="submit"]') : null;
    if (!form || !input || !dropzone || !hint) return;

    var defaultHint = hint.textContent;
    var maxMb = number(form.getAttribute("data-max-mb"), 0);

    function humanSize(bytes) {
      if (!Number.isFinite(bytes) || bytes <= 0) return "empty file";
      if (bytes >= 1048576) return (bytes / 1048576).toFixed(1) + " MB";
      if (bytes >= 1024) return Math.round(bytes / 1024) + " KB";
      return bytes + " B";
    }

    function showFile() {
      var file = input.files && input.files[0];
      if (!file) {
        dropzone.classList.remove("has-file");
        hint.textContent = defaultHint;
        if (note) note.textContent = "A 1,500-row demo is included for a first run.";
        return;
      }
      dropzone.classList.add("has-file");
      hint.textContent = file.name + " · " + humanSize(file.size);
      if (note) note.textContent = "Ready to analyze " + file.name + ".";
    }

    input.addEventListener("change", showFile);

    ["dragenter", "dragover"].forEach(function (name) {
      dropzone.addEventListener(name, function (event) {
        event.preventDefault();
        event.stopPropagation();
        dropzone.classList.add("is-dragover");
      });
    });
    ["dragleave", "dragend"].forEach(function (name) {
      dropzone.addEventListener(name, function (event) {
        event.preventDefault();
        event.stopPropagation();
        dropzone.classList.remove("is-dragover");
      });
    });
    dropzone.addEventListener("drop", function (event) {
      event.preventDefault();
      event.stopPropagation();
      dropzone.classList.remove("is-dragover");
      var files = event.dataTransfer && event.dataTransfer.files;
      if (!files || !files.length) return;
      try {
        input.files = files;
      } catch (err) {
        /* Some browsers do not allow assigning FileList; the file picker remains usable. */
      }
      showFile();
    });

    if (button && !button.dataset.originalLabel) {
      button.dataset.originalLabel = button.innerHTML;
    }

    form.addEventListener("submit", function (event) {
      var file = input.files && input.files[0];
      if (!file) {
        event.preventDefault();
        hint.textContent = "Choose a CSV file before running the analysis.";
        return;
      }
      var extension = (file.name.split(".").pop() || "").toLowerCase();
      if (["csv", "txt"].indexOf(extension) === -1) {
        event.preventDefault();
        hint.textContent = "Only .csv (or .txt) files are accepted. Export the flow table as CSV.";
        return;
      }
      if (maxMb > 0 && file.size > maxMb * 1048576) {
        event.preventDefault();
        hint.textContent = "The file is " + humanSize(file.size) + "; the limit is " + maxMb + " MB.";
        return;
      }
      if (button) {
        button.classList.add("is-loading");
        button.disabled = true;
        button.textContent = "Analyzing…";
      }
      if (note) note.textContent = "Validating, scoring, and writing artifacts. Keep this tab open.";
    });

    window.addEventListener("pageshow", function () {
      if (!button) return;
      button.classList.remove("is-loading");
      button.disabled = false;
      if (button.dataset.originalLabel) button.innerHTML = button.dataset.originalLabel;
      showFile();
    });
  }

  /* ----------------------------------------------------------------- charts */
  function setupCanvas(canvas) {
    var rect = canvas.getBoundingClientRect();
    var width = Math.max(300, Math.round(rect.width || 720));
    var height = Math.max(200, Math.round(rect.height || 260));
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    var targetW = Math.round(width * dpr);
    var targetH = Math.round(height * dpr);
    if (canvas.width !== targetW || canvas.height !== targetH) {
      canvas.width = targetW;
      canvas.height = targetH;
    }
    var ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);
    return { ctx: ctx, width: width, height: height };
  }

  function roundedBar(ctx, x, y, width, height, radius) {
    if (height <= 0) return;
    var r = Math.min(radius, width / 2, height);
    ctx.beginPath();
    if (typeof ctx.roundRect === "function") {
      ctx.roundRect(x, y, width, height, [r, r, 0, 0]);
    } else {
      ctx.moveTo(x, y + height);
      ctx.lineTo(x, y + r);
      ctx.quadraticCurveTo(x, y, x + r, y);
      ctx.lineTo(x + width - r, y);
      ctx.quadraticCurveTo(x + width, y, x + width, y + r);
      ctx.lineTo(x + width, y + height);
      ctx.closePath();
    }
    ctx.fill();
  }

  function niceCeil(value) {
    if (!Number.isFinite(value) || value <= 0) return 1;
    var exponent = Math.pow(10, Math.floor(Math.log10(value)));
    var fraction = value / exponent;
    var nice = fraction <= 1 ? 1 : fraction <= 2 ? 2 : fraction <= 5 ? 5 : 10;
    return nice * exponent;
  }

  function attachChart(canvas, kind, rows) {
    if (!canvas || !rows || !rows.length) return;
    var box = canvas.parentElement;
    var tooltip = box.querySelector(".chart-tooltip");
    if (!tooltip) {
      tooltip = document.createElement("div");
      tooltip.className = "chart-tooltip";
      tooltip.hidden = true;
      box.appendChild(tooltip);
    }

    var geometry = null;

    function draw() {
      var sized = setupCanvas(canvas);
      var ctx = sized.ctx;
      var w = sized.width;
      var h = sized.height;
      var pad = { top: 16, right: 14, bottom: 28, left: 40 };
      var plotW = Math.max(10, w - pad.left - pad.right);
      var plotH = Math.max(10, h - pad.top - pad.bottom);
      var values = rows.map(function (row) {
        return kind === "score" ? number(row.total, 0) : number(row.count, 0);
      });
      var maxValue = niceCeil(Math.max.apply(null, values.concat([1])) * 1.08);
      var slot = plotW / rows.length;
      var barWidth = Math.max(4, Math.min(34, slot * 0.64));

      ctx.font = '11px ui-monospace, SFMono-Regular, Consolas, monospace';
      ctx.textBaseline = "middle";

      // Horizontal grid and y labels.
      for (var line = 0; line <= 4; line += 1) {
        var y = pad.top + (plotH * line) / 4;
        ctx.strokeStyle = line === 4 ? "rgba(42, 61, 89, 0.95)" : "rgba(29, 44, 67, 0.72)";
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(pad.left, y + 0.5);
        ctx.lineTo(pad.left + plotW, y + 0.5);
        ctx.stroke();
        ctx.fillStyle = "rgba(139, 157, 183, 0.78)";
        ctx.textAlign = "right";
        ctx.fillText(formatCount((maxValue * (4 - line)) / 4), pad.left - 7, y);
      }

      rows.forEach(function (row, index) {
        var x = pad.left + index * slot + (slot - barWidth) / 2;
        var total = number(kind === "score" ? row.total : row.count, 0);
        var highlighted = kind === "score" ? number(row.alerts, 0) : 0;
        var normal = Math.max(0, total - highlighted);
        var normalH = (normal / maxValue) * plotH;
        var alertH = (highlighted / maxValue) * plotH;
        var baseY = pad.top + plotH;

        if (normal > 0) {
          ctx.fillStyle = "rgba(59, 83, 117, 0.9)";
          roundedBar(ctx, x, baseY - normalH, barWidth, normalH, 3);
        }
        if (alertH > 0) {
          var gradient = ctx.createLinearGradient(0, baseY - normalH - alertH, 0, baseY - normalH);
          gradient.addColorStop(0, "#fbbf24");
          gradient.addColorStop(1, "#fb923c");
          ctx.fillStyle = gradient;
          roundedBar(ctx, x, baseY - normalH - alertH, barWidth, alertH, 3);
        }
        if (kind === "priority" && total > 0) {
          var priorityGradient = ctx.createLinearGradient(0, baseY - normalH, 0, baseY);
          priorityGradient.addColorStop(0, "#22d3ee");
          priorityGradient.addColorStop(0.55, "#818cf8");
          priorityGradient.addColorStop(1, "#fb7185");
          ctx.fillStyle = priorityGradient;
          roundedBar(ctx, x, baseY - normalH, barWidth, normalH, 3);
        }
      });

      // X labels: spaced categories keep both histograms readable.
      ctx.fillStyle = "rgba(139, 157, 183, 0.82)";
      ctx.textAlign = "center";
      var labelStep = rows.length >= 10 ? 5 : Math.max(1, Math.ceil(rows.length / 4));
      rows.forEach(function (row, index) {
        if (index % labelStep !== 0 && index !== rows.length - 1) return;
        var x = pad.left + index * slot + slot / 2;
        ctx.fillText(String(row.bin || ""), x, pad.top + plotH + 15);
      });

      geometry = { pad: pad, plotW: plotW, plotH: plotH, slot: slot, rows: rows, kind: kind };
    }

    function showTooltip(event) {
      if (!geometry) return;
      var rect = canvas.getBoundingClientRect();
      var x = event.clientX - rect.left;
      var index = Math.floor((x - geometry.pad.left) / geometry.slot);
      if (index < 0 || index >= geometry.rows.length) {
        tooltip.hidden = true;
        return;
      }
      var row = geometry.rows[index];
      if (geometry.kind === "score") {
        tooltip.textContent = row.bin + " — " + formatCount(row.total) + " flows, " + formatCount(row.alerts) + " alerts";
      } else {
        tooltip.textContent = row.bin + " — " + formatCount(row.count) + " incidents";
      }
      var left = Math.max(10, Math.min(rect.width - 10, geometry.pad.left + index * geometry.slot + geometry.slot / 2));
      tooltip.style.left = left + "px";
      tooltip.style.top = event.clientY - rect.top + "px";
      tooltip.hidden = false;
    }

    canvas.addEventListener("mousemove", showTooltip);
    canvas.addEventListener("mouseleave", function () {
      tooltip.hidden = true;
    });
    canvas.addEventListener("focus", draw);

    draw();
    if (typeof ResizeObserver === "function") {
      var observer = new ResizeObserver(function () {
        tooltip.hidden = true;
        draw();
      });
      observer.observe(canvas.parentElement);
    } else {
      window.addEventListener("resize", draw);
    }
  }

  function initCharts() {
    var data = readJSON("result-data", null);
    if (!data) return;
    attachChart(document.getElementById("score-chart"), "score", data.score_hist || []);
    attachChart(document.getElementById("priority-chart"), "priority", data.priority_hist || []);
  }

  /* ----------------------------------------------------------- flow filters */
  function initFlowFilters() {
    var table = document.getElementById("flow-table");
    if (!table) return;
    var rows = $all("tbody tr", table);
    var search = document.getElementById("flow-search");
    var family = document.getElementById("flow-family");
    var alertsOnly = document.getElementById("flow-alerts-only");
    var count = document.getElementById("flow-count");
    var empty = document.getElementById("flow-empty");

    function apply() {
      var query = search ? search.value.trim().toLowerCase() : "";
      var selectedFamily = family ? family.value.toLowerCase() : "";
      var onlyAlerts = alertsOnly ? alertsOnly.checked : false;
      var shown = 0;
      rows.forEach(function (row) {
        var source = (row.getAttribute("data-src") || "").toLowerCase();
        var rowFamily = (row.getAttribute("data-family") || "").toLowerCase();
        var isAlert = row.getAttribute("data-alert") === "1";
        var match = (!query || source.indexOf(query) !== -1) &&
          (!selectedFamily || rowFamily === selectedFamily) &&
          (!onlyAlerts || isAlert);
        row.hidden = !match;
        if (match) shown += 1;
      });
      if (count) {
        count.textContent = shown.toLocaleString() + " of " + rows.length.toLocaleString() + " preview rows";
      }
      if (empty) empty.hidden = shown !== 0;
    }

    [search, family, alertsOnly].forEach(function (control) {
      if (!control) return;
      control.addEventListener(control.tagName === "INPUT" && control.type === "search" ? "input" : "change", apply);
    });
    apply();
  }

  /* ------------------------------------------------------------- explanations */
  function element(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function renderExplanation(panel, explanation) {
    panel.textContent = "";
    if (!explanation || !explanation.available) {
      var reason = explanation && explanation.reason ? explanation.reason : "No local explanation was generated for this incident.";
      panel.appendChild(element("div", "empty", reason));
      return;
    }

    var meta = element("div", "explain-meta");
    var logOdds = explanation.output_space === "log_odds";
    [
      ["Model output (probability)", formatValue(explanation.model_output)],
      ["Base value" + (logOdds ? " (log-odds)" : ""), formatValue(explanation.base_value)],
      [
        "Additivity error (" + (logOdds ? "margin" : "probability") + ")",
        Number.isFinite(Number(explanation.additivity_error)) ? Number(explanation.additivity_error).toExponential(2) : "—"
      ]
    ].forEach(function (pair) {
      var span = document.createElement("span");
      span.appendChild(document.createTextNode(pair[0] + " "));
      var strong = document.createElement("strong");
      strong.textContent = pair[1];
      span.appendChild(strong);
      meta.appendChild(span);
    });
    panel.appendChild(meta);

    var contributions = Array.isArray(explanation.top_contributions) ? explanation.top_contributions : [];
    if (!contributions.length) {
      panel.appendChild(element("div", "empty", "SHAP returned no feature contributions."));
      return;
    }
    var maxAbs = number(explanation.max_abs_contribution, 0);
    if (!(maxAbs > 0)) {
      maxAbs = contributions.reduce(function (max, item) {
        return Math.max(max, Math.abs(number(item.contribution, 0)));
      }, 0) || 1;
    }

    var list = element("div", "contrib-list");
    contributions.forEach(function (item) {
      var contribution = number(item.contribution, 0);
      var row = element("div", "contrib-row");
      var feature = element("span", "contrib-feature", item.feature || "feature");
      feature.title = item.feature || "feature";
      var track = element("span", "contrib-track");
      var fill = element("span", "contrib-fill " + (contribution >= 0 ? "positive" : "negative"));
      fill.style.width = Math.min(100, (100 * Math.abs(contribution)) / maxAbs).toFixed(1) + "%";
      track.appendChild(fill);
      var value = element(
        "span",
        "contrib-value " + (contribution >= 0 ? "positive" : "negative"),
        (contribution >= 0 ? "+" : "") + contribution.toFixed(4)
      );
      var raw = element("span", "contrib-raw muted small", "value " + formatValue(item.raw_value));
      row.appendChild(feature);
      row.appendChild(track);
      row.appendChild(value);
      row.appendChild(raw);
      list.appendChild(row);
    });
    panel.appendChild(list);
    panel.appendChild(element("p", "small muted", explanation.note || "SHAP describes the model's arithmetic, not malicious intent."));
  }

  function initExplanations() {
    var select = document.getElementById("explanation-select");
    var panel = document.getElementById("explanation-panel");
    if (!select || !panel) return;
    var explanations = readJSON("explanation-data", {});
    function update() {
      renderExplanation(panel, explanations[select.value]);
    }
    select.addEventListener("change", update);
    update();
  }

  /* ---------------------------------------------------------- navigation drawer */
  function initDrawer() {
    var toggle = document.querySelector(".nav-toggle");
    var drawer = document.querySelector("#main-drawer");
    var backdrop = document.querySelector(".drawer-backdrop");
    var html = document.documentElement;
    if (!toggle || !drawer || !backdrop) return;

    var isOpen = false;
    var previousFocus = null;

    function open() {
      isOpen = true;
      toggle.setAttribute("aria-expanded", "true");
      drawer.setAttribute("aria-hidden", "false");
      drawer.setAttribute("aria-modal", "true");
      drawer.classList.add("open");
      backdrop.classList.add("open");
      html.classList.add("drawer-open");
      previousFocus = document.activeElement;
      var firstFocusable = drawer.querySelector("a, button, input, select, [tabindex]:not([tabindex='-1'])");
      if (firstFocusable) firstFocusable.focus();
    }

    function close() {
      isOpen = false;
      toggle.setAttribute("aria-expanded", "false");
      drawer.setAttribute("aria-hidden", "true");
      drawer.removeAttribute("aria-modal");
      drawer.classList.remove("open");
      backdrop.classList.remove("open");
      html.classList.remove("drawer-open");
      if (previousFocus) previousFocus.focus();
    }

    toggle.addEventListener("click", function () {
      isOpen ? close() : open();
    });

    backdrop.addEventListener("click", close);

    drawer.querySelectorAll("a").forEach(function (link) {
      link.addEventListener("click", close);
    });

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && isOpen) close();
    });
  }

  /* ------------------------------------------------------------------- boot */
  document.addEventListener("DOMContentLoaded", function () {
    try { initTabs(); } catch (err) { /* tabs are an enhancement */ }
    try { initDropzone(); } catch (err) { /* the form still submits without it */ }
    try { initCharts(); } catch (err) { /* charts are an enhancement */ }
    try { initFlowFilters(); } catch (err) { /* the table remains visible */ }
    try { initExplanations(); } catch (err) { /* explanations remain in the report */ }
    try { initDrawer(); } catch (err) { /* the drawer toggle is an enhancement */ }
  });
})();
