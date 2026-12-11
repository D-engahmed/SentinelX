/* SentinelX analyst workbench — no third-party runtime dependencies. */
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

  function scrollBehavior() {
    return prefersReducedMotion() ? "auto" : "smooth";
  }

  /* ------------------------------------------------------------------ tabs */
  function initTabs() {
    var tabs = $all(".run-tab[data-tab], .tab[data-tab]");
    if (!tabs.length) return;

    function panelFor(name) {
      return document.getElementById("panel-" + name);
    }

    function activate(name, options) {
      var selected = null;
      tabs.forEach(function (tab) {
        var active = tab.getAttribute("data-tab") === name;
        tab.classList.toggle("is-active", active);
        tab.classList.toggle("active", active);
        tab.setAttribute("aria-selected", active ? "true" : "false");
        tab.tabIndex = active ? 0 : -1;
        var panel = panelFor(tab.getAttribute("data-tab"));
        if (panel) {
          panel.hidden = !active;
          panel.classList.toggle("is-active", active);
          panel.classList.toggle("active", active);
        }
        if (active) selected = tab;
      });
      if (!selected) return;
      var tabScroller = selected.closest(".run-tabs") || selected.parentElement;
      if (tabScroller && tabScroller.scrollWidth > tabScroller.clientWidth) {
        var tabRect = selected.getBoundingClientRect();
        var scrollerRect = tabScroller.getBoundingClientRect();
        var targetLeft = tabScroller.scrollLeft + tabRect.left - scrollerRect.left - (scrollerRect.width - tabRect.width) / 2;
        tabScroller.scrollTo({ left: Math.max(0, targetLeft), behavior: scrollBehavior() });
      }
      try { initTableScroll(); } catch (err) { /* tables still scroll with a pointer */ }
      if (!options || options.updateHash !== false) {
        try {
          history.replaceState(null, "", "#" + name);
        } catch (err) {
          /* history may be unavailable in embedded browsers */
        }
      }
      if (options && options.scroll) {
        var wrap = $(".run-tabs-wrap");
        if (wrap) {
          wrap.scrollIntoView({ behavior: scrollBehavior(), block: "start" });
        }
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
        var target = link.getAttribute("data-open-tab");
        if (!panelFor(target)) return;
        event.preventDefault();
        activate(target, { scroll: true });
      });
    });

    window.addEventListener("hashchange", function () {
      var name = (window.location.hash || "").replace(/^#/, "");
      if (name && panelFor(name)) activate(name, { updateHash: false });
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
    var form = document.getElementById("analyze-form");
    var input = document.getElementById("file-input");
    var dropzone = document.getElementById("dropzone");
    var hint = document.getElementById("file-hint");
    var selection = document.getElementById("file-selection");
    var note = document.getElementById("upload-note");
    var button = document.getElementById("analyze-button");
    var processing = document.getElementById("processing-bar");
    if (!form || !input || !dropzone || !hint) return;

    var defaultHint = hint.textContent;
    var defaultNote = note ? note.textContent : "";
    var maxMb = number(form.getAttribute("data-max-mb"), 0);

    function humanSize(bytes) {
      if (!Number.isFinite(bytes) || bytes <= 0) return "empty file";
      if (bytes >= 1048576) return (bytes / 1048576).toFixed(1) + " MB";
      if (bytes >= 1024) return Math.round(bytes / 1024) + " KB";
      return bytes + " B";
    }

    function clearError() {
      dropzone.classList.remove("is-invalid");
      hint.textContent = defaultHint;
    }

    function setError(message) {
      dropzone.classList.add("is-invalid");
      hint.textContent = message;
      if (selection) selection.hidden = true;
    }

    function showFile() {
      var file = input.files && input.files[0];
      if (!file) {
        dropzone.classList.remove("has-file");
        if (selection) selection.hidden = true;
        clearError();
        if (note) note.textContent = defaultNote;
        return;
      }
      dropzone.classList.add("has-file");
      clearError();
      if (selection) {
        selection.textContent = file.name + " · " + humanSize(file.size);
        selection.hidden = false;
      }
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
        try {
          var transfer = new DataTransfer();
          Array.prototype.forEach.call(files, function (file) {
            transfer.items.add(file);
          });
          input.files = transfer.files;
        } catch (inner) {
          /* The file picker remains usable if the browser blocks programmatic files. */
        }
      }
      showFile();
    });

    form.addEventListener("submit", function (event) {
      var file = input.files && input.files[0];
      if (!file) {
        event.preventDefault();
        setError("Choose a CSV file before running the analysis.");
        return;
      }
      var extension = (file.name.split(".").pop() || "").toLowerCase();
      if (["csv", "txt"].indexOf(extension) === -1) {
        event.preventDefault();
        setError("Only .csv (or .txt) files are accepted. Export the flow table as CSV.");
        return;
      }
      if (maxMb > 0 && file.size > maxMb * 1048576) {
        event.preventDefault();
        setError("The file is " + humanSize(file.size) + "; the limit is " + maxMb + " MB.");
        return;
      }
      clearError();
      if (button) {
        button.classList.add("is-loading");
        button.disabled = true;
      }
      if (processing) processing.hidden = false;
      if (note) note.textContent = "Validating, scoring, and writing artifacts. Keep this tab open.";
    });

    window.addEventListener("pageshow", function () {
      if (button) {
        button.classList.remove("is-loading");
        button.disabled = false;
      }
      if (processing) processing.hidden = true;
      showFile();
    });
  }

  /* ----------------------------------------------------------------- charts */
  function setupCanvas(canvas) {
    var rect = canvas.getBoundingClientRect();
    var width = Math.max(300, Math.round(rect.width || 720));
    var height = Math.max(180, Math.round(rect.height || 240));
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

      ctx.font = '10px "Cascadia Mono", Consolas, monospace';
      ctx.textBaseline = "middle";

      for (var line = 0; line <= 4; line += 1) {
        var y = pad.top + (plotH * line) / 4;
        ctx.strokeStyle = line === 4 ? "rgba(51, 65, 85, 0.9)" : "rgba(34, 45, 59, 0.72)";
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(pad.left, y + 0.5);
        ctx.lineTo(pad.left + plotW, y + 0.5);
        ctx.stroke();
        ctx.fillStyle = "rgba(147, 163, 184, 0.78)";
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
          ctx.fillStyle = "rgba(71, 91, 117, 0.9)";
          roundedBar(ctx, x, baseY - normalH, barWidth, normalH, 3);
        }
        if (alertH > 0) {
          ctx.fillStyle = "#e3b341";
          roundedBar(ctx, x, baseY - normalH - alertH, barWidth, alertH, 3);
        }
        if (kind === "priority" && total > 0) {
          ctx.fillStyle = "#52b8d8";
          roundedBar(ctx, x, baseY - normalH, barWidth, normalH, 3);
        }
      });

      ctx.fillStyle = "rgba(147, 163, 184, 0.82)";
      var labelStep = rows.length >= 10 ? 5 : Math.max(1, Math.ceil(rows.length / 4));
      rows.forEach(function (row, index) {
        if (index % labelStep !== 0 && index !== rows.length - 1) return;
        var x = pad.left + index * slot + slot / 2;
        var align = "center";
        if (index === 0) {
          x = pad.left;
          align = "left";
        } else if (index === rows.length - 1) {
          x = pad.left + plotW;
          align = "right";
        }
        ctx.textAlign = align;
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
    var wrap = table.closest(".table-wrap");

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
      if (count) count.textContent = shown.toLocaleString() + " of " + rows.length.toLocaleString() + " preview rows";
      if (empty) empty.hidden = shown !== 0;
      if (wrap) wrap.hidden = shown === 0;
    }

    [search, family, alertsOnly].forEach(function (control) {
      if (!control) return;
      control.addEventListener(control.tagName === "INPUT" && control.type === "search" ? "input" : "change", apply);
    });
    apply();
  }

  /* ------------------------------------------------------------- run filters */
  function initRunFilters() {
    var table = document.getElementById("runs-table");
    if (!table) return;
    var rows = $all("tbody tr", table);
    var search = document.getElementById("run-search");
    var grc = document.getElementById("grc-filter");
    var count = document.getElementById("runs-visible-count");
    var empty = document.getElementById("runs-filter-empty");
    var wrap = table.closest(".table-wrap");

    function apply() {
      var query = search ? search.value.trim().toLowerCase() : "";
      var state = grc ? grc.value : "";
      var shown = 0;
      rows.forEach(function (row) {
        var haystack = (row.getAttribute("data-search") || "").toLowerCase();
        var rowGrc = row.getAttribute("data-grc") || "";
        var match = (!query || haystack.indexOf(query) !== -1) && (!state || rowGrc === state);
        row.hidden = !match;
        if (match) shown += 1;
      });
      if (count) count.textContent = shown.toLocaleString() + " of " + rows.length.toLocaleString() + " run(s)";
      if (empty) empty.hidden = shown !== 0;
      if (wrap) wrap.hidden = shown === 0;
    }

    if (search) search.addEventListener("input", apply);
    if (grc) grc.addEventListener("change", apply);
    apply();
  }

  /* ----------------------------------------------------------- GRC register */
  function initGrcRegister() {
    var table = document.getElementById("grc-register");
    if (!table) return;
    var rows = $all("tbody tr", table);
    var level = document.getElementById("grc-level-filter");
    var count = document.getElementById("grc-register-count");
    var empty = document.getElementById("grc-register-empty");
    var clear = document.getElementById("grc-clear-filter");
    var cells = $all(".matrix-cell.is-occupied");
    var wrap = table.closest(".table-wrap");
    var selectedCell = "";

    function filter() {
      var selectedLevel = level ? level.value : "";
      var shown = 0;
      rows.forEach(function (row) {
        var match = (!selectedLevel || row.getAttribute("data-level") === selectedLevel) &&
          (!selectedCell || row.getAttribute("data-cell") === selectedCell);
        row.hidden = !match;
        if (match) shown += 1;
      });
      if (count) count.textContent = shown.toLocaleString() + " of " + rows.length.toLocaleString() + " item(s)";
      if (empty) empty.hidden = shown !== 0;
      if (wrap) wrap.hidden = shown === 0;
      if (clear) clear.hidden = !selectedCell;
    }

    function selectCell(cell) {
      var next = cell.getAttribute("data-cell");
      if (selectedCell === next) {
        selectedCell = "";
        cells.forEach(function (node) {
          node.classList.remove("is-selected");
          node.removeAttribute("aria-pressed");
        });
      } else {
        selectedCell = next;
        cells.forEach(function (node) {
          var on = node === cell;
          node.classList.toggle("is-selected", on);
          node.setAttribute("aria-pressed", on ? "true" : "false");
        });
        if (level) level.value = cell.getAttribute("data-level") || "";
      }
      filter();
    }

    cells.forEach(function (cell) {
      cell.addEventListener("click", function () {
        selectCell(cell);
      });
    });

    if (level) {
      level.addEventListener("change", function () {
        selectedCell = "";
        cells.forEach(function (node) {
          node.classList.remove("is-selected");
          node.removeAttribute("aria-pressed");
        });
        filter();
      });
    }

    if (clear) {
      clear.addEventListener("click", function () {
        selectedCell = "";
        if (level) level.value = "";
        cells.forEach(function (node) {
          node.classList.remove("is-selected");
          node.removeAttribute("aria-pressed");
        });
        filter();
        if (level) level.focus();
      });
    }

    filter();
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
      panel.appendChild(element("div", "inline-empty", reason));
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
      strong.className = "mono";
      strong.textContent = pair[1];
      span.appendChild(strong);
      meta.appendChild(span);
    });
    panel.appendChild(meta);

    var contributions = Array.isArray(explanation.top_contributions) ? explanation.top_contributions : [];
    if (!contributions.length) {
      panel.appendChild(element("div", "inline-empty", "SHAP returned no feature contributions."));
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
        "contrib-value mono " + (contribution >= 0 ? "positive" : "negative"),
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
    var toggle = document.getElementById("nav-toggle");
    var drawer = document.getElementById("main-drawer");
    var backdrop = document.getElementById("drawer-backdrop");
    var closeButton = $("[data-drawer-close]");
    if (!toggle || !drawer) return;

    var isOpen = false;
    var previousFocus = null;
    var mobile = window.matchMedia("(max-width: 900px)");

    function focusable() {
      return $all('a[href], button:not([disabled]), input, select, textarea, [tabindex]:not([tabindex="-1"])', drawer).filter(function (node) {
        if (node === document.activeElement) return true;
        if (node.offsetParent === null) return false;
        var style = window.getComputedStyle(node);
        return style.visibility !== "hidden" && style.display !== "none";
      });
    }

    function open() {
      isOpen = true;
      document.body.classList.add("nav-open");
      toggle.setAttribute("aria-expanded", "true");
      previousFocus = document.activeElement;
      window.requestAnimationFrame(function () {
        var first = focusable()[0];
        if (first) first.focus();
      });
    }

    function close(restoreFocus) {
      isOpen = false;
      document.body.classList.remove("nav-open");
      toggle.setAttribute("aria-expanded", "false");
      if (restoreFocus !== false && previousFocus) previousFocus.focus();
    }

    toggle.addEventListener("click", function () {
      isOpen ? close() : open();
    });

    if (backdrop) backdrop.addEventListener("click", function () { close(); });
    if (closeButton) closeButton.addEventListener("click", function () { close(); });

    $all("a", drawer).forEach(function (link) {
      link.addEventListener("click", function () {
        if (mobile.matches) close(false);
      });
    });

    document.addEventListener("keydown", function (event) {
      if (!isOpen) return;
      if (event.key === "Escape") {
        event.preventDefault();
        close();
        return;
      }
      if (event.key !== "Tab") return;
      var nodes = focusable();
      if (!nodes.length) return;
      var first = nodes[0];
      var last = nodes[nodes.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    });

    function onViewportChange() {
      if (!mobile.matches && isOpen) close(false);
    }
    if (typeof mobile.addEventListener === "function") {
      mobile.addEventListener("change", onViewportChange);
    } else if (typeof mobile.addListener === "function") {
      mobile.addListener(onViewportChange);
    }
  }

  /* --------------------------------------------------------- scrollable tables */
  function initTableScroll() {
    $all(".table-wrap").forEach(function (wrap) {
      if (wrap.scrollWidth <= wrap.clientWidth + 1) return;
      wrap.classList.add("is-scrollable");
      wrap.tabIndex = 0;
      wrap.setAttribute("role", "region");
      wrap.setAttribute("aria-label", "Scrollable table. Use the arrow keys to pan.");
    });
  }

  /* ------------------------------------------------------------------- boot */
  document.addEventListener("DOMContentLoaded", function () {
    try { initTabs(); } catch (err) { /* tabs are an enhancement */ }
    try { initDropzone(); } catch (err) { /* the form still submits without it */ }
    try { initCharts(); } catch (err) { /* charts are an enhancement */ }
    try { initFlowFilters(); } catch (err) { /* the table remains visible */ }
    try { initRunFilters(); } catch (err) { /* the table remains visible */ }
    try { initGrcRegister(); } catch (err) { /* the register remains visible */ }
    try { initExplanations(); } catch (err) { /* explanations remain in the report */ }
    try { initTableScroll(); } catch (err) { /* tables still scroll with a pointer */ }
    try { initDrawer(); } catch (err) { /* the drawer toggle is an enhancement */ }
  });
})();
