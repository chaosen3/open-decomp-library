/* Interactive Clean-Room A/B Compiler Playground (strict CSP: script-src 'self', zero inline styles). */
(function () {
  "use strict";
  var doc = document;
  var root = doc.getElementById("odl-pg-app");
  if (!root) return;

  var tcSel = doc.getElementById("pg-toolchain");
  var symIn = doc.getElementById("pg-symbol");
  var langSel = doc.getElementById("pg-lang");
  var flagsA = doc.getElementById("pg-flags-a");
  var flagsB = doc.getElementById("pg-flags-b");
  var srcA = doc.getElementById("pg-src-a");
  var srcB = doc.getElementById("pg-src-b");
  var sameChk = doc.getElementById("pg-same-src");
  var runBtn = doc.getElementById("pg-run");
  var statusEl = doc.getElementById("pg-status");
  var outBox = doc.getElementById("pg-output");
  var presetBar = doc.getElementById("pg-presets");

  // Matrix & Flag Bisector DOM refs
  var tabAb = doc.getElementById("pg-tab-ab");
  var tabMx = doc.getElementById("pg-tab-matrix");
  var tabBi = doc.getElementById("pg-tab-bisect");
  var abPanel = doc.getElementById("pg-ab-panel");
  var mxPanel = doc.getElementById("pg-matrix-panel");
  var biPanel = doc.getElementById("pg-bisect-panel");
  var mxPresetsBar = doc.getElementById("pg-mx-presets");
  var mxTitleIn = doc.getElementById("pg-mx-title");
  var mxSymIn = doc.getElementById("pg-mx-symbol");
  var mxLangSel = doc.getElementById("pg-mx-lang");
  var mxSrcIn = doc.getElementById("pg-mx-src");
  var mxCellsBox = doc.getElementById("pg-mx-cells");
  var mxAddBtn = doc.getElementById("pg-mx-add");
  var mxRunBtn = doc.getElementById("pg-mx-run");
  var mxStatusEl = doc.getElementById("pg-mx-status");
  var mxTargetIn = doc.getElementById("pg-mx-target");

  // Browser Zero-Leak Flag Bisector DOM refs
  var biTcSel = doc.getElementById("pg-bi-toolchain");
  var biSymIn = doc.getElementById("pg-bi-symbol");
  var biLangSel = doc.getElementById("pg-bi-lang");
  var biRoundsSel = doc.getElementById("pg-bi-rounds");
  var biBaseFlagsIn = doc.getElementById("pg-bi-base-flags");
  var biExtraIn = doc.getElementById("pg-bi-extra");
  var biSrcIn = doc.getElementById("pg-bi-src");
  var biTargetIn = doc.getElementById("pg-bi-target");
  var biRunBtn = doc.getElementById("pg-bi-run");
  var biStopBtn = doc.getElementById("pg-bi-stop");
  var biStatusEl = doc.getElementById("pg-bi-status");

  var presetsByTc = {};
  var orderedPresets = [];
  var onlineMap = {};
  var anyLiveWorkers = false;
  var mxPresetsById = {};
  var bisectProfiles = {};
  var bisectAbort = false;
  var currentMode = "ab";
  var currentJob = null;
  var currentMatrix = null;
  var mxCmpA = 0;
  var mxCmpB = 1;
  var pollTimer = null;
  var diffOnly = false;

  function setStatus(txt, tone) {
    if (!statusEl) return;
    statusEl.textContent = txt;
    statusEl.className = "mono small " + (tone || "muted");
  }

  function setMxStatus(txt, tone) {
    if (!mxStatusEl) return;
    mxStatusEl.textContent = txt;
    mxStatusEl.className = "mono small " + (tone || "muted");
  }

  function setBiStatus(txt, tone) {
    if (!biStatusEl) return;
    biStatusEl.textContent = txt;
    biStatusEl.className = "mono small " + (tone || "muted");
  }

  function setMode(mode) {
    currentMode = (mode === "matrix" || mode === "bisect") ? mode : "ab";
    if (tabAb) tabAb.setAttribute("aria-selected", String(currentMode === "ab"));
    if (tabMx) tabMx.setAttribute("aria-selected", String(currentMode === "matrix"));
    if (tabBi) tabBi.setAttribute("aria-selected", String(currentMode === "bisect"));
    if (abPanel) abPanel.hidden = currentMode !== "ab";
    if (mxPanel) mxPanel.hidden = currentMode !== "matrix";
    if (biPanel) biPanel.hidden = currentMode !== "bisect";
  }
  if (tabAb) tabAb.addEventListener("click", function () { setMode("ab"); });
  if (tabMx) tabMx.addEventListener("click", function () { setMode("matrix"); });
  if (tabBi) tabBi.addEventListener("click", function () { setMode("bisect"); });

  function syncSameSource() {
    if (!sameChk || !srcB) return;
    var same = sameChk.checked;
    srcB.disabled = same;
    if (same) srcB.placeholder = "Using Side A source (flags-only comparison)";
    else srcB.placeholder = "Leave blank to reuse Side A source, or enter Side B C/C++...";
  }
  if (sameChk) sameChk.addEventListener("change", syncSameSource);

  function enableTabKey(ta, onEnter) {
    if (!ta) return;
    ta.addEventListener("keydown", function (e) {
      if (e.key === "Tab") {
        e.preventDefault();
        var s = ta.selectionStart, end = ta.selectionEnd;
        ta.value = ta.value.substring(0, s) + "    " + ta.value.substring(end);
        ta.selectionStart = ta.selectionEnd = s + 4;
      } else if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
        e.preventDefault();
        (onEnter || triggerCompile)();
      }
    });
  }
  enableTabKey(srcA, triggerCompile);
  enableTabKey(srcB, triggerCompile);
  enableTabKey(mxSrcIn, function () { triggerMatrixRun(); });

  function applyPreset(tcId, announce) {
    var p = presetsByTc[tcId];
    if (!p) return;
    if (tcSel) tcSel.value = p.toolchain;
    if (symIn) symIn.value = p.symbol || "probe_fn";
    if (langSel) langSel.value = p.lang || "";
    if (flagsA) flagsA.value = p.flags || "";
    if (flagsB) flagsB.value = p.flags_b || p.flags || "";
    if (srcA) srcA.value = p.source_a || "";
    var hasB = Boolean(p.source_b && p.source_b.trim() && p.source_b !== p.source_a);
    if (sameChk) sameChk.checked = !hasB;
    if (srcB) srcB.value = hasB ? p.source_b : "";
    syncSameSource();
    if (presetBar) {
      presetBar.querySelectorAll("[data-pg-preset]").forEach(function (b) {
        b.setAttribute("aria-pressed", String(b.getAttribute("data-pg-preset") === p.toolchain));
      });
    }
    if (announce) setStatus("Loaded " + p.label + " preset — press Compile A vs B (Ctrl+Enter).", "muted");
  }

  function applyJobRequest(job) {
    if (!job || !job.probe) return;
    var pr = job.probe;
    if (tcSel && pr.toolchain) tcSel.value = pr.toolchain;
    if (symIn && pr.symbol) symIn.value = pr.symbol;
    if (langSel) langSel.value = pr.lang || "";
    if (flagsA) flagsA.value = pr.flags || "";
    if (flagsB) flagsB.value = pr.flags_b || pr.flags || "";
    if (srcA) srcA.value = pr.source_a || "";
    var hasB = Boolean(pr.source_b && pr.source_b.trim() && pr.source_b !== pr.source_a);
    if (sameChk) sameChk.checked = !hasB;
    if (srcB) srcB.value = hasB ? pr.source_b : "";
    syncSameSource();
  }

  function mk(tag, cls, text) {
    var el = doc.createElement(tag);
    if (cls) el.className = cls;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function renderDiffTable(diffObj) {
    var wrap = mk("div", "pg-diff-wrap");
    var tbl = mk("table", "pg-diff");
    var thead = mk("thead");
    var hr = mk("tr");
    hr.appendChild(mk("th", "pg-ln", "#"));
    hr.appendChild(mk("th", "", "Side A Assembly"));
    hr.appendChild(mk("th", "pg-ln", "#"));
    hr.appendChild(mk("th", "", "Side B Assembly"));
    thead.appendChild(hr);
    tbl.appendChild(thead);

    var tb = mk("tbody");
    var rows = (diffObj && diffObj.rows) || [];
    var shown = 0;
    rows.forEach(function (r) {
      if (diffOnly && r.kind === "same") return;
      shown += 1;
      var tr = mk("tr", "pg-row pg-" + r.kind);
      tr.appendChild(mk("td", "pg-ln", r.ai ? String(r.ai) : ""));
      tr.appendChild(mk("td", "pg-code", r.a || ""));
      tr.appendChild(mk("td", "pg-ln", r.bi ? String(r.bi) : ""));
      tr.appendChild(mk("td", "pg-code", r.b || ""));
      tb.appendChild(tr);
    });
    if (!shown) {
      var er = mk("tr");
      var td = mk("td", "muted small", diffOnly ? "No differing instructions (Side A and Side B compiled identically)." : "No instructions returned.");
      td.colSpan = 4;
      er.appendChild(td);
      tb.appendChild(er);
    }
    tbl.appendChild(tb);
    wrap.appendChild(tbl);
    return wrap;
  }

  function promoteCurrentJob() {
    if (!currentJob || !currentJob.probe) return;
    var pr = currentJob.probe;
    var res = currentJob.result || {};
    var ana = currentJob.analysis || {};
    var sug = currentJob.suggested_expect || {};
    var tc = pr.toolchain || currentJob.toolchain || "";
    var preset = presetsByTc[tc];
    var secs = preset ? preset.sections : (tc ? [tc] : []);
    var summary = res.asm_differs
      ? ("Compiled on " + tc + (res.compiler_version ? " (" + res.compiler_version + ")" : "") + ": A=" + (res.a_count || 0) + " insns vs B=" + (res.b_count || 0) + " insns.")
      : "";
    var payload = {
      toolchain: tc,
      isa: currentJob.isa_pack || (preset ? preset.isa : "x64-msvc"),
      sections: secs,
      symbol: pr.symbol || "probe_fn",
      flags: pr.flags || "",
      flags_b: pr.flags_b || pr.flags || "",
      source_a: pr.source_a || "",
      source_b: (pr.source_b && pr.source_b !== pr.source_a) ? pr.source_b : "",
      a_has: (sug.a_contains || []).join("\n"),
      b_has: (sug.b_contains || []).join("\n"),
      a_lacks: (sug.a_absent || []).join("\n"),
      b_lacks: (sug.b_absent || []).join("\n"),
      symptoms: (ana.symptoms || []).join(", "),
      patterns: (ana.patterns || []).join(", "),
      summary: summary
    };
    try {
      sessionStorage.setItem("odl_promote_probe", JSON.stringify(payload));
    } catch (_) {}
    window.location.href = "/new?from=playground";
  }

  function renderJob(job, cached) {
    currentJob = job;
    if (!outBox) return;
    outBox.textContent = "";

    var res = job.result || {};
    if (job.status === "error" || !res.ok) {
      var errBox = mk("div", "notice bad");
      var st = mk("strong", "", "Compilation failed (" + (res.toolchain || job.toolchain) + "): ");
      errBox.appendChild(st);
      errBox.appendChild(doc.createTextNode(res.error || "Unknown compiler sandbox error."));
      outBox.appendChild(errBox);
      return;
    }

    // 1. Summary & Action Bar
    var bar = mk("div", "pg-res-bar");
    var left = mk("div", "pg-res-meta");
    var compLbl = ((res.driver || "") + " " + (res.compiler_version || "")).trim() || res.toolchain || job.toolchain;
    left.appendChild(mk("span", "pill sec", res.toolchain || job.toolchain));
    left.appendChild(mk("span", "pill cert", compLbl));
    left.appendChild(mk("span", "pill", "A=" + (res.a_count || 0) + " · B=" + (res.b_count || 0) + " insns"));
    if (res.asm_differs) {
      var dcnt = (job.diff && job.diff.diff_rows) || 0;
      left.appendChild(mk("span", "pill ok", "ASM DIFFERS (" + dcnt + " diff rows)"));
    } else {
      left.appendChild(mk("span", "pill warn", "IDENTICAL ASM"));
    }
    left.appendChild(mk("span", "pill", cached ? "CACHED" : ((res.elapsed_ms || 0) + "ms · AIR-GAPPED")));

    var right = mk("div", "pg-res-actions");
    var toggleBtn = mk("button", "btn sm", diffOnly ? "Show all lines" : "Diff only");
    toggleBtn.type = "button";
    toggleBtn.addEventListener("click", function () {
      diffOnly = !diffOnly;
      renderJob(job, cached);
    });
    right.appendChild(toggleBtn);

    var shareBtn = mk("button", "btn sm", "Copy share URL");
    shareBtn.type = "button";
    shareBtn.addEventListener("click", function () {
      var u = window.location.origin + "/playground?job=" + encodeURIComponent(job.id);
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(u).then(function () {
          shareBtn.textContent = "Copied!";
          setTimeout(function () { shareBtn.textContent = "Copy share URL"; }, 1800);
        }).catch(function () {});
      }
      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, "", "/playground?job=" + encodeURIComponent(job.id));
      }
    });
    right.appendChild(shareBtn);

    var mdBtn = mk("button", "btn sm", "Copy Markdown");
    mdBtn.type = "button";
    mdBtn.addEventListener("click", function () {
      var pr = job.probe || {};
      var u = window.location.origin + "/playground?job=" + encodeURIComponent(job.id);
      var rows = (job.diff && job.diff.rows) || [];
      var lines = [
        "### ODL Compiler A/B Diff — `" + (job.toolchain || "") + "`" + (res.compiler_version ? (" (" + res.compiler_version + ")") : ""),
        "- **Symbol:** `" + (res.symbol || job.symbol || "probe_fn") + "` | **ISA:** `" + (job.isa_pack || "base") + "`",
        "- **Side A flags:** `" + (pr.flags || "") + "` (" + (res.a_count || 0) + " insns)",
        "- **Side B flags:** `" + (pr.flags_b || pr.flags || "") + "` (" + (res.b_count || 0) + " insns)",
        "- **Permalink:** " + u,
        "",
        "| | Side A | Side B |",
        "|---|---|---|",
      ];
      rows.slice(0, 60).forEach(function (r) {
        var mkC = r.kind === "same" ? " " : (r.kind === "changed" ? "!" : (r.kind === "only_a" ? "-" : "+"));
        var ca = (r.a || "").replace(/\|/g, "\\|");
        var cb = (r.b || "").replace(/\|/g, "\\|");
        lines.push("| `" + mkC + "` | `" + ca + "` | `" + cb + "` |");
      });
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(lines.join("\n")).then(function () {
          mdBtn.textContent = "Copied MD!";
          setTimeout(function () { mdBtn.textContent = "Copy Markdown"; }, 1800);
        }).catch(function () {});
      }
    });
    right.appendChild(mdBtn);

    var promBtn = mk("button", "btn primary sm", "Promote to Claim →");
    promBtn.type = "button";
    promBtn.id = "pg-promote";
    if (!res.asm_differs) promBtn.title = "Measured claims require Side A and Side B assembly to differ";
    promBtn.addEventListener("click", promoteCurrentJob);
    right.appendChild(promBtn);

    bar.appendChild(left);
    bar.appendChild(right);
    outBox.appendChild(bar);

    // 2. Side-by-side Assembly Diff Card
    var diffCard = mk("div", "card");
    var dh = mk("header");
    dh.appendChild(mk("h2", "", "Side-by-Side Assembly · " + (res.symbol || job.symbol || "probe_fn")));
    var truncBits = [];
    if (res.a_truncated) truncBits.push("A truncated at 200 insns");
    if (res.b_truncated) truncBits.push("B truncated at 200 insns");
    dh.appendChild(mk("span", "small muted mono", truncBits.join(" · ") || ("ISA " + (job.isa_pack || "base"))));
    diffCard.appendChild(dh);
    var db = mk("div", "body");
    if (res.not_measured) db.appendChild(mk("p", "notice warn", res.not_measured.charAt(0).toUpperCase() + res.not_measured.slice(1) + "."));
    db.appendChild(renderDiffTable(job.diff));
    diffCard.appendChild(db);
    outBox.appendChild(diffCard);

    // 3. Live Analysis Grid (Symptoms/Claims + c2.dll Passes / Suggested Assertions)
    var grid = mk("div", "pg-analysis");

    // Left: Symptoms & Matching Verified ODL Claims
    var c1 = mk("div", "card");
    var c1h = mk("header");
    c1h.appendChild(mk("h3", "", "Detected ISA Symptoms & Matching ODL Claims"));
    c1h.appendChild(mk("span", "pill", job.isa_pack || "base"));
    c1.appendChild(c1h);
    var c1b = mk("div", "body");
    var ana = job.analysis || {};
    var syms = ana.symptoms || [];
    var pats = ana.patterns || [];
    if (syms.length || pats.length) {
      var rack = mk("div", "chips");
      syms.forEach(function (s) { rack.appendChild(mk("span", "pill ok", "symptom: " + s)); });
      pats.forEach(function (p) { rack.appendChild(mk("span", "pill sec", "pattern: " + p)); });
      c1b.appendChild(rack);
    } else {
      c1b.appendChild(mk("p", "small muted", res.asm_differs
        ? "No named symptom rule triggered automatically — this may be a new compiler quirk worth promoting!"
        : "Change a flag or expression on Side B to trigger A-vs-B symptom matching."));
    }
    var rel = job.related_claims || [];
    if (rel.length) {
      var rlist = mk("div", "c2-claims");
      rel.forEach(function (cl) {
        var a = mk("a", "c2-claim");
        a.href = "/claim/" + cl.id;
        var idSp = mk("span", "mono");
        idSp.appendChild(mk("strong", "", cl.id));
        a.appendChild(idSp);
        a.appendChild(mk("span", "c2-claim-title", cl.title));
        var meta = mk("span", "c2-claim-meta");
        if (cl.verified) meta.appendChild(mk("span", "pill cert", "VERIFIED"));
        a.appendChild(meta);
        rlist.appendChild(a);
      });
      c1b.appendChild(rlist);
    }
    c1.appendChild(c1b);
    grid.appendChild(c1);

    // Right: Backend Compiler Passes + Suggested Probe Assertions
    var c2 = mk("div", "card");
    var c2h = mk("header");
    var c2Hits = (job.compiler_passes && job.compiler_passes.length) ? job.compiler_passes : (job.c2_passes || []);
    var qTitle = (c2Hits.length && c2Hits[0].question_title) ? c2Hits[0].question_title : "Why Did MSVC Do That? (c2.dll)";
    var famShort = (c2Hits.length && c2Hits[0].family_short) ? " (" + c2Hits[0].family_short + ")" : "";
    c2h.appendChild(mk("h3", "", c2Hits.length ? (qTitle + famShort + " & Assertions") : "Suggested Probe Assertions"));
    if (c2Hits.length) {
      var allL = mk("a", "btn sm", (c2Hits[0].family && c2Hits[0].family !== "msvc") ? "Pass Atlas →" : "All passes →");
      allL.href = (c2Hits[0].family && c2Hits[0].family !== "msvc") ? ("/passes?family=" + encodeURIComponent(c2Hits[0].family)) : "/c2-passes";
      c2h.appendChild(allL);
    }
    c2.appendChild(c2h);
    var c2b = mk("div", "body");

    if (c2Hits.length) {
      var notesShown = [];
      c2Hits.forEach(function (hp) {
        var hb = mk("div", "c2-hit");
        var hh = mk("div", "c2-hit-head");
        var pl = mk("a", "", hp.title);
        pl.href = hp.c2_href || hp.href || ("/passes#" + hp.id);
        var stg = mk("strong");
        stg.appendChild(pl);
        hh.appendChild(stg);
        hh.appendChild(mk("span", "pill sec", hp.stage));
        hb.appendChild(hh);
        var symsRow = mk("div", "c2-syms");
        var anchors = hp.anchor_symbols || [];
        if (anchors.length) {
          anchors.forEach(function (s) {
            var sa = mk(s.href ? "a" : "span", "c2-sym");
            if (s.href) { sa.href = s.href; }
            sa.appendChild(mk("span", "mono", s.name));
            sa.appendChild(mk("span", "c2-va", s.va + (s.relation ? " \u00b7 " + s.relation : "")));
            symsRow.appendChild(sa);
          });
        } else {
          (hp.units || []).slice(0, 4).forEach(function (u) {
            symsRow.appendChild(mk("span", "pill sec mono", u));
          });
          (hp.flags || []).slice(0, 3).forEach(function (fl) {
            symsRow.appendChild(mk("span", "pill mono", fl));
          });
        }
        hb.appendChild(symsRow);
        if (hp.functions_note && notesShown.indexOf(hp.functions_note) < 0) {
          notesShown.push(hp.functions_note);
          hb.appendChild(mk("div", "small muted", hp.functions_note));
        }
        c2b.appendChild(hb);
      });
    }

    var sug = job.suggested_expect || {};
    var aHas = sug.a_contains || [];
    var bHas = sug.b_contains || [];
    if (aHas.length || bHas.length) {
      c2b.appendChild(mk("div", "c2-k", "Auto-generated probe regexes (pre-filled on Promote)"));
      var pre = mk("pre", "small mono",
        "a_contains: " + JSON.stringify(aHas) + "\n" +
        "b_contains: " + JSON.stringify(bHas) + "\n" +
        "a_absent:   " + JSON.stringify(sug.a_absent || []) + "\n" +
        "b_absent:   " + JSON.stringify(sug.b_absent || [])
      );
      c2b.appendChild(pre);
    } else if (!c2Hits.length) {
      c2b.appendChild(mk("p", "small muted", "When Side A and Side B emit distinct mnemonics, clean-room regex assertions will be auto-generated here for one-click promotion to /new."));
    }
    c2.appendChild(c2b);
    grid.appendChild(c2);

    outBox.appendChild(grid);
  }

  function stopPolling() {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    if (runBtn) runBtn.disabled = false;
    if (mxRunBtn) mxRunBtn.disabled = false;
  }

  function pollJob(jobId, startedAt) {
    stopPolling();
    if (runBtn) runBtn.disabled = true;
    var tries = 0;

    function tick() {
      tries += 1;
      var el = ((Date.now() - startedAt) / 1000).toFixed(1);
      fetch("/api/v1/playground_job/" + encodeURIComponent(jobId), { credentials: "same-origin" })
        .then(function (r) { return r.json(); })
        .then(function (d) {
          if (!d || !d.ok || !d.job) {
            stopPolling();
            setStatus("Error: " + ((d && d.error) || "could not fetch job"), "bad");
            return;
          }
          var j = d.job;
          if (j.status === "queued") {
            setStatus("QUEUED FOR AIR-GAPPED WORKER · " + el + "s", "warn");
          } else if (j.status === "running") {
            setStatus("COMPILING IN SANDBOX · " + el + "s", "warn");
          } else {
            stopPolling();
            setStatus(
              j.status === "done"
                ? ("COMPILED · " + ((j.result && j.result.elapsed_ms) || 0) + "ms in air-gapped sandbox")
                : "COMPILE ERROR",
              j.status === "done" ? "ok" : "bad"
            );
            renderJob(j, false);
          }
          if (tries >= 80) {
            stopPolling();
            setStatus("Timed out waiting for compiler worker.", "bad");
          }
        })
        .catch(function (err) {
          stopPolling();
          setStatus("Network error: " + err, "bad");
        });
    }

    pollTimer = setInterval(tick, 750);
    setTimeout(tick, 350);
  }

  function triggerCompile() {
    if (!tcSel || !srcA) return;
    stopPolling();
    var payload = {
      toolchain: tcSel.value,
      symbol: (symIn && symIn.value.trim()) || "probe_fn",
      lang: (langSel && langSel.value) || "",
      flags: (flagsA && flagsA.value.trim()) || "",
      flags_b: (flagsB && flagsB.value.trim()) || (flagsA && flagsA.value.trim()) || "",
      source_a: srcA.value || "",
      source_b: (sameChk && sameChk.checked) ? "" : (srcB ? srcB.value : "")
    };
    if (runBtn) runBtn.disabled = true;
    var t0 = Date.now();
    setStatus("Submitting clean-room A/B snippet to air-gapped farm...", "warn");

    fetch("/api/v1/playground_compile", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    })
      .then(function (r) { return r.json().then(function (d) { return { status: r.status, data: d }; }); })
      .then(function (resp) {
        var d = resp.data || {};
        if (!d.ok || !d.job) {
          stopPolling();
          setStatus("Rejected: " + (d.error || ("HTTP " + resp.status)), "bad");
          if (outBox) {
            outBox.textContent = "";
            outBox.appendChild(mk("div", "notice bad", d.error || "Compile request rejected."));
          }
          return;
        }
        if (window.history && window.history.replaceState) {
          window.history.replaceState(null, "", "/playground?job=" + encodeURIComponent(d.job.id));
        }
        if (d.cached || d.job.status === "done" || d.job.status === "error") {
          stopPolling();
          setStatus(d.cached ? "CACHED RESULT · <10ms" : "COMPILED", d.job.status === "done" ? "ok" : "bad");
          renderJob(d.job, Boolean(d.cached));
          return;
        }
        pollJob(d.job.id, t0);
      })
      .catch(function (err) {
        stopPolling();
        setStatus("Request failed: " + err, "bad");
      });
  }

  if (runBtn) runBtn.addEventListener("click", triggerCompile);

  // ------------------------------------------------------------------
  // Multi-Compiler Matrix & Flag Bisector (v0.2.0)
  // ------------------------------------------------------------------
  function buildTcSelect(selectedTc) {
    var sel = doc.createElement("select");
    orderedPresets.forEach(function (p) {
      var opt = doc.createElement("option");
      opt.value = p.toolchain;
      var isOn = !anyLiveWorkers || Boolean(onlineMap[p.toolchain.toLowerCase()]);
      opt.textContent = p.toolchain + (anyLiveWorkers ? (isOn ? " [ON]" : " [OFF]") : "");
      if (p.toolchain === selectedTc) opt.selected = true;
      sel.appendChild(opt);
    });
    return sel;
  }

  function addMatrixCellRow(cell) {
    if (!mxCellsBox) return;
    if (mxCellsBox.children.length >= 8) {
      setMxStatus("Maximum 8 cells per matrix run.", "warn");
      return;
    }
    var c = cell || { label: "", toolchain: (orderedPresets[0] && orderedPresets[0].toolchain) || "x64/msvc-17.00", flags: "/O2 /GS-" };
    var row = mk("div", "pg-mx-row");
    var lblIn = doc.createElement("input");
    lblIn.type = "text";
    lblIn.maxLength = 80;
    lblIn.placeholder = "Cell label";
    lblIn.value = c.label || "";
    var tcS = buildTcSelect(c.toolchain);
    var flgIn = doc.createElement("input");
    flgIn.type = "text";
    flgIn.maxLength = 256;
    flgIn.placeholder = "Compiler flags";
    flgIn.value = c.flags || "";
    var rmBtn = mk("button", "btn sm", "×");
    rmBtn.type = "button";
    rmBtn.title = "Remove cell";
    rmBtn.addEventListener("click", function () {
      if (mxCellsBox.children.length <= 2) {
        setMxStatus("Matrix requires at least 2 cells.", "warn");
        return;
      }
      row.remove();
    });
    row.appendChild(lblIn);
    row.appendChild(tcS);
    row.appendChild(flgIn);
    row.appendChild(rmBtn);
    mxCellsBox.appendChild(row);
  }

  function readMatrixCells() {
    if (!mxCellsBox) return [];
    var out = [];
    Array.prototype.slice.call(mxCellsBox.querySelectorAll(".pg-mx-row")).forEach(function (row, idx) {
      var ins = row.querySelectorAll("input");
      var sel = row.querySelector("select");
      var tc = sel ? sel.value : "";
      var flg = (ins[1] && ins[1].value.trim()) || "";
      var lbl = (ins[0] && ins[0].value.trim()) || (tc + " " + flg).trim() || ("Cell " + (idx + 1));
      out.push({ label: lbl, toolchain: tc, flags: flg });
    });
    return out;
  }

  function applyMatrixPreset(pid, announce) {
    var mp = mxPresetsById[pid];
    if (!mp) return;
    if (mxTitleIn) mxTitleIn.value = mp.label || "";
    if (mxSymIn) mxSymIn.value = mp.symbol || "probe_fn";
    if (mxLangSel) mxLangSel.value = mp.lang || "";
    if (mxSrcIn) mxSrcIn.value = mp.source || "";
    if (mxCellsBox) {
      mxCellsBox.textContent = "";
      (mp.cells || []).forEach(addMatrixCellRow);
    }
    if (mxPresetsBar) {
      mxPresetsBar.querySelectorAll("[data-mx-preset]").forEach(function (b) {
        b.setAttribute("aria-pressed", String(b.getAttribute("data-mx-preset") === pid));
      });
    }
    if (announce) setMxStatus(mp.description || ("Loaded " + mp.label + " — press Run Matrix / Bisect."), "muted");
  }

  function applyMatrixObj(mx) {
    if (!mx) return;
    if (mxTitleIn) mxTitleIn.value = mx.title || "";
    if (mxSymIn) mxSymIn.value = mx.symbol || "probe_fn";
    if (mxLangSel) mxLangSel.value = mx.lang || "";
    if (mxSrcIn) mxSrcIn.value = mx.source || "";
    if (mxCellsBox) {
      mxCellsBox.textContent = "";
      (mx.cells || []).forEach(function (c) {
        addMatrixCellRow({ label: c.label, toolchain: c.toolchain, flags: c.flags });
      });
    }
  }

  function simpleAlignDiff(aLines, bLines) {
    var m = aLines.length, n = bLines.length;
    var dp = [];
    for (var i = 0; i <= m; i++) {
      dp[i] = new Array(n + 1).fill(0);
    }
    for (var i2 = m - 1; i2 >= 0; i2--) {
      for (var j2 = n - 1; j2 >= 0; j2--) {
        if (aLines[i2] === bLines[j2]) dp[i2][j2] = 1 + dp[i2 + 1][j2 + 1];
        else dp[i2][j2] = dp[i2 + 1][j2] >= dp[i2][j2 + 1] ? dp[i2 + 1][j2] : dp[i2][j2 + 1];
      }
    }
    var rows = [];
    var ai = 0, bi = 0, diffN = 0;
    while (ai < m && bi < n) {
      if (aLines[ai] === bLines[bi]) {
        rows.push({ kind: "same", ai: ai + 1, a: aLines[ai], bi: bi + 1, b: bLines[bi] });
        ai++; bi++;
      } else if (dp[ai + 1][bi] === dp[ai][bi + 1]) {
        rows.push({ kind: "changed", ai: ai + 1, a: aLines[ai], bi: bi + 1, b: bLines[bi] });
        ai++; bi++; diffN++;
      } else if (dp[ai + 1][bi] > dp[ai][bi + 1]) {
        rows.push({ kind: "only_a", ai: ai + 1, a: aLines[ai], bi: null, b: "" });
        ai++; diffN++;
      } else {
        rows.push({ kind: "only_b", ai: null, a: "", bi: bi + 1, b: bLines[bi] });
        bi++; diffN++;
      }
    }
    while (ai < m) { rows.push({ kind: "only_a", ai: ai + 1, a: aLines[ai], bi: null, b: "" }); ai++; diffN++; }
    while (bi < n) { rows.push({ kind: "only_b", ai: null, a: "", bi: bi + 1, b: bLines[bi] }); bi++; diffN++; }
    return { rows: rows, diff_rows: diffN };
  }

  function cleanTargetAsmLines(raw) {
    var out = [];
    String(raw || "").split(/\r?\n/).forEach(function (ln) {
      var s = ln.trim();
      if (!s || /:$/.test(s) || /^[.;#/@]/.test(s) || /^[-+]{3}/.test(s)) return;
      s = s.split(";")[0].replace(/\s+(?:#\s|\/\/|@\s).*$/, "").trim();
      s = s.replace(/^(?:(?:0x)?[0-9a-f]{1,16}h?:|(?:0x)?[0-9a-f]{4,16}h?)\s+/i, "");
      s = s.replace(/^(?:[0-9a-f]{2}\s+){1,15}(?=[a-z])/i, "").trim().toLowerCase();
      s = s.replace(/\s+/g, " ");
      if (s && /^[a-z][a-z0-9._]*/.test(s)) out.push(s);
    });
    return out;
  }

  function lcsRatio(a, b) {
    if (!a.length || !b.length) return 0;
    var m = a.length, n = b.length;
    var dp = [];
    for (var i = 0; i <= m; i++) dp[i] = new Array(n + 1).fill(0);
    for (var i2 = m - 1; i2 >= 0; i2--) {
      for (var j2 = n - 1; j2 >= 0; j2--) {
        if (a[i2] === b[j2]) dp[i2][j2] = 1 + dp[i2 + 1][j2 + 1];
        else dp[i2][j2] = dp[i2 + 1][j2] >= dp[i2][j2 + 1] ? dp[i2 + 1][j2] : dp[i2][j2 + 1];
      }
    }
    return (2.0 * dp[0][0]) / (m + n);
  }

  function scoreTargetLocally(targetLines, candLines) {
    if (!targetLines.length || !candLines.length) return null;
    var cNorm = candLines.map(function (x) { return String(x || "").trim().toLowerCase().replace(/\s+/g, " "); });
    var exact = lcsRatio(targetLines, cNorm);
    var tMn = targetLines.map(function (x) { return x.split(/\s+/)[0]; });
    var cMn = cNorm.map(function (x) { return x.split(/\s+/)[0]; });
    var mnem = lcsRatio(tMn, cMn);
    var lenR = Math.min(targetLines.length, cNorm.length) / Math.max(targetLines.length, cNorm.length);
    var identical = targetLines.length === cNorm.length && targetLines.every(function (v, idx) { return v === cNorm[idx]; });
    var pct = identical ? 100.0 : Math.min(99.9, Math.round((0.55 * exact + 0.35 * mnem + 0.10 * lenR) * 1000) / 10);
    var label = pct >= 100 ? "EXACT 100%" : (pct >= 85 ? ("NEAR " + pct + "%") : (pct >= 65 ? ("SHAPE " + pct + "%") : (pct + "%")));
    var tone = pct >= 100 ? "ok" : (pct >= 85 ? "cert" : (pct >= 65 ? "warn" : ""));
    return { pct: pct, exactPct: Math.round(exact * 1000) / 10, mnemPct: Math.round(mnem * 1000) / 10, label: label, tone: tone };
  }

  function renderMatrix(mx) {
    currentMatrix = mx;
    if (!outBox) return;
    outBox.textContent = "";

    var sum = mx.summary || {};
    var cells = mx.cells || [];
    var cellGroups = sum.cell_groups || {};
    var baseDiffs = sum.baseline_diff_rows || {};
    var groups = sum.groups || [];
    var transitions = sum.transitions || [];
    var localTarget = mxTargetIn ? cleanTargetAsmLines(mxTargetIn.value) : [];
    var fpScores = {};
    var fpRanked = [];
    if (localTarget.length) {
      cells.forEach(function (c, idx) {
        if (c.status === "done" && c.result && c.result.ok) {
          var sc = scoreTargetLocally(localTarget, c.result.a_instructions || []);
          if (sc) {
            fpScores[idx] = sc;
            fpRanked.push({ idx: idx, cell: c, sc: sc });
          }
        }
      });
      fpRanked.sort(function (a, b) { return b.sc.pct - a.sc.pct; });
    }

    if (mxCmpA >= cells.length) mxCmpA = 0;
    if (mxCmpB >= cells.length) mxCmpB = Math.min(1, Math.max(0, cells.length - 1));

    // 1. Summary Bar
    var bar = mk("div", "pg-res-bar");
    var left = mk("div", "pg-res-meta");
    left.appendChild(mk("span", "pill sec", mx.title || ("Matrix " + mx.id)));
    left.appendChild(mk("span", "pill " + (mx.status === "done" ? "ok" : (mx.status === "error" ? "bad" : "warn")),
      (sum.done_cells || 0) + "/" + (sum.total_cells || cells.length) + " COMPILED"));
    if (groups.length) {
      left.appendChild(mk("span", "pill " + (groups.length > 1 ? "cert" : "ok"),
        groups.length === 1 ? "ALL IDENTICAL (1 GROUP)" : (groups.length + " DISTINCT ASM GROUPS")));
    }
    if (transitions.length) {
      left.appendChild(mk("span", "pill warn", transitions.length + " BOUNDAR" + (transitions.length === 1 ? "Y" : "IES")));
    }

    var right = mk("div", "pg-res-actions");
    var shareBtn = mk("button", "btn sm", "Copy matrix URL");
    shareBtn.type = "button";
    shareBtn.addEventListener("click", function () {
      var u = window.location.origin + "/playground?matrix=" + encodeURIComponent(mx.id);
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(u).then(function () {
          shareBtn.textContent = "Copied!";
          setTimeout(function () { shareBtn.textContent = "Copy matrix URL"; }, 1800);
        }).catch(function () {});
      }
      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, "", "/playground?matrix=" + encodeURIComponent(mx.id));
      }
    });
    right.appendChild(shareBtn);

    var mxMdBtn = mk("button", "btn sm", "Copy Markdown");
    mxMdBtn.type = "button";
    mxMdBtn.addEventListener("click", function () {
      var u = window.location.origin + "/playground?matrix=" + encodeURIComponent(mx.id);
      var lines = [
        "### ODL Multi-Compiler Matrix — " + (mx.title || mx.symbol || "probe_fn"),
        "- **Permalink:** " + u,
        "",
        "| # | Label | Toolchain | Flags | Group | Insns |",
        "|---:|---|---|---|---|---:|",
      ];
      cells.forEach(function (c, i) {
        var r = c.result || {};
        var g = cellGroups[String(i)] || "—";
        var n = (c.status === "done" && r.ok) ? String(r.a_count || 0) : c.status;
        lines.push("| " + (i + 1) + " | " + (c.label || "").replace(/\|/g, "\\|") + " | `" + (c.toolchain || "") + "` | `" + (c.flags || "") + "` | " + g + " | " + n + " |");
      });
      if (transitions.length) {
        lines.push("", "**Divergence boundaries:**");
        transitions.forEach(function (tr) {
          lines.push("- `" + tr.from_label + "` [GRP " + tr.from_group + "] → `" + tr.to_label + "` [GRP " + tr.to_group + "] (" + tr.diff_rows + " differing rows)");
        });
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(lines.join("\n")).then(function () {
          mxMdBtn.textContent = "Copied MD!";
          setTimeout(function () { mxMdBtn.textContent = "Copy Markdown"; }, 1800);
        }).catch(function () {});
      }
    });
    right.appendChild(mxMdBtn);

    bar.appendChild(left);
    bar.appendChild(right);
    outBox.appendChild(bar);

    // 1b. Client-Side Zero-Leak Fingerprint Leaderboard (if user pasted local target ASM)
    if (fpRanked.length) {
      var fpCard = mk("div", "card");
      var fph = mk("header");
      fph.appendChild(mk("h2", "", "Zero-Leak Local Compiler Fingerprint (" + localTarget.length + " target insns · 0 bytes uploaded)"));
      fph.appendChild(mk("span", "pill ok", "BEST: " + fpRanked[0].cell.label + " · " + fpRanked[0].sc.label));
      fpCard.appendChild(fph);
      var fpb = mk("div", "body");
      var fpt = mk("table", "grid");
      var fpth = mk("thead");
      var fphr = mk("tr");
      ["Rank", "Cell", "Toolchain & Flags", "Score", "Exact", "Mnemonic"].forEach(function (h) { fphr.appendChild(mk("th", "", h)); });
      fpth.appendChild(fphr);
      fpt.appendChild(fpth);
      var fptb = mk("tbody");
      fpRanked.forEach(function (it, rank) {
        var rtr = mk("tr");
        rtr.appendChild(mk("td", "mono", "#" + (rank + 1)));
        rtr.appendChild(mk("td", "mono", it.cell.label));
        rtr.appendChild(mk("td", "mono small muted", it.cell.toolchain + " · " + (it.cell.flags || "")));
        var stTd = mk("td");
        stTd.appendChild(mk("span", "pill " + it.sc.tone, it.sc.label));
        rtr.appendChild(stTd);
        rtr.appendChild(mk("td", "mono small", it.sc.exactPct + "%"));
        rtr.appendChild(mk("td", "mono small", it.sc.mnemPct + "%"));
        fptb.appendChild(rtr);
      });
      fpt.appendChild(fptb);
      fpb.appendChild(fpt);
      fpCard.appendChild(fpb);
      outBox.appendChild(fpCard);
    }

    // 2. Bisection Boundaries & Equivalence Groups Card
    if (transitions.length || groups.length) {
      var bCard = mk("div", "card");
      var bh = mk("header");
      bh.appendChild(mk("h2", "", "Codegen Divergence Boundaries & Equivalence Groups"));
      bh.appendChild(mk("span", "small muted mono", "Adjacent cells where emitted ASM changes"));
      bCard.appendChild(bh);
      var bb = mk("div", "body");

      if (groups.length) {
        var gRack = mk("div", "chips");
        groups.forEach(function (g) {
          var cls = "pill pg-grp-" + g.group;
          var memNames = (g.members || []).map(function (i) { return (cells[i] && cells[i].label) || ("#" + (i + 1)); }).join(", ");
          gRack.appendChild(mk("span", cls, "GRP " + g.group + " (" + g.insn_count + " insns): " + memNames));
        });
        bb.appendChild(gRack);
      }

      if (transitions.length) {
        var tList = mk("div", "pg-mx-trans");
        transitions.forEach(function (tr) {
          var item = mk("div", "pg-mx-trans-item");
          var info = mk("div");
          var line1 = mk("div", "mono small");
          line1.appendChild(mk("strong", "", tr.from_label + " [GRP " + tr.from_group + "]  ->  " + tr.to_label + " [GRP " + tr.to_group + "]"));
          line1.appendChild(doc.createTextNode("  ·  " + tr.diff_rows + " differing row" + (tr.diff_rows === 1 ? "" : "s")));
          info.appendChild(line1);
          if (tr.first_a || tr.first_b) {
            info.appendChild(mk("div", "small muted mono", "First change: " + (tr.first_a || "(none)") + "  vs  " + (tr.first_b || "(none)")));
          }
          if ((tr.symptoms && tr.symptoms.length) || (tr.patterns && tr.patterns.length)) {
            var sr = mk("div", "chips");
            (tr.symptoms || []).forEach(function (s) { sr.appendChild(mk("span", "pill ok", "symptom: " + s)); });
            (tr.patterns || []).forEach(function (p) { sr.appendChild(mk("span", "pill sec", "pattern: " + p)); });
            info.appendChild(sr);
          }
          item.appendChild(info);

          var inspBtn = mk("button", "btn sm primary", "Inspect Diff");
          inspBtn.type = "button";
          inspBtn.addEventListener("click", function () {
            mxCmpA = tr.from_index;
            mxCmpB = tr.to_index;
            renderMatrix(mx);
            var cmpEl = doc.getElementById("pg-mx-compare");
            if (cmpEl && cmpEl.scrollIntoView) cmpEl.scrollIntoView({ behavior: "smooth", block: "nearest" });
          });
          item.appendChild(inspBtn);
          tList.appendChild(item);
        });
        bb.appendChild(tList);
      } else if (sum.all_identical) {
        bb.appendChild(mk("p", "small muted", "All compiled cells emitted byte-identical assembly for " + mx.symbol + "."));
      }
      bCard.appendChild(bb);
      outBox.appendChild(bCard);
    }

    // 3. Multi-Column Matrix Cells Grid
    var grid = mk("div", "pg-mx-grid");
    cells.forEach(function (c, idx) {
      var res = c.result || {};
      var gid = cellGroups[String(idx)] || "";
      var cardCls = "pg-mx-card" + (idx === mxCmpA ? " is-cmp-a" : "") + (idx === mxCmpB ? " is-cmp-b" : "");
      var card = mk("div", cardCls);

      var ch = mk("div", "pg-mx-card-head");
      ch.appendChild(mk("strong", "mono small", "#" + (idx + 1) + " · " + (c.label || c.toolchain)));
      var badges = mk("div", "pg-res-meta");
      if (gid) badges.appendChild(mk("span", "pill pg-grp-" + gid, "GRP " + gid));
      if (fpScores[idx]) badges.appendChild(mk("span", "pill " + fpScores[idx].tone, fpScores[idx].label));
      if (c.status === "done" && res.ok) {
        badges.appendChild(mk("span", "pill", (res.a_count || 0) + " insns"));
        if (res.not_measured) badges.appendChild(mk("span", "pill warn", "FLAG IGNORED"));
        var bd = baseDiffs[String(idx)];
        if (idx > 0 && bd !== undefined) {
          badges.appendChild(mk("span", "pill " + (bd === 0 ? "ok" : "warn"), bd === 0 ? "= #1" : ("Δ" + bd + " vs #1")));
        }
      } else if (c.status === "queued" || c.status === "running") {
        badges.appendChild(mk("span", "pill warn", c.status.toUpperCase()));
      } else {
        badges.appendChild(mk("span", "pill bad", "ERROR"));
      }
      ch.appendChild(badges);
      card.appendChild(ch);

      var ver = res.compiler_version ? (" · " + res.compiler_version) : "";
      var subTxt = c.toolchain + ver + (c.flags ? (" · " + c.flags) : "") + (c.cached ? " · CACHED" : "");
      card.appendChild(mk("div", "pg-mx-card-sub", subTxt));

      if (c.status === "done" && res.ok) {
        var insns = res.a_instructions || [];
        var pre = mk("pre", "pg-mx-asm", insns.length ? insns.join("\n") : "(empty)");
        if (res.not_measured) card.appendChild(mk("p", "small", res.not_measured));
        card.appendChild(pre);
      } else if (c.status === "queued" || c.status === "running") {
        card.appendChild(mk("pre", "pg-mx-asm muted", "Waiting on air-gapped compiler farm..."));
      } else {
        card.appendChild(mk("pre", "pg-mx-asm bad", (res && res.error) || "Compile failed."));
      }

      var cf = mk("div", "pg-mx-card-foot");
      var cmpBtns = mk("div", "pg-res-actions");
      var btnA = mk("button", "btn sm" + (idx === mxCmpA ? " primary" : ""), idx === mxCmpA ? "Diff A ✓" : "Set A");
      btnA.type = "button";
      btnA.addEventListener("click", function () { mxCmpA = idx; renderMatrix(mx); });
      var btnB = mk("button", "btn sm" + (idx === mxCmpB ? " primary" : ""), idx === mxCmpB ? "Diff B ✓" : "Set B");
      btnB.type = "button";
      btnB.addEventListener("click", function () { mxCmpB = idx; renderMatrix(mx); });
      cmpBtns.appendChild(btnA);
      cmpBtns.appendChild(btnB);
      cf.appendChild(cmpBtns);
      if (res.elapsed_ms) cf.appendChild(mk("span", "small muted mono", res.elapsed_ms + "ms"));
      card.appendChild(cf);
      grid.appendChild(card);
    });
    outBox.appendChild(grid);

    // 4. Interactive Pairwise Diff Comparator for selected cells (mxCmpA vs mxCmpB)
    var ca = cells[mxCmpA], cb = cells[mxCmpB];
    if (ca && cb && ca.status === "done" && cb.status === "done" && ca.result && cb.result && ca.result.ok && cb.result.ok) {
      var cmpCard = mk("div", "card");
      cmpCard.id = "pg-mx-compare";
      var cmph = mk("header");
      cmph.appendChild(mk("h2", "", "Pairwise Diff: #" + (mxCmpA + 1) + " " + ca.label + "  vs  #" + (mxCmpB + 1) + " " + cb.label));
      var cmpRight = mk("div", "pg-res-actions");
      if (ca.toolchain === cb.toolchain) {
        var openAbBtn = mk("button", "btn sm primary", "Open pair in A vs B →");
        openAbBtn.type = "button";
        openAbBtn.addEventListener("click", function () {
          applyJobRequest({
            probe: {
              toolchain: ca.toolchain,
              symbol: mx.symbol,
              lang: mx.lang,
              flags: ca.flags,
              flags_b: cb.flags,
              source_a: mx.source,
              source_b: mx.source
            }
          });
          setMode("ab");
          setStatus("Loaded matrix pair into A vs B (" + ca.label + " vs " + cb.label + ") — click Compile A vs B to run full claim promotion.", "ok");
        });
        cmpRight.appendChild(openAbBtn);
      }
      cmph.appendChild(cmpRight);
      cmpCard.appendChild(cmph);
      var cmpb = mk("div", "body");
      var dObj = simpleAlignDiff(ca.result.a_instructions || [], cb.result.a_instructions || []);
      cmpb.appendChild(renderDiffTable(dObj));
      cmpCard.appendChild(cmpb);
      outBox.appendChild(cmpCard);
    }
  }

  function pollMatrix(matrixId, startedAt) {
    stopPolling();
    if (mxRunBtn) mxRunBtn.disabled = true;
    var tries = 0;

    function tick() {
      tries += 1;
      var el = ((Date.now() - startedAt) / 1000).toFixed(1);
      fetch("/api/v1/playground_matrix/" + encodeURIComponent(matrixId), { credentials: "same-origin" })
        .then(function (r) { return r.json(); })
        .then(function (d) {
          if (!d || !d.ok || !d.matrix) {
            stopPolling();
            setMxStatus("Error: " + ((d && d.error) || "could not fetch matrix"), "bad");
            return;
          }
          var mx = d.matrix;
          renderMatrix(mx);
          if (mx.status === "queued" || mx.status === "running") {
            var sum = mx.summary || {};
            setMxStatus("COMPILING MATRIX (" + (sum.done_cells || 0) + "/" + (sum.total_cells || 0) + ") · " + el + "s", "warn");
          } else {
            stopPolling();
            var s = mx.summary || {};
            setMxStatus(
              mx.status === "done"
                ? ("MATRIX COMPLETE · " + (s.done_cells || 0) + "/" + (s.total_cells || 0) + " cells · " + (s.unique_outputs || 0) + " distinct ASM group(s)")
                : "MATRIX FINISHED WITH ERRORS",
              mx.status === "done" ? "ok" : "bad"
            );
          }
          if (tries >= 100) {
            stopPolling();
            setMxStatus("Timed out waiting for matrix workers.", "bad");
          }
        })
        .catch(function (err) {
          stopPolling();
          setMxStatus("Network error: " + err, "bad");
        });
    }

    pollTimer = setInterval(tick, 800);
    setTimeout(tick, 350);
  }

  function triggerMatrixRun() {
    if (!mxSrcIn) return;
    stopPolling();
    var cells = readMatrixCells();
    if (cells.length < 2) {
      setMxStatus("Add at least 2 matrix cells.", "bad");
      return;
    }
    var payload = {
      title: (mxTitleIn && mxTitleIn.value.trim()) || "Custom Matrix",
      symbol: (mxSymIn && mxSymIn.value.trim()) || "probe_fn",
      lang: (mxLangSel && mxLangSel.value) || "",
      source: mxSrcIn.value || "",
      cells: cells
    };
    if (mxRunBtn) mxRunBtn.disabled = true;
    var t0 = Date.now();
    mxCmpA = 0;
    mxCmpB = 1;
    setMxStatus("Fanning out " + cells.length + " clean-room compiles across air-gapped farm...", "warn");

    fetch("/api/v1/playground_matrix", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    })
      .then(function (r) { return r.json().then(function (d) { return { status: r.status, data: d }; }); })
      .then(function (resp) {
        var d = resp.data || {};
        if (!d.ok || !d.matrix) {
          stopPolling();
          setMxStatus("Rejected: " + (d.error || ("HTTP " + resp.status)), "bad");
          if (outBox) {
            outBox.textContent = "";
            outBox.appendChild(mk("div", "notice bad", d.error || "Matrix request rejected."));
          }
          return;
        }
        if (window.history && window.history.replaceState) {
          window.history.replaceState(null, "", "/playground?matrix=" + encodeURIComponent(d.matrix.id));
        }
        renderMatrix(d.matrix);
        if (d.matrix.status === "done" || d.matrix.status === "error") {
          stopPolling();
          var s = d.matrix.summary || {};
          setMxStatus("CACHED MATRIX · " + (s.unique_outputs || 0) + " distinct ASM group(s)", d.matrix.status === "done" ? "ok" : "bad");
          return;
        }
        pollMatrix(d.matrix.id, t0);
      })
      .catch(function (err) {
        stopPolling();
        setMxStatus("Request failed: " + err, "bad");
      });
  }

  if (mxAddBtn) mxAddBtn.addEventListener("click", function () { addMatrixCellRow(null); });
  if (mxRunBtn) mxRunBtn.addEventListener("click", triggerMatrixRun);
  if (mxTargetIn) mxTargetIn.addEventListener("input", function () { if (currentMatrix) renderMatrix(currentMatrix); });

  // ------------------------------------------------------------------
  // Browser-Local Zero-Leak Flag Bisector (v0.5.0 — 0 target ASM uploaded)
  // ------------------------------------------------------------------
  function resolveBisectProfile(tc) {
    var t = String(tc || "").trim().toLowerCase();
    var p = null;
    if (t.indexOf("x64/msvc") === 0) p = bisectProfiles["x64-msvc"];
    else if (/^x86\/(msvc-6\.0|msvc-12\.00|vc6)/.test(t)) p = bisectProfiles["x86-msvc-6.0"];
    else if (t === "x86/msvc-2003") p = bisectProfiles["x86-msvc-2003"];
    else if (t.indexOf("x86/msvc") === 0) p = bisectProfiles["x86-msvc"];
    else if (t.indexOf("ppc/msvc") === 0) p = bisectProfiles["ppc-msvc-x360"];
    else if (t.indexOf("ppc/mwcc") === 0) p = bisectProfiles["ppc-mwcc"];
    else if (t.indexOf("mips/ido") === 0) p = bisectProfiles["mips-ido"];
    else if (t.indexOf("arm/agbcc") === 0 || t.indexOf("arm/old-agbcc") === 0) p = bisectProfiles["arm-agbcc"];
    else p = bisectProfiles["gcc-clang"];
    return p || { base_flags: "-O2", groups: [["opt", ["-O2", "-O1", "-O3", "-Os", "-O0"]], ["fp", ["", "-ffast-math"]]] };
  }

  function normFlags(s) {
    return String(s || "").trim().replace(/\s+/g, " ");
  }

  function applyToggleBrowser(curFlags, opts, chosen) {
    var cur = normFlags(curFlags);
    var nonEmpty = (opts || []).filter(function (o) { return String(o || "").trim().length > 0; })
      .sort(function (a, b) { return b.length - a.length; });
    nonEmpty.forEach(function (o) {
      var esc = o.trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      cur = cur.replace(new RegExp("(^|\\s)" + esc + "(?=\\s|$)", "g"), " ");
    });
    cur = normFlags(cur);
    if (chosen && String(chosen).trim()) cur = normFlags(cur + " " + String(chosen).trim());
    return cur;
  }

  function runMatrixBatchPromise(title, symbol, lang, source, cells) {
    return fetch("/api/v1/playground_matrix", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ title: title, symbol: symbol, lang: lang, source: source, cells: cells })
    }).then(function (r) { return r.json(); }).then(function (d) {
      if (!d || !d.ok || !d.matrix) throw new Error((d && d.error) || "Matrix submission rejected");
      var mx = d.matrix;
      if (mx.status === "done" || mx.status === "error") return mx;
      return new Promise(function (resolve, reject) {
        var tries = 0;
        function poll() {
          if (bisectAbort) { reject(new Error("Bisection stopped by user.")); return; }
          tries += 1;
          fetch("/api/v1/playground_matrix/" + encodeURIComponent(mx.id), { credentials: "same-origin" })
            .then(function (r2) { return r2.json(); })
            .then(function (d2) {
              if (!d2 || !d2.ok || !d2.matrix) { reject(new Error("Failed polling matrix")); return; }
              if (d2.matrix.status === "done" || d2.matrix.status === "error") { resolve(d2.matrix); return; }
              if (tries >= 90) { reject(new Error("Timed out waiting for compiler farm")); return; }
              setTimeout(poll, 700);
            }).catch(reject);
        }
        setTimeout(poll, 450);
      });
    });
  }

  function renderBisectProgress(tc, targetLines, trace, best, totalCompiles) {
    if (!outBox) return;
    outBox.textContent = "";
    var bar = mk("div", "pg-res-bar");
    var left = mk("div", "pg-res-meta");
    left.appendChild(mk("span", "pill sec", tc));
    left.appendChild(mk("span", "pill ok", "0 TARGET ASM BYTES UPLOADED"));
    left.appendChild(mk("span", "pill " + (best.pct >= 100 ? "ok" : (best.pct >= 85 ? "cert" : "warn")),
      "BEST " + best.pct + "% · " + best.diffRows + " DIFF ROWS"));
    left.appendChild(mk("span", "pill sec", totalCompiles + " COMPILES"));
    bar.appendChild(left);

    var right = mk("div", "pg-res-actions");
    var openAb = mk("button", "btn sm", "Open in A vs B →");
    openAb.type = "button";
    openAb.addEventListener("click", function () {
      setMode("ab");
      if (tcSel) tcSel.value = tc;
      if (symIn && biSymIn) symIn.value = biSymIn.value;
      if (flagsA && trace.length) flagsA.value = trace[0].flags;
      if (flagsB) flagsB.value = best.flags;
      if (srcA && biSrcIn) srcA.value = biSrcIn.value;
      if (sameChk) { sameChk.checked = true; syncSameSource(); }
    });
    right.appendChild(openAb);
    bar.appendChild(right);
    outBox.appendChild(bar);

    // Winning flags banner
    var winCard = mk("div", "card");
    var wh = mk("header");
    wh.appendChild(mk("h3", "", "Best Discovered Flags (" + best.pct + "%)"));
    wh.appendChild(mk("span", "pill " + (best.pct >= 100 ? "ok" : "cert"), best.pct >= 100 ? "EXACT MATCH" : "BEST CANDIDATE"));
    winCard.appendChild(wh);
    var wb = mk("div", "body");
    wb.appendChild(mk("pre", "code mono", best.flags));
    winCard.appendChild(wb);
    outBox.appendChild(winCard);

    // Bisection trace table
    var trCard = mk("div", "card");
    var th = mk("header");
    th.appendChild(mk("h3", "", "Bisection Trace (" + trace.length + " step" + (trace.length === 1 ? "" : "s") + ")"));
    trCard.appendChild(th);
    var tb = mk("div", "body");
    var tw = mk("div", "tablewrap");
    var tbl = mk("table", "grid");
    var thead = doc.createElement("thead");
    var hr = doc.createElement("tr");
    ["Round", "Action", "Toggle", "Score", "Diff", "Flags"].forEach(function (h) { hr.appendChild(mk("th", "", h)); });
    thead.appendChild(hr);
    tbl.appendChild(thead);
    var tbody = doc.createElement("tbody");
    trace.forEach(function (st) {
      var tr = doc.createElement("tr");
      tr.appendChild(mk("td", "mono", "R" + st.round));
      tr.appendChild(mk("td", "", st.action));
      tr.appendChild(mk("td", "mono small", st.toggle || "—"));
      var scTd = doc.createElement("td");
      scTd.appendChild(mk("span", "pill " + (st.pct >= 100 ? "ok" : (st.delta > 0 ? "cert" : "sec")),
        st.pct + "%" + (st.delta > 0 ? (" (+" + st.delta.toFixed(1) + "%)") : "")));
      tr.appendChild(scTd);
      tr.appendChild(mk("td", "mono", String(st.diffRows)));
      tr.appendChild(mk("td", "mono small", st.flags));
      tbody.appendChild(tr);
    });
    tbl.appendChild(tbody);
    tw.appendChild(tbl);
    tb.appendChild(tw);
    trCard.appendChild(tb);
    outBox.appendChild(trCard);

    // Local side-by-side aligned diff (Target vs Best Candidate)
    if (best.insns && best.insns.length) {
      var diffCard = mk("div", "card");
      var dh = mk("header");
      dh.appendChild(mk("h3", "", "Local Aligned Diff (Target ASM vs Best Flags)"));
      dh.appendChild(mk("span", "pill ok", "COMPUTED IN BROWSER"));
      diffCard.appendChild(dh);
      var db = mk("div", "body");
      var al = simpleAlignDiff(targetLines, best.insns.map(function (x) { return String(x || "").trim().toLowerCase().replace(/\s+/g, " "); }));
      var lines = al.rows.slice(0, 60).map(function (r) {
        var mark = r.kind === "same" ? " " : (r.kind === "changed" ? "~" : (r.kind === "only_a" ? "-" : "+"));
        var aPad = (r.a || "");
        while (aPad.length < 34) aPad += " ";
        return mark + " " + aPad + " | " + (r.b || "");
      });
      db.appendChild(mk("pre", "code mono small", lines.join("\n")));
      diffCard.appendChild(db);
      outBox.appendChild(diffCard);
    }
  }

  function triggerBisectRun() {
    if (!biTcSel || !biSrcIn || !biTargetIn) return;
    stopPolling();
    var tc = biTcSel.value;
    var sym = (biSymIn && biSymIn.value.trim()) || "probe_fn";
    var lang = (biLangSel && biLangSel.value) || "";
    var src = biSrcIn.value || "";
    var targetLines = cleanTargetAsmLines(biTargetIn.value);
    if (!src.trim()) { setBiStatus("Enter a clean-room C/C++ source snippet first.", "bad"); return; }
    if (!targetLines.length) { setBiStatus("Paste local target assembly lines on the right first (never uploaded).", "bad"); return; }

    var prof = resolveBisectProfile(tc);
    var groups = (prof.groups || []).slice();
    var extraRaw = (biExtraIn && biExtraIn.value.trim()) || "";
    if (extraRaw) {
      extraRaw.split(",").forEach(function (part, idx) {
        var s = part.trim();
        if (!s) return;
        if (s.indexOf("|") >= 0) groups.unshift(["custom" + (idx + 1), s.split("|").map(function (x) { return x.trim(); })]);
        else groups.unshift(["custom" + (idx + 1), ["", s]]);
      });
    }

    var startFlags = normFlags((biBaseFlagsIn && biBaseFlagsIn.value) || prof.base_flags || "");
    var maxRounds = parseInt((biRoundsSel && biRoundsSel.value) || "3", 10) || 3;
    bisectAbort = false;
    if (biRunBtn) biRunBtn.disabled = true;
    if (biStopBtn) biStopBtn.hidden = false;

    var cache = {};
    var trace = [];
    var totalCompiles = 0;

    function evalCandidates(cands) {
      var toRun = [];
      var seenBatch = {};
      cands.forEach(function (c) {
        var fl = normFlags(c.flags);
        if (!fl || seenBatch[fl] || cache[fl]) return;
        seenBatch[fl] = true;
        toRun.push({ label: (c.group + ":" + (c.toggle || "off")).slice(0, 48), toolchain: tc, flags: fl });
      });
      if (!toRun.length) return Promise.resolve();
      // Matrix requires >=2 cells; if 1 cell, pair with startFlags or duplicate harmlessly
      var batches = [];
      for (var i = 0; i < toRun.length; i += 8) {
        var ch = toRun.slice(i, i + 8);
        if (ch.length === 1) ch.push({ label: ch[0].label + " (dup)", toolchain: tc, flags: ch[0].flags });
        batches.push(ch);
      }
      var chain = Promise.resolve();
      batches.forEach(function (batch, bIdx) {
        chain = chain.then(function () {
          if (bisectAbort) throw new Error("Bisection stopped by user.");
          totalCompiles += batch.length;
          setBiStatus("Compiling batch " + (bIdx + 1) + "/" + batches.length + " (" + batch.length + " flag variants on air-gapped farm; 0 target ASM sent)...", "warn");
          return runMatrixBatchPromise("Bisect " + tc, sym, lang, src, batch).then(function (mx) {
            (mx.cells || []).forEach(function (cell) {
              var fl = normFlags(cell.flags);
              var insns = (cell.result && cell.result.a_instructions) || [];
              // A cell whose compiler dropped a flag holds the code of other flags: it gets no score.
              if (cell.status === "done" && insns.length && !cell.result.not_measured) {
                var sc = scoreTargetLocally(targetLines, insns);
                var al = simpleAlignDiff(targetLines, insns.map(function (x) { return String(x || "").trim().toLowerCase().replace(/\s+/g, " "); }));
                cache[fl] = { flags: fl, ok: true, pct: sc ? sc.pct : 0, diffRows: al.diff_rows, insns: insns };
              } else {
                cache[fl] = { flags: fl, ok: false, pct: 0, diffRows: targetLines.length, insns: [] };
              }
            });
          });
        });
      });
      return chain;
    }

    // Round 0: evaluate baseline + opt-level sweep together in one fast batch
    var r0Cands = [{ group: "baseline", toggle: startFlags, flags: startFlags }];
    if (groups.length) {
      groups[0][1].forEach(function (opt) {
        var fl = applyToggleBrowser(startFlags, groups[0][1], opt);
        if (fl !== startFlags) r0Cands.push({ group: groups[0][0], toggle: opt || "(none)", flags: fl });
      });
    }

    var best = { flags: startFlags, pct: 0, diffRows: targetLines.length, insns: [] };

    evalCandidates(r0Cands).then(function () {
      var baseRec = cache[startFlags] || best;
      best = baseRec;
      trace.push({ round: 0, action: "baseline", toggle: startFlags, flags: startFlags, pct: baseRec.pct, diffRows: baseRec.diffRows, delta: 0 });
      // Pick best from initial opt sweep too
      r0Cands.forEach(function (c) {
        var rec = cache[normFlags(c.flags)];
        if (rec && rec.ok && (rec.pct > best.pct || (rec.pct === best.pct && rec.diffRows < best.diffRows))) {
          var dlt = rec.pct - best.pct;
          best = rec;
          trace.push({ round: 0, action: "adopt", toggle: c.group + ":" + c.toggle, flags: rec.flags, pct: rec.pct, diffRows: rec.diffRows, delta: dlt });
        }
      });
      renderBisectProgress(tc, targetLines, trace, best, totalCompiles);

      var roundNum = 1;
      function nextRound() {
        if (bisectAbort || best.pct >= 100 || roundNum > maxRounds) {
          setBiStatus(best.pct >= 100 ? ("EXACT MATCH (100%) — " + best.flags) : ("Converged at " + best.pct + "% — " + best.flags), best.pct >= 100 ? "ok" : "cert");
          if (biRunBtn) biRunBtn.disabled = false;
          if (biStopBtn) biStopBtn.hidden = true;
          return;
        }
        var neighbors = [];
        groups.forEach(function (g) {
          g[1].forEach(function (opt) {
            var fl = applyToggleBrowser(best.flags, g[1], opt);
            if (fl && fl !== best.flags && !cache[fl]) {
              neighbors.push({ group: g[0], toggle: opt || "(none)", flags: fl });
            }
          });
        });
        // Limit each round to 8 cells for crisp interactive turnaround
        neighbors = neighbors.slice(0, 8);
        if (!neighbors.length) {
          setBiStatus("Converged at " + best.pct + "% — " + best.flags, "ok");
          if (biRunBtn) biRunBtn.disabled = false;
          if (biStopBtn) biStopBtn.hidden = true;
          return;
        }
        var curR = roundNum;
        roundNum += 1;
        evalCandidates(neighbors).then(function () {
          var improved = null;
          neighbors.forEach(function (c) {
            var rec = cache[normFlags(c.flags)];
            if (!rec || !rec.ok) return;
            var ref = improved ? improved.rec : best;
            if (rec.pct > ref.pct || (rec.pct === ref.pct && rec.diffRows < ref.diffRows)) {
              improved = { cand: c, rec: rec };
            }
          });
          if (improved) {
            var dlt = improved.rec.pct - best.pct;
            best = improved.rec;
            trace.push({ round: curR, action: "adopt", toggle: improved.cand.group + ":" + improved.cand.toggle, flags: best.flags, pct: best.pct, diffRows: best.diffRows, delta: dlt });
            renderBisectProgress(tc, targetLines, trace, best, totalCompiles);
            nextRound();
          } else {
            trace.push({ round: curR, action: "converged", toggle: "—", flags: best.flags, pct: best.pct, diffRows: best.diffRows, delta: 0 });
            renderBisectProgress(tc, targetLines, trace, best, totalCompiles);
            setBiStatus("Converged at " + best.pct + "% (" + best.diffRows + " diff rows) — " + best.flags, best.pct >= 85 ? "ok" : "warn");
            if (biRunBtn) biRunBtn.disabled = false;
            if (biStopBtn) biStopBtn.hidden = true;
          }
        }).catch(function (err) {
          setBiStatus("Bisector stopped: " + err.message, "bad");
          if (biRunBtn) biRunBtn.disabled = false;
          if (biStopBtn) biStopBtn.hidden = true;
        });
      }
      nextRound();
    }).catch(function (err) {
      setBiStatus("Bisector error: " + err.message, "bad");
      if (biRunBtn) biRunBtn.disabled = false;
      if (biStopBtn) biStopBtn.hidden = true;
    });
  }

  if (biRunBtn) biRunBtn.addEventListener("click", triggerBisectRun);
  if (biStopBtn) biStopBtn.addEventListener("click", function () { bisectAbort = true; });
  if (biTcSel) {
    biTcSel.addEventListener("change", function () {
      var prof = resolveBisectProfile(biTcSel.value);
      if (biBaseFlagsIn) biBaseFlagsIn.value = prof.base_flags || "";
    });
  }
  enableTabKey(biSrcIn, triggerBisectRun);

  // Boot: load presets + live worker availability, then honor ?matrix=, ?job=, ?claim=, or ?tpl=
  fetch("/api/v1/playground_presets", { credentials: "same-origin" })
    .then(function (r) { return r.json(); })
    .then(function (d) {
      var presets = (d && d.presets) || [];
      var mxPresets = (d && d.matrix_presets) || [];
      bisectProfiles = (d && d.bisect_profiles) || {};
      orderedPresets = presets;
      var onlineSet = {};
      ((d && d.online_compilers) || []).forEach(function (id) { onlineSet[id.toLowerCase()] = true; });
      onlineMap = onlineSet;
      var anyWorkers = Object.keys(onlineSet).length > 0;
      anyLiveWorkers = anyWorkers;

      if (tcSel) tcSel.textContent = "";
      if (biTcSel) biTcSel.textContent = "";
      if (presetBar) presetBar.textContent = "";
      if (mxPresetsBar) mxPresetsBar.textContent = "";

      presets.forEach(function (p) {
        presetsByTc[p.toolchain] = p;
        if (tcSel) {
          var opt = doc.createElement("option");
          opt.value = p.toolchain;
          var isOn = !anyWorkers || Boolean(onlineSet[p.toolchain.toLowerCase()]);
          opt.textContent = p.toolchain + " — " + p.label + (anyWorkers ? (isOn ? " [ONLINE]" : " [OFFLINE]") : "");
          tcSel.appendChild(opt);
        }
        if (biTcSel) {
          var optB = doc.createElement("option");
          optB.value = p.toolchain;
          var isOnB = !anyWorkers || Boolean(onlineSet[p.toolchain.toLowerCase()]);
          optB.textContent = p.toolchain + " — " + p.label + (anyWorkers ? (isOnB ? " [ONLINE]" : " [OFFLINE]") : "");
          biTcSel.appendChild(optB);
        }
        if (presetBar) {
          var b = mk("button", "btn sm", p.label.split(" (")[0]);
          b.type = "button";
          b.setAttribute("data-pg-preset", p.toolchain);
          b.setAttribute("aria-pressed", "false");
          b.addEventListener("click", function () { applyPreset(p.toolchain, true); });
          presetBar.appendChild(b);
        }
      });

      mxPresets.forEach(function (mp) {
        mxPresetsById[mp.id] = mp;
        if (mxPresetsBar) {
          var mb = mk("button", "btn sm", mp.label);
          mb.type = "button";
          mb.setAttribute("data-mx-preset", mp.id);
          mb.setAttribute("aria-pressed", "false");
          mb.addEventListener("click", function () { applyMatrixPreset(mp.id, true); });
          mxPresetsBar.appendChild(mb);
        }
      });
      if (mxPresets.length) applyMatrixPreset(mxPresets[0].id, false);
      if (biTcSel && presets.length) {
        biTcSel.value = presets[0].toolchain;
        var bprof = resolveBisectProfile(biTcSel.value);
        if (biBaseFlagsIn) biBaseFlagsIn.value = bprof.base_flags || "";
      }

      var params = new URLSearchParams(window.location.search);
      var matrixQ = params.get("matrix");
      var modeQ = params.get("mode");
      var jobQ = params.get("job");
      var claimQ = params.get("claim");
      var tplQ = params.get("tpl");

      if (matrixQ) {
        setMode("matrix");
        if (presets.length) applyPreset(presets[0].toolchain, false);
        setMxStatus("Loading shared matrix " + matrixQ + "...", "muted");
        fetch("/api/v1/playground_matrix/" + encodeURIComponent(matrixQ), { credentials: "same-origin" })
          .then(function (r) { return r.json(); })
          .then(function (md) {
            if (md && md.ok && md.matrix) {
              applyMatrixObj(md.matrix);
              renderMatrix(md.matrix);
              if (md.matrix.status === "done" || md.matrix.status === "error") {
                setMxStatus("Loaded shared matrix " + md.matrix.id, md.matrix.status === "done" ? "ok" : "bad");
              } else {
                pollMatrix(md.matrix.id, Date.now());
              }
            } else {
              setMxStatus("Matrix not found; loaded default matrix preset.", "warn");
            }
          })
          .catch(function () {});
      } else if (jobQ) {
        setStatus("Loading shared playground job " + jobQ + "...", "muted");
        fetch("/api/v1/playground_job/" + encodeURIComponent(jobQ), { credentials: "same-origin" })
          .then(function (r) { return r.json(); })
          .then(function (jd) {
            if (jd && jd.ok && jd.job) {
              applyJobRequest(jd.job);
              if (jd.job.status === "done" || jd.job.status === "error") {
                renderJob(jd.job, true);
                setStatus("Loaded shared compile " + jd.job.id, jd.job.status === "done" ? "ok" : "bad");
              } else {
                pollJob(jd.job.id, Date.now());
              }
            } else {
              applyPreset("x64/msvc-17.00", false);
              setStatus("Job not found; loaded default preset.", "warn");
            }
          })
          .catch(function () { applyPreset("x64/msvc-17.00", false); });
      } else if (claimQ) {
        setStatus("Loading synthetic probe from claim " + claimQ + "...", "muted");
        fetch("/api/v1/get_claim", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ id: claimQ })
        })
          .then(function (r) { return r.json(); })
          .then(function (cd) {
            var cl = cd && cd.claim;
            var pr = cl && cl.probe;
            if (pr && pr.mode === "synthetic") {
              applyJobRequest({ probe: pr });
              setStatus("Loaded clean-room probe from " + cl.id + " (" + pr.toolchain + ") — edit & click Compile A vs B.", "ok");
            } else {
              applyPreset("x64/msvc-17.00", false);
              setStatus("Claim " + claimQ + " has no synthetic probe; loaded default preset.", "warn");
            }
          })
          .catch(function () { applyPreset("x64/msvc-17.00", false); });
      } else if (tplQ && presetsByTc[tplQ]) {
        applyPreset(tplQ, true);
      } else if (modeQ === "matrix") {
        setMode("matrix");
        if (presets.length) applyPreset(presets[0].toolchain, false);
      } else if (modeQ === "bisect") {
        setMode("bisect");
        if (presets.length) applyPreset(presets[0].toolchain, false);
      } else if (presets.length) {
        applyPreset(presets[0].toolchain, false);
      }
    })
    .catch(function () {
      setStatus("Could not load compiler presets.", "bad");
    });
})();
