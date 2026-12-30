/* Progressive enhancement for The Open Decompilation Library (strict CSP: script-src 'self').
   Zero external CDN deps: Pi Hub en-GB count-up, Light/Dark + Density switches, sortable tables,
   and Ctrl+K Quick-Jump palette enhanced with vendored Fuse.js 7.5.0 fuzzy search. */
(function () {
  "use strict";
  var doc = document;
  var root = doc.documentElement;
  var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function setCookie(name, val) {
    doc.cookie = name + "=" + encodeURIComponent(val) + "; path=/; max-age=31536000; SameSite=Lax";
  }

  // ------------------------------------------------------------------ Palette switcher (Glacier / Steel / Copper)
  function normTheme(t) {
    return (t === "glacier" || t === "steel" || t === "copper") ? t : "glacier";
  }
  function applyTheme(t) {
    var nt = normTheme(t);
    root.setAttribute("data-theme", nt);
    try { localStorage.setItem("odl_theme", nt); } catch (_) {}
    setCookie("odl_theme", nt);
    doc.querySelectorAll("[data-set-theme]").forEach(function (b) {
      b.setAttribute("aria-pressed", String(b.getAttribute("data-set-theme") === nt));
    });
    try {
      window.dispatchEvent(new CustomEvent("odl-theme-change", { detail: { theme: nt } }));
    } catch (_) {}
  }
  doc.querySelectorAll("[data-set-theme]").forEach(function (b) {
    b.addEventListener("click", function () { applyTheme(b.getAttribute("data-set-theme")); });
  });

  // ------------------------------------------------------------------ Pi Hub en-GB animated numerals (620ms cubic ease-out)
  function animateNum(node, target, decimals, suffix, origText) {
    if (!isFinite(target) || target <= 0 || reduced || doc.hidden) return;
    var start = null, ms = 620;
    var fmt = new Intl.NumberFormat("en-GB", { minimumFractionDigits: decimals, maximumFractionDigits: decimals });
    function frame(t) {
      if (start === null) start = t;
      var p = Math.min(1, (t - start) / ms);
      var eased = 1 - Math.pow(1 - p, 3);
      var val = target * eased;
      node.textContent = fmt.format(decimals ? val : Math.round(val)) + suffix;
      if (p < 1) requestAnimationFrame(frame);
      else node.textContent = origText;
    }
    node.textContent = fmt.format(0) + suffix;
    requestAnimationFrame(frame);
    setTimeout(function () { node.textContent = origText; }, ms + 150);
  }
  var numRe = /^(\d{1,3}(?:,\d{3})*|\d+)(?:\.(\d+))?(%|\s*(?:[KMGT]?B))?$/;
  doc.querySelectorAll(".statcard .big:not(.long)").forEach(function (node) {
    var text = node.textContent.trim();
    var m = numRe.exec(text);
    if (!m) return;
    var target = parseFloat(m[1].replace(/,/g, "") + (m[2] ? "." + m[2] : ""));
    var decimals = m[2] ? m[2].length : 0;
    animateNum(node, target, decimals, m[3] || "", text);
  });

  // ------------------------------------------------------------------ Sortable tables (table[data-sort])
  doc.querySelectorAll("table[data-sort]").forEach(function (tbl) {
    var ths = tbl.querySelectorAll("thead th");
    ths.forEach(function (th, idx) {
      th.addEventListener("click", function () {
        var asc = th.getAttribute("data-dir") !== "asc";
        ths.forEach(function (x) { x.removeAttribute("data-dir"); });
        th.setAttribute("data-dir", asc ? "asc" : "desc");
        var tb = tbl.querySelector("tbody");
        var rows = Array.prototype.slice.call(tb.querySelectorAll("tr"));
        var kind = th.getAttribute("data-kind") || "text";
        rows.sort(function (a, b) {
          var ca = a.children[idx], cb = b.children[idx];
          var va = (ca && (ca.getAttribute("data-v") || ca.textContent.trim())) || "";
          var vb = (cb && (cb.getAttribute("data-v") || cb.textContent.trim())) || "";
          if (kind === "num") return asc ? (parseFloat(va) || 0) - (parseFloat(vb) || 0) : (parseFloat(vb) || 0) - (parseFloat(va) || 0);
          return asc ? va.localeCompare(vb) : vb.localeCompare(va);
        });
        rows.forEach(function (r) { tb.appendChild(r); });
      });
    });
  });

  // ------------------------------------------------------------------ Ctrl+K / '/' Fuzzy Quick-Jump Palette (Fuse.js 7.5.0)
  var dlg = doc.getElementById("odl-palette");
  var pinput = doc.getElementById("odl-pinput");
  var plist = doc.getElementById("odl-plist");
  var pcount = doc.getElementById("odl-pcount");
  var itemsCache = null;
  var fuseInst = null;
  var selIdx = 0;
  var curHits = [];

  var KIND_LABELS = {
    page: "tool",
    project: "project",
    claim: "claim",
    toolchain: "compiler",
    middleware: "sdk",
    roadmap: "roadmap",
    "c2-pass": "c2 pass",
    pass: "pass",
    search: "search"
  };

  function setSelected(n) {
    if (!plist || !curHits.length) return;
    selIdx = Math.max(0, Math.min(curHits.length - 1, n));
    var links = plist.querySelectorAll("a");
    links.forEach(function (a, i) {
      if (i === selIdx) {
        a.classList.add("sel");
        a.scrollIntoView({ block: "nearest" });
      } else {
        a.classList.remove("sel");
      }
    });
  }

  function matchItems(q) {
    var needle = (q || "").trim();
    var out = [];
    var seen = new Set();
    function add(it) {
      if (!it || !it.href || !/^\/[^/]/.test(it.href) || seen.has(it.href)) return;
      seen.add(it.href);
      out.push(it);
    }
    if (!needle) {
      (itemsCache || []).slice(0, 16).forEach(add);
      return out;
    }
    // Shortcut: "42" or "L42" jumps directly to L0042
    var m = /^l?(\d{1,9})$/i.exec(needle);
    if (m && itemsCache) {
      var id = "L" + m[1].padStart(4, "0");
      var exact = itemsCache.find(function (i) { return i.kind === "claim" && i.title.indexOf(id + ":") === 0; });
      if (exact) add(exact);
    }
    if (fuseInst) {
      fuseInst.search(needle, { limit: 24 }).forEach(function (r) { add(r.item); });
    } else if (itemsCache) {
      var low = needle.toLowerCase();
      itemsCache.forEach(function (it) {
        if ((it.title + " " + it.sub + " " + it.kind).toLowerCase().indexOf(low) !== -1) add(it);
      });
    }
    out = out.slice(0, 15);
    out.push({ kind: "search", title: 'Full-text search for "' + needle + '"', sub: "FTS5", href: "/search?q=" + encodeURIComponent(needle) });
    return out;
  }

  function renderPalette(q) {
    if (!plist) return;
    curHits = matchItems(q);
    selIdx = 0;
    plist.textContent = "";
    if (pcount) {
      if (!(q || "").trim()) pcount.textContent = curHits.length + " quick tools";
      else pcount.textContent = curHits.length + " result" + (curHits.length === 1 ? "" : "s");
    }
    if (!curHits.length) {
      var li = doc.createElement("li");
      li.className = "empty";
      li.textContent = "No matching projects, sections, or claims.";
      plist.appendChild(li);
      return;
    }
    curHits.forEach(function (it, i) {
      var li = doc.createElement("li");
      var a = doc.createElement("a");
      a.href = it.href;
      if (i === 0) a.className = "sel";
      var main = doc.createElement("span");
      main.className = "pal-main";
      var title = doc.createElement("span");
      title.className = "pal-title";
      title.textContent = it.title;
      main.appendChild(title);
      if (it.sub) {
        var sub = doc.createElement("span");
        sub.className = "pal-sub";
        sub.textContent = it.sub;
        main.appendChild(sub);
      }
      var right = doc.createElement("span");
      var k = String(it.kind || "item");
      right.className = "pal-kind k-" + k.replace(/[^a-z0-9-]/g, "");
      right.textContent = KIND_LABELS[k] || k;
      a.appendChild(main);
      a.appendChild(right);
      a.addEventListener("mousemove", function () { setSelected(i); });
      li.appendChild(a);
      plist.appendChild(li);
    });
  }

  function openPalette() {
    if (!dlg || !dlg.showModal) return;
    dlg.showModal();
    if (pinput) { pinput.value = ""; pinput.focus(); }
    if (itemsCache) {
      renderPalette("");
    } else {
      Promise.all([
        fetch("/jump.json", { credentials: "same-origin" }).then(function (r) { return r.json(); }),
        import("/static/vendor/fuse-7.5.0.mjs").catch(function () { return null; })
      ]).then(function (both) {
        itemsCache = (both[0] && both[0].items) || [];
        var fuseMod = both[1];
        if (fuseMod && fuseMod.default) {
          fuseInst = new fuseMod.default(itemsCache, {
            keys: [{ name: "title", weight: 2 }, { name: "sub", weight: 1 }, { name: "kind", weight: 0.6 }],
            threshold: 0.35, ignoreLocation: true, minMatchCharLength: 2
          });
        }
        renderPalette(pinput ? pinput.value : "");
      }).catch(function () {});
    }
  }

  doc.querySelectorAll("[data-open-palette]").forEach(function (b) {
    b.addEventListener("click", openPalette);
  });
  window.addEventListener("odl-open-palette", openPalette);
  if (pinput) {
    pinput.addEventListener("input", function () { renderPalette(pinput.value); });
    pinput.addEventListener("keydown", function (e) {
      if (e.key === "ArrowDown") { e.preventDefault(); setSelected(selIdx + 1); }
      else if (e.key === "ArrowUp") { e.preventDefault(); setSelected(selIdx - 1); }
      else if (e.key === "Enter") {
        e.preventDefault();
        if (curHits[selIdx]) window.location.href = curHits[selIdx].href;
      }
    });
  }
  if (dlg) {
    dlg.addEventListener("click", function (e) { if (e.target === dlg) dlg.close(); });
  }
  doc.addEventListener("keydown", function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openPalette();
    } else if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test((doc.activeElement || {}).tagName || "")) {
      e.preventDefault();
      openPalette();
    }
  });

  // ------------------------------------------------------------------ Primary tabs: on a phone the row scrolls, so bring the current tab into view
  var navViews = doc.querySelector("nav.views");
  var navCur = navViews && navViews.querySelector('a[aria-current="page"]');
  if (navCur && navViews.scrollWidth > navViews.clientWidth) {
    navViews.scrollLeft = Math.max(0, navCur.offsetLeft - 16);
  }

  // ------------------------------------------------------------------ Claim wall (home page): one square per claim, grouped by compiler
  var wall = doc.getElementById("odl-claim-wall");
  var wallFilterText = null;
  if (wall) {
    var wallBody = doc.getElementById("odl-wall-body");
    var wallCount = doc.getElementById("odl-wall-count");
    var rdEye = doc.getElementById("odl-rd-eyebrow");
    var rdTitle = doc.getElementById("odl-rd-title");
    var rdFix = doc.getElementById("odl-rd-fix");
    var rdOpen = doc.getElementById("odl-rd-open");
    var rdPrev = doc.getElementById("odl-rd-prev");
    var rdNext = doc.getElementById("odl-rd-next");
    var wallGroups = Array.prototype.slice.call(wallBody.querySelectorAll(".wg")).map(function (g) {
      return {
        el: g,
        slug: g.getAttribute("data-wall-group") || "",
        ct: g.querySelector(".wg-ct"),
        cells: Array.prototype.slice.call(g.querySelectorAll(".wg-cells a"))
      };
    });
    var wallCells = [];
    var wallTotal = 0;      // a retired rule keeps its square, but no number includes it
    wallGroups.forEach(function (g) {
      g.total = 0;
      g.cells.forEach(function (a) {
        a._g = g;
        a._counts = !a.classList.contains("x");
        if (a._counts) g.total++;
        wallCells.push(a);
      });
      wallTotal += g.total;
    });
    var wallData = null;      // id -> [title, fix, isa, kit, sections], from /wall.json on first use
    var wallLoading = false;
    var activeCell = wallBody.querySelector(".wg-cells a.cur") || wallCells[0] || null;
    var litSym = "";
    var litText = "";
    var touchOnly = window.matchMedia && window.matchMedia("(hover: none)").matches;
    var wallHint = doc.getElementById("odl-wall-hint");
    if (touchOnly && wallHint) wallHint.textContent = "One square is one claim. Tap to preview, tap again to open.";

    var cellId = function (a) { return (a.getAttribute("href") || "").slice(7); };
    var fmtN = function (n) { return n.toLocaleString("en-GB"); };
    var pill = function (text, cls) {
      var sp = doc.createElement("span");
      sp.className = "pill" + (cls ? " " + cls : "");
      sp.textContent = text;
      return sp;
    };

    var showCell = function (a) {
      if (!a) return;
      var cid = cellId(a);
      var d = wallData && wallData[cid];
      if (rdEye) {
        rdEye.textContent = "";
        var idSpan = doc.createElement("strong");
        idSpan.textContent = cid;
        rdEye.appendChild(idSpan);
        if (a.classList.contains("d")) rdEye.appendChild(pill("DISPUTED", "bad"));
        else if (a.classList.contains("v")) rdEye.appendChild(pill(d && d[3] ? "VERIFIED · " + d[3] : "VERIFIED", "cert"));
        else rdEye.appendChild(pill("PENDING"));
        var secList = (d && d[4] && d[4].length) ? d[4] : [a._g.slug];
        if (secList[0]) rdEye.appendChild(pill(secList[0]));
      }
      if (rdTitle) rdTitle.textContent = d ? d[0] : "Claim " + cid;
      if (rdFix) rdFix.textContent = d ? (d[1] || "Open the claim to inspect the clean-room A/B compiler probe and its checks.") : "";
      if (rdOpen) rdOpen.setAttribute("href", a.getAttribute("href") || "/catalog");
      if (d) a.setAttribute("aria-label", cid + ": " + d[0]);
    };

    var loadWallData = function () {
      if (wallData || wallLoading) return;
      wallLoading = true;
      fetch("/wall.json", { credentials: "same-origin" })
        .then(function (r) { return r.json(); })
        .then(function (j) {
          wallData = (j && j.claims) || {};
          wallCells.forEach(function (a) { a._hay = null; });
          showCell(activeCell);
          if (litText) applyLit();
        })
        .catch(function () { wallLoading = false; });
    };

    var selectCell = function (a, focusIt) {
      if (!a) return;
      if (activeCell && activeCell !== a) {
        activeCell.classList.remove("cur");
        activeCell.setAttribute("tabindex", "-1");
      }
      activeCell = a;
      a.classList.add("cur");
      a.setAttribute("tabindex", "0");
      loadWallData();
      showCell(a);
      if (focusIt) {
        a.focus();
        if (a.scrollIntoView) a.scrollIntoView({ block: "nearest", inline: "nearest" });
      }
    };

    var cellHay = function (a) {
      if (a._hay == null) {
        var cid = cellId(a);
        var d = wallData && wallData[cid];
        a._hay = (cid + " " + (a.getAttribute("data-s") || "") + " " + a._g.slug +
          (d ? " " + d[0] + " " + d[1] + " " + d[2] + " " + d[4].join(" ") : "")).toLowerCase();
      }
      return a._hay;
    };

    var applyLit = function () {
      var active = !!(litSym || litText);
      var lit = 0;
      wallGroups.forEach(function (g) {
        var gn = 0;
        var any = false;
        g.cells.forEach(function (a) {
          var ok = active;
          if (ok && litSym) ok = (" " + (a.getAttribute("data-s") || "") + " ").indexOf(" " + litSym + " ") !== -1;
          if (ok && litText) ok = cellHay(a).indexOf(litText) !== -1;
          a.classList.toggle("on", ok);
          if (ok) any = true;
          if (ok && a._counts) gn++;
        });
        if (g.ct) {
          g.ct.textContent = "";
          var b = doc.createElement("b");
          b.textContent = fmtN(active ? gn : g.total);
          g.ct.appendChild(b);
          if (active) g.ct.appendChild(doc.createTextNode(" / " + fmtN(g.total)));
        }
        g.el.classList.toggle("dim", active && !any);
        lit += gn;
      });
      wallBody.classList.toggle("lit", active);
      if (wallCount) wallCount.textContent = active ? fmtN(lit) + " of " + fmtN(wallTotal) + " lit" : "";
    };

    // Left/Right and the readout's arrows walk the lit claims while a filter is on, else every claim.
    var stepCell = function (delta, focusIt) {
      var pool = (litSym || litText) ? wallCells.filter(function (a) { return a.classList.contains("on"); }) : wallCells;
      if (!pool.length) return;
      var i = pool.indexOf(activeCell);
      var ni = i < 0 ? (delta > 0 ? 0 : pool.length - 1) : (i + delta + pool.length) % pool.length;
      selectCell(pool[ni], focusIt);
    };

    // Up/Down move by screen row inside a compiler group, then on to the next group.
    var rowStep = function (a, down) {
      var g = a._g;
      var r0 = a.getBoundingClientRect();
      var best = null, bestRow = 0, bestDx = 0;
      g.cells.forEach(function (c) {
        var r = c.getBoundingClientRect();
        var dy = down ? r.top - r0.top : r0.top - r.top;
        if (dy < 1) return;
        var dx = Math.abs(r.left - r0.left);
        if (!best || dy < bestRow - 0.5 || (Math.abs(dy - bestRow) <= 0.5 && dx < bestDx)) {
          best = c; bestRow = dy; bestDx = dx;
        }
      });
      if (best) return best;
      var gi = wallGroups.indexOf(g) + (down ? 1 : -1);
      var ng = wallGroups[gi];
      if (!ng || !ng.cells.length) return null;
      return down ? ng.cells[0] : ng.cells[ng.cells.length - 1];
    };

    wallBody.addEventListener("mouseover", function (e) {
      var a = e.target.closest && e.target.closest(".wg-cells a");
      if (a) selectCell(a, false);
    });
    wallBody.addEventListener("focusin", function (e) {
      var a = e.target.closest && e.target.closest(".wg-cells a");
      if (a && a !== activeCell) selectCell(a, false);
      else if (a) loadWallData();
    });
    // On touch screens the first tap picks the square and the second opens it. A tap also sends mouseover and focusin,
    // which pick the square before the click arrives, so the square that was picked when the finger went down counts.
    var pickedBefore = null;
    wallBody.addEventListener("pointerdown", function () { pickedBefore = activeCell; });
    wallBody.addEventListener("click", function (e) {
      var a = e.target.closest && e.target.closest(".wg-cells a");
      if (a && touchOnly && a !== pickedBefore) { e.preventDefault(); selectCell(a, false); }
      pickedBefore = activeCell;
    });
    wallBody.addEventListener("keydown", function (e) {
      var a = e.target.closest && e.target.closest(".wg-cells a");
      if (!a || e.altKey || e.ctrlKey || e.metaKey) return;
      var to = null;
      if (e.key === "ArrowRight") { e.preventDefault(); stepCell(1, true); return; }
      if (e.key === "ArrowLeft") { e.preventDefault(); stepCell(-1, true); return; }
      if (e.key === "ArrowDown") to = rowStep(a, true);
      else if (e.key === "ArrowUp") to = rowStep(a, false);
      else if (e.key === "Home") to = a._g.cells[0];
      else if (e.key === "End") to = a._g.cells[a._g.cells.length - 1];
      else return;
      e.preventDefault();
      if (to) selectCell(to, true);
    });

    var wallChips = Array.prototype.slice.call(wall.querySelectorAll("[data-wall-sym]"));
    wallChips.forEach(function (chip) {
      chip.addEventListener("click", function () {
        var sym = chip.getAttribute("data-wall-sym") || "";
        litSym = (sym && sym === litSym) ? "" : sym;
        wallChips.forEach(function (x) {
          x.setAttribute("aria-pressed", String((x.getAttribute("data-wall-sym") || "") === litSym));
        });
        applyLit();
      });
    });

    wallFilterText = function (q) {
      litText = (q || "").trim().toLowerCase();
      if (litText) loadWallData();
      applyLit();
    };

    if (rdPrev) rdPrev.addEventListener("click", function () { stepCell(-1, false); });
    if (rdNext) rdNext.addEventListener("click", function () { stepCell(1, false); });
  }

  // ------------------------------------------------------------------ Pip-Boy Split-Pane Project Archive Selector
  var projList = doc.getElementById("odl-proj-list");
  var applyProjFilter = null;
  if (projList) {
    var projItems = Array.prototype.slice.call(projList.querySelectorAll("[data-proj-item]"));
    var projScroll = doc.getElementById("odl-proj-scroll");
    var projCount = doc.getElementById("odl-proj-count");
    var projEmpty = doc.getElementById("odl-proj-empty");
    var projFilterBar = doc.getElementById("odl-proj-filters");
    var dTitle = doc.getElementById("odl-dos-title");
    var dVer = doc.getElementById("odl-dos-ver");
    var dAcc = doc.getElementById("odl-dos-access");
    var dTc = doc.getElementById("odl-dos-tc");
    var dIsa = doc.getElementById("odl-dos-isa");
    var dMw = doc.getElementById("odl-dos-mw");
    var dOr = doc.getElementById("odl-dos-oracles");
    var dFlags = doc.getElementById("odl-dos-flags");
    var dPid = doc.getElementById("odl-dos-pid");
    var dCl = doc.getElementById("odl-dos-claims");
    var dBar = doc.getElementById("odl-dos-bar");
    var dOpen = doc.getElementById("odl-dos-open");
    var dRulesLink = doc.getElementById("odl-dos-rules-link");
    var dSymsLink = doc.getElementById("odl-dos-syms-link");
    var dSymsDot = doc.getElementById("odl-dos-syms-dot");
    var dRubricLink = doc.getElementById("odl-dos-rubric-link");
    var activeProjPlat = "all";
    var activeProjEl = projItems[0] || null;
    // One tab stop, moved with the arrow keys. Set here and not by the server: without this script every row stays reachable.
    projItems.forEach(function (x) { x.setAttribute("tabindex", x === activeProjEl ? "0" : "-1"); });

    function selectProj(el) {
      if (!el) return;
      activeProjEl = el;
      projItems.forEach(function (x) {
        x.setAttribute("aria-selected", String(x === el));
        x.setAttribute("tabindex", x === el ? "0" : "-1");
      });
      var acc = el.getAttribute("data-access") || "OPEN";
      var pct = el.getAttribute("data-pct") || "0";
      var claimsN = el.getAttribute("data-claims") || "0";
      var href = el.getAttribute("href") || "/catalog";
      var isa = el.getAttribute("data-isa") || "";
      var syms = el.getAttribute("data-syms") || "";
      var pid = el.getAttribute("data-pid") || "";
      if (dTitle) dTitle.textContent = el.getAttribute("data-name") || "";
      if (dVer) dVer.textContent = el.getAttribute("data-ver") || "PC";
      if (dAcc) {
        dAcc.textContent = acc;
        dAcc.className = "pill " + ((acc === "SOURCE REF" || acc === "STATIC RECOMP") ? "accent" : (acc === "OPEN" ? "ok" : "warn"));
      }
      if (dTc) dTc.textContent = el.getAttribute("data-tc") || "";
      if (dIsa) dIsa.textContent = isa;
      if (dMw) {
        dMw.textContent = "";
        var mwRaw = el.getAttribute("data-mw-links") || "";
        if (mwRaw) {
          mwRaw.split("|").forEach(function (pair) {
            var parts = pair.split("=");
            if (parts.length === 2 && parts[0] && parts[1]) {
              var a = doc.createElement("a");
              a.className = "pill";
              a.href = "/catalog?section=" + encodeURIComponent(parts[1]);
              a.textContent = parts[0];
              dMw.appendChild(a);
            }
          });
        }
        if (!dMw.childNodes.length) dMw.textContent = el.getAttribute("data-mw") || "—";
      }
      if (dOr) dOr.textContent = el.getAttribute("data-oracles") || "";
      if (dFlags) dFlags.textContent = el.getAttribute("data-flags") || "—";
      if (dPid) dPid.textContent = pid;
      if (dCl) dCl.textContent = claimsN + " OF " + (projList.getAttribute("data-total") || "?") + " CLAIMS (" + pct + "%)";
      if (dOpen) dOpen.setAttribute("href", href);
      if (dRulesLink) {
        dRulesLink.textContent = claimsN + " rules";
        dRulesLink.setAttribute("href", isa ? ("/catalog?isa=" + encodeURIComponent(isa)) : href);
      }
      if (dSymsLink && dSymsDot) {
        if (syms) {
          dSymsLink.textContent = syms + " symbols";
          dSymsLink.setAttribute("href", "/facts?project=" + encodeURIComponent(pid));
          dSymsLink.hidden = false;
          dSymsDot.hidden = false;
        } else {
          dSymsLink.hidden = true;
          dSymsDot.hidden = true;
        }
      }
      if (dRubricLink) dRubricLink.setAttribute("href", href);
      if (dBar) {
        dBar.querySelectorAll("rect.fill, rect.stripes").forEach(function (r) {
          r.setAttribute("width", pct + "%");
        });
      }
    }

    applyProjFilter = function (textNeedle, resetScroll) {
      var q = (textNeedle || "").trim().toLowerCase();
      var vis = [];
      projItems.forEach(function (el) {
        var plat = el.getAttribute("data-plat") || "other";
        var hay = (el.getAttribute("data-filter") || "").toLowerCase();
        var ok = (activeProjPlat === "all" || plat === activeProjPlat) && (!q || hay.indexOf(q) !== -1);
        el.setAttribute("data-filtered", ok ? "show" : "hide");
        if (ok) vis.push(el);
      });
      if (projCount) projCount.textContent = (vis.length < 10 ? "0" : "") + String(vis.length);
      if (projEmpty) projEmpty.hidden = vis.length > 0;
      if (resetScroll && projScroll) projScroll.scrollTop = 0;
      if (vis.length && (!activeProjEl || activeProjEl.getAttribute("data-filtered") === "hide")) {
        selectProj(vis[0]);
      }
    };

    if (projFilterBar) {
      projFilterBar.querySelectorAll("[data-proj-plat]").forEach(function (btn) {
        btn.addEventListener("click", function () {
          activeProjPlat = btn.getAttribute("data-proj-plat") || "all";
          projFilterBar.querySelectorAll("[data-proj-plat]").forEach(function (x) {
            x.setAttribute("aria-pressed", String(x === btn));
          });
          var sf = doc.getElementById("odl-shelf-filter");
          applyProjFilter(sf ? sf.value : "", true);
        });
      });
    }

    projItems.forEach(function (el) {
      el.addEventListener("mouseenter", function () { selectProj(el); });
      el.addEventListener("focus", function () { selectProj(el); });
      el.addEventListener("keydown", function (e) {
        if (e.key === "ArrowDown" || e.key === "ArrowUp") {
          e.preventDefault();
          var vis = projItems.filter(function (x) { return x.getAttribute("data-filtered") !== "hide"; });
          if (!vis.length) return;
          var ci = vis.indexOf(el);
          var ni = (ci + (e.key === "ArrowDown" ? 1 : -1) + vis.length) % vis.length;
          selectProj(vis[ni]);
          if (vis[ni].focus) {
            try { vis[ni].focus({ preventScroll: true }); } catch (_) { vis[ni].focus(); }
          }
          if (vis[ni].scrollIntoView) vis[ni].scrollIntoView({ block: "nearest" });
        }
      });
    });
  }

  // ------------------------------------------------------------------ Browse by stack tab switcher (Compilers / Middleware)
  var stackTabs = Array.prototype.slice.call(doc.querySelectorAll("[data-stack-tab]"));
  var stackPanels = Array.prototype.slice.call(doc.querySelectorAll("[data-stack-panel]"));
  if (stackTabs.length && stackPanels.length) {
    stackTabs.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var key = btn.getAttribute("data-stack-tab");
        stackTabs.forEach(function (b) { b.setAttribute("aria-pressed", String(b === btn)); });
        stackPanels.forEach(function (p) { p.hidden = p.getAttribute("data-stack-panel") !== key; });
      });
    });
  }

  // Auto-submit compact catalog filter dropdowns on change
  doc.querySelectorAll("select[data-autosubmit]").forEach(function (sel) {
    sel.addEventListener("change", function () {
      if (sel.form) sel.form.submit();
    });
  });

  // Close account dropdown (<details class="user-menu">) on outside click or Escape
  var userMenus = doc.querySelectorAll("details.user-menu");
  if (userMenus.length) {
    doc.addEventListener("click", function (e) {
      userMenus.forEach(function (m) {
        if (m.open && !m.contains(e.target)) m.open = false;
      });
    });
    doc.addEventListener("keydown", function (e) {
      if (e.key === "Escape") userMenus.forEach(function (m) { m.open = false; });
    });
  }

  // ------------------------------------------------------------------ Live Home Filter
  var shelfFilter = doc.getElementById("odl-shelf-filter");
  if (shelfFilter) {
    var linkFilterRows = Array.prototype.slice.call(doc.querySelectorAll(".stack-cell[data-filter], .term-link-row[data-filter]"));
    shelfFilter.addEventListener("input", function () {
      var q = shelfFilter.value.trim().toLowerCase();
      if (applyProjFilter) applyProjFilter(q, false);
      linkFilterRows.forEach(function (row) {
        var hay = (row.getAttribute("data-filter") || "").toLowerCase();
        row.setAttribute("data-filtered", (!q || hay.indexOf(q) !== -1) ? "show" : "hide");
      });
      if (wallFilterText) wallFilterText(q);
    });
    shelfFilter.addEventListener("keydown", function (e) {
      if (e.key === "Enter" && shelfFilter.value.trim()) {
        window.location.href = "/search?q=" + encodeURIComponent(shelfFilter.value.trim());
      }
    });
  }

  // ------------------------------------------------------------------ /new One-Click Compiler Starter Templates
  var newForm = doc.getElementById("odl-new-claim-form");
  if (newForm) {
    var PROBE_TEMPLATES = {
      "x64/msvc-17.00": {
        label: "MSVC 2012 x64 (Fallout 4)",
        isa: "x64-msvc",
        sections: ["x64/msvc-17.00", "x64/msvc"],
        symbol: "probe_fn",
        flags: "/O2 /GS- /GR /fp:fast",
        flags_b: "/O2 /GS- /GR /fp:fast",
        summary: "Side A emits X while Side B emits Y on MSVC 2012 x64.",
        source_a: "int probe_fn(int x) {\n    return x / 4;\n}\n",
        source_b: "unsigned int probe_fn(unsigned int x) {\n    return x / 4;\n}\n",
        a_has: "\\bsar\\b",
        b_has: "\\bshr\\b"
      },
      "x64/msvc-19.16": {
        label: "MSVC 2017 x64 (cl 19.16 / VS 15.9)",
        isa: "x64-msvc",
        sections: ["x64/msvc-19.16", "x64/msvc"],
        symbol: "probe_fn",
        flags: "/O2 /GS- /fp:precise",
        flags_b: "/O2 /GS- /fp:fast",
        summary: "MSVC 19.16 emits minss xmm1, xmm0 + movaps under /fp:precise and collapses to minss xmm0, xmm1 under /fp:fast.",
        source_a: "extern \"C\" float probe_fn(float a, float b) {\n    return (b < a) ? b : a;\n}\n",
        source_b: "",
        a_has: "\\bminss\\s+xmm1,\\s*xmm0\\b",
        b_has: "\\bminss\\s+xmm0,\\s*xmm1\\b"
      },
      "x64/msvc-19.29": {
        label: "MSVC 2019 x64 (cl 19.29 / VS 16.11)",
        isa: "x64-msvc",
        sections: ["x64/msvc-19.29", "x64/msvc"],
        symbol: "probe_fn",
        flags: "/O2 /GS- /GR-",
        flags_b: "/O2 /GS- /GR- /arch:AVX2",
        summary: "/arch:AVX2 emits 3-operand VEX scalar ops (vmulss/vaddss) and eliminates destructive SSE2 movaps copies on MSVC 19.29.",
        source_a: "extern \"C\" float probe_fn(float a, float b, float c, float d) {\n    float x = a * b + c;\n    float y = a * c - d;\n    return x * y + b * d;\n}\n",
        source_b: "",
        a_has: "\\bmovaps\\b",
        b_has: "\\bvmulss\\b"
      },
      "x86/msvc-17.00": {
        label: "MSVC 2012 x86",
        isa: "x86-msvc",
        sections: ["x86/msvc-17.00", "x86/msvc"],
        symbol: "probe_fn",
        flags: "/O2 /GS- /Oy",
        flags_b: "/O2 /GS- /Oy-",
        summary: "/Oy omits ebp frame pointer whereas /Oy- emits push ebp; mov ebp, esp.",
        source_a: "extern int ext_call(int x);\nint probe_fn(int x) {\n    return ext_call(x + 1) + 2;\n}\n",
        source_b: "",
        a_has: "",
        b_has: "push\\s+ebp"
      },
      "x86/msvc-2008-sp1": {
        label: "MSVC 2008 SP1 (Spore / FNV)",
        isa: "x86-msvc",
        sections: ["x86/msvc-2008-sp1", "x86/msvc"],
        symbol: "probe_fn",
        flags: "/O2 /GS- /Oy /fp:fast",
        flags_b: "/O2 /GS- /Oy /fp:precise",
        summary: "/fp:fast folds x * 2.0f * 3.0f into one multiply by a 4-byte 6.0f; /fp:precise keeps both steps and rounds the result.",
        source_a: "float probe_fn(float x) {\n    return x * 2.0f * 3.0f;\n}\n",
        source_b: "",
        a_has: "\\bfmul\\s+dword ptr",
        b_has: "\\bfmul\\s+qword ptr"
      },
      "x86/msvc-2005": {
        label: "MSVC 2005 SP1 (Fallout 3)",
        isa: "x86-msvc",
        sections: ["x86/msvc-2005", "x86/msvc"],
        symbol: "probe_fn",
        flags: "/O2 /GS- /Oy",
        flags_b: "/O2 /GS- /Oy /fp:fast",
        summary: "The default /fp:precise adds an 8-byte constant and rounds the result through fstp/fld; /fp:fast uses a 4-byte constant and returns.",
        source_a: "float probe_fn(float a, float b) {\n    return a * b + 1.0f;\n}\n",
        source_b: "",
        a_has: "\\bfadd\\s+qword ptr",
        b_has: "\\bfadd\\s+dword ptr"
      },
      "x86/msvc-2003": {
        label: "VC .NET 2003 (Oblivion / Spore RW4)",
        isa: "x86-msvc",
        sections: ["x86/msvc-2003", "x86/msvc"],
        symbol: "probe_fn",
        flags: "/O2 /GS- /Oy /arch:SSE",
        flags_b: "/O2 /GS- /Oy",
        summary: "/arch:SSE emits scalar mulss into float* out while default uses x87 fld/fmul.",
        source_a: "void probe_fn(float* out, float a, float b) {\n    *out = a * b;\n}\n",
        source_b: "",
        a_has: "\\bmulss\\b",
        b_has: "\\bfmul"
      },
      "x86/borland-5.02": {
        label: "Borland C++ 5.02 (bcc32)",
        isa: "x86-borland",
        sections: ["x86/borland-5.02"],
        symbol: "probe_fn",
        flags: "-5 -O2 -k- -x- -pr -ff -a4",
        flags_b: "-5 -O2 -k- -x- -pr -ff -a4",
        summary: "x < 1 decrements x and jumps on the result, whereas x <= 0 tests x.",
        source_a: "extern void ext_call(void);\nvoid probe_fn(int x) {\n    if (x < 1) ext_call();\n}\n",
        source_b: "extern void ext_call(void);\nvoid probe_fn(int x) {\n    if (x <= 0) ext_call();\n}\n",
        a_has: "^dec\\b",
        b_has: "^test\\b"
      },
      "ppc/mwcc-1.2.5n": {
        label: "CodeWarrior GC 1.2.5n (Melee / Pikmin)",
        isa: "ppc-mwcc",
        sections: ["ppc/mwcc-1.2.5n"],
        symbol: "probe_fn",
        flags: "-O4,p -fp hard",
        flags_b: "-O4,p -fp hard",
        summary: "Signed x / 4 emits srawi + addze whereas unsigned x / 4 emits one shift (srwi, an rlwinm) on GC MWCC 1.2.5n.",
        source_a: "int probe_fn(int x) {\n    return x / 4;\n}\n",
        source_b: "unsigned int probe_fn(unsigned int x) {\n    return x / 4;\n}\n",
        a_has: "\\bsrawi\\b",
        b_has: "\\b(srwi|rlwinm)\\b"
      },
      "ppc/mwcc-2.4.7": {
        label: "CodeWarrior PPC 2.4.7 (GameCube)",
        isa: "ppc-mwcc",
        sections: ["ppc/mwcc-2.4.7"],
        symbol: "probe_fn",
        flags: "-O4,p -fp hard -fp_contract on",
        flags_b: "-O4,p -fp hard -fp_contract off",
        summary: "-fp_contract on fuses fmadds while -fp_contract off emits fmuls + fadds.",
        source_a: "float probe_fn(float a, float b, float c) {\n    return a * b + c;\n}\n",
        source_b: "",
        a_has: "\\bfmadds\\b",
        b_has: "\\bfmuls\\b"
      },
      "ppc/mwcc-wii-1.7": {
        label: "CodeWarrior Wii 1.7 (Mario Galaxy / MKWii)",
        isa: "ppc-mwcc",
        sections: ["ppc/mwcc-wii-1.7"],
        symbol: "probe_fn",
        flags: "-O4,p -fp hard -fp_contract on",
        flags_b: "-O4,p -fp hard -fp_contract off",
        summary: "-fp_contract on fuses fmadds while -fp_contract off emits fmuls + fadds on Wii MWCC 1.7.",
        source_a: "float probe_fn(float a, float b, float c) {\n    return a * b + c;\n}\n",
        source_b: "",
        a_has: "\\bfmadds\\b",
        b_has: "\\bfmuls\\b"
      },
      "ppc/msvc-x360": {
        label: "Xbox 360 Xenon MSVC 16.00 (F3 / FNV / Halo)",
        isa: "ppc-mwcc",
        sections: ["ppc/msvc-x360"],
        symbol: "probe_fn",
        flags: "/O2 /fp:fast",
        flags_b: "/O2 /fp:precise",
        summary: "/fp:fast fuses fmadds while /fp:precise emits fmuls + fadds on Xbox 360 MSVC 16.00.",
        source_a: "float probe_fn(float a, float b, float c) {\n    return a * b + c;\n}\n",
        source_b: "",
        a_has: "\\bfmadds\\b",
        b_has: "\\bfmuls\\b"
      },
      "ppc/msvc-x360-14.00": {
        label: "Xbox 360 Xenon MSVC 14.00 (Oblivion X360)",
        isa: "ppc-mwcc",
        sections: ["ppc/msvc-x360-14.00"],
        symbol: "probe_fn",
        flags: "/O2 /fp:fast",
        flags_b: "/O2 /fp:precise",
        summary: "/fp:fast fuses fmadds while /fp:precise emits fmuls + fadds on Launch Xbox 360 MSVC 14.00.",
        source_a: "float probe_fn(float a, float b, float c) {\n    return a * b + c;\n}\n",
        source_b: "",
        a_has: "\\bfmadds\\b",
        b_has: "\\bfmuls\\b"
      },
      "mips/ido-5.3": {
        label: "SGI IDO 5.3 MIPS (N64)",
        isa: "mips-ido",
        sections: ["mips/ido-5.3"],
        symbol: "probe_fn",
        flags: "-O2 -mips2 -non_shared",
        flags_b: "-O2 -mips2 -non_shared",
        summary: "unsigned char emits lbu while signed char emits lb on IDO 5.3.",
        source_a: "int probe_fn(const unsigned char* p) {\n    return p[2];\n}\n",
        source_b: "int probe_fn(const signed char* p) {\n    return p[2];\n}\n",
        a_has: "\\blbu\\b",
        b_has: "\\blb\\b"
      },
      "arm/gcc": {
        label: "ARM / Thumb GCC (GBA / NDS)",
        isa: "arm-gcc",
        sections: ["arm/gcc"],
        symbol: "probe_fn",
        flags: "-O2 -mcpu=arm7tdmi -mthumb",
        flags_b: "-O2 -mcpu=arm7tdmi -marm",
        summary: "-mthumb emits 16-bit flag-setting adds/lsls while -marm emits barrel-shifted add.",
        source_a: "int probe_fn(int x, int y) {\n    return (x << 2) + y;\n}\n",
        source_b: "",
        a_has: "\\badds\\b",
        b_has: "\\badd\\b.*lsl"
      },
      "mips/gcc": {
        label: "MIPS32 LE GCC (PS1 / PS2)",
        isa: "mips-gcc",
        sections: ["mips/gcc"],
        symbol: "probe_fn",
        flags: "-O2 -mno-abicalls -fno-pic",
        flags_b: "-O2 -mno-abicalls -fno-pic",
        summary: "Signed right shift emits sra while unsigned right shift emits srl.",
        source_a: "int probe_fn(int x) {\n    return x >> 3;\n}\n",
        source_b: "unsigned int probe_fn(unsigned int x) {\n    return x >> 3;\n}\n",
        a_has: "\\bsra\\b",
        b_has: "\\bsrl\\b"
      },
      "x64/gcc": {
        label: "SysV AMD64 GCC",
        isa: "x64-gcc",
        sections: ["x64/gcc"],
        symbol: "probe_fn",
        flags: "-O2 -fno-omit-frame-pointer",
        flags_b: "-O2 -fomit-frame-pointer",
        summary: "-fno-omit-frame-pointer emits push rbp / mov rbp, rsp.",
        source_a: "extern int ext_fn(int x);\nint probe_fn(int x) {\n    return ext_fn(x + 1) + 2;\n}\n",
        source_b: "",
        a_has: "push\\s+rbp",
        b_has: "\\bcall\\b"
      },
      "x64/clang": {
        label: "SysV AMD64 Clang / LLVM",
        isa: "x64-gcc",
        sections: ["x64/clang"],
        symbol: "probe_fn",
        flags: "-O2 -ffast-math",
        flags_b: "-O2 -fno-fast-math",
        summary: "-ffast-math folds x / 3.0f to mulss while default math emits divss.",
        source_a: "float probe_fn(float x) {\n    return x / 3.0f;\n}\n",
        source_b: "",
        a_has: "\\bmulss\\b",
        b_has: "\\bdivss\\b"
      },
      "aarch64/clang": {
        label: "AArch64 Clang / LLVM (Switch)",
        isa: "aarch64-gcc",
        sections: ["aarch64/clang"],
        symbol: "probe_fn",
        flags: "-O2 -fno-omit-frame-pointer",
        flags_b: "-O2 -fomit-frame-pointer",
        summary: "-fno-omit-frame-pointer emits stp x29, x30 frame setup.",
        source_a: "extern int ext_fn(int x);\nint probe_fn(int x) {\n    return ext_fn(x + 1) + 2;\n}\n",
        source_b: "",
        a_has: "stp\\s+x29,\\s*x30",
        b_has: "\\bbl\\b"
      },
      "aarch64/gcc": {
        label: "AArch64 GCC (ARM64)",
        isa: "aarch64-gcc",
        sections: ["aarch64/gcc"],
        symbol: "probe_fn",
        flags: "-O2",
        flags_b: "-O2",
        summary: "Signed right shift emits asr while unsigned emits lsr on AArch64.",
        source_a: "int probe_fn(int x) {\n    return x >> 3;\n}\n",
        source_b: "unsigned int probe_fn(unsigned int x) {\n    return x >> 3;\n}\n",
        a_has: "\\basr\\b",
        b_has: "\\blsr\\b"
      },
      "sh4/gcc": {
        label: "SuperH SH-4 GCC (Dreamcast)",
        isa: "sh4-gcc",
        sections: ["sh4/gcc"],
        symbol: "probe_fn",
        flags: "-O2 -m4",
        flags_b: "-O2 -m4",
        summary: "Unsigned char widens with extu.b while signed char sign-extends with exts.b.",
        source_a: "int probe_fn(unsigned char x) {\n    return x + 1;\n}\n",
        source_b: "int probe_fn(signed char x) {\n    return x + 1;\n}\n",
        a_has: "extu\\.b",
        b_has: "exts\\.b"
      },
      "m68k/gcc": {
        label: "Motorola 68000 GCC (Mega Drive)",
        isa: "m68k-gcc",
        sections: ["m68k/gcc"],
        symbol: "probe_fn",
        flags: "-O2 -m68000 -fno-omit-frame-pointer",
        flags_b: "-O2 -m68000 -fomit-frame-pointer",
        summary: "-fno-omit-frame-pointer emits linkw %fp / unlk %fp.",
        source_a: "extern int ext_fn(int x);\nint probe_fn(int x) {\n    return ext_fn(x + 1) + 2;\n}\n",
        source_b: "",
        a_has: "linkw?\\s+%fp",
        b_has: "\\brts\\b"
      },
      "x86/msvc-6.0-sp5": {
        label: "MSVC 6.0 SP5 x86",
        isa: "x86-msvc",
        sections: ["x86/msvc-6.0", "x86/msvc"],
        symbol: "probe_fn",
        flags: "/O2 /Op",
        flags_b: "/O2",
        summary: "/Op stores a float local and loads it again; without /Op the value stays on the x87 stack.",
        source_a: "void probe_fn(float* out, float a, float b, float c) {\n    float t = a * b;\n    *out = t + c;\n}\n",
        source_b: "",
        a_has: "fstp\\s+dword ptr _t",
        b_has: "fadd\\s+dword ptr _c"
      },
      "x86/mingw-gcc": {
        label: "MinGW Win32 x86 GCC",
        isa: "x86-msvc",
        sections: ["x86/mingw-gcc", "x86/msvc"],
        symbol: "probe_fn",
        flags: "-O2 -fno-omit-frame-pointer",
        flags_b: "-O2 -fomit-frame-pointer",
        summary: "-fno-omit-frame-pointer emits push ebp / mov ebp, esp on Win32 MinGW.",
        source_a: "extern int ext_fn(int x);\nint probe_fn(int x) {\n    return ext_fn(x + 1) + 2;\n}\n",
        source_b: "",
        a_has: "push\\s+ebp",
        b_has: "\\bcall\\b"
      }
    };

    var tplAliases = {
      "x86/msvc-6.0": "x86/msvc-6.0-sp5",
      "x86/vc6": "x86/msvc-6.0-sp5",
      "x86/msvc-13.10": "x86/msvc-2003",
      "x86/msvc-14.00": "x86/msvc-2005",
      "x86/msvc-15.00": "x86/msvc-2008-sp1",
      "ppc/mwcc-4.3": "ppc/mwcc-wii-1.7",
      "ppc/mwcc-2.3.3": "ppc/mwcc-1.2.5n",
      "x360/msvc-16.00": "ppc/msvc-x360",
      "x360/msvc-14.00": "ppc/msvc-x360-14.00"
    };

    function setField(name, val) {
      var el = newForm.elements[name];
      if (el) el.value = val || "";
    }

    function applyProbeTemplate(rawId) {
      var tid = tplAliases[rawId] || rawId;
      var tpl = PROBE_TEMPLATES[tid];
      if (!tpl) return;
      setField("kind", "measured");
      setField("isa", tpl.isa);
      setField("probe_toolchain", tid);
      setField("probe_symbol", tpl.symbol);
      setField("probe_flags", tpl.flags);
      setField("probe_flags_b", tpl.flags_b);
      setField("probe_summary", tpl.summary);
      setField("probe_source_a", tpl.source_a);
      setField("probe_source_b", tpl.source_b);
      setField("probe_a_has", tpl.a_has);
      setField("probe_b_has", tpl.b_has);
      setField("probe_a_lacks", "");
      setField("probe_b_lacks", "");
      var cbs = newForm.querySelectorAll('input[name="section_cb"]');
      cbs.forEach(function (cb) {
        cb.checked = tpl.sections.indexOf(cb.value) !== -1;
      });
      var fold = doc.getElementById("odl-probe-fold");
      if (fold) fold.open = true;
      var st = doc.getElementById("odl-tpl-status");
      if (st) st.textContent = "Loaded " + tpl.label + " starter probe — edit A/B code or flags and publish for ~30s live Pi 5 verification.";
    }

    newForm.querySelectorAll("[data-probe-tpl]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        applyProbeTemplate(btn.getAttribute("data-probe-tpl"));
      });
    });

    var autoTpl = newForm.getAttribute("data-auto-tpl");
    if (autoTpl) applyProbeTemplate(autoTpl);

    // Promote-to-Claim handoff from /playground (via sessionStorage)
    try {
      var sp = new URLSearchParams(window.location.search);
      var rawProm = sp.get("from") === "playground" ? sessionStorage.getItem("odl_promote_probe") : null;
      if (rawProm) {
        sessionStorage.removeItem("odl_promote_probe");
        var prom = JSON.parse(rawProm);
        setField("kind", "measured");
        if (prom.isa) setField("isa", prom.isa);
        if (prom.toolchain) setField("probe_toolchain", prom.toolchain);
        if (prom.symbol) setField("probe_symbol", prom.symbol);
        if (prom.flags) setField("probe_flags", prom.flags);
        if (prom.flags_b) setField("probe_flags_b", prom.flags_b);
        if (prom.source_a) setField("probe_source_a", prom.source_a);
        if (prom.source_b !== undefined) setField("probe_source_b", prom.source_b);
        if (prom.a_has !== undefined) setField("probe_a_has", prom.a_has);
        if (prom.b_has !== undefined) setField("probe_b_has", prom.b_has);
        if (prom.a_lacks !== undefined) setField("probe_a_lacks", prom.a_lacks);
        if (prom.b_lacks !== undefined) setField("probe_b_lacks", prom.b_lacks);
        if (prom.symptoms) setField("symptoms", prom.symptoms);
        if (prom.patterns) setField("patterns", prom.patterns);
        if (prom.summary) setField("probe_summary", prom.summary);
        if (Array.isArray(prom.sections) && prom.sections.length) {
          newForm.querySelectorAll('input[name="section_cb"]').forEach(function (cb) {
            cb.checked = prom.sections.indexOf(cb.value) !== -1;
          });
        }
        var pfold = doc.getElementById("odl-probe-fold");
        if (pfold) pfold.open = true;
        var pst = doc.getElementById("odl-tpl-status");
        if (pst) pst.textContent = "Promoted clean-room probe from /playground (" + (prom.toolchain || "") + ") — add a title, one-line fix, and publish!";
      }
    } catch (_) {}
  }

  // ------------------------------------------------------------------ Live Claim Verification Auto-Poller (/claim/<id>)
  var pollBanner = doc.getElementById("odl-poll-banner");
  if (pollBanner) {
    var pollCid = pollBanner.getAttribute("data-poll-claim") || "";
    var pollHead = doc.getElementById("odl-poll-head");
    var pollDetail = doc.getElementById("odl-poll-detail");
    var pollState = doc.getElementById("odl-poll-state");
    var startedAt = Date.now();
    var attempts = 0;
    var maxAttempts = 45; // ~3 minutes
    var timer = null;

    function finishBanner(ok, headTxt, detailTxt, metaTxt) {
      if (timer) { clearInterval(timer); timer = null; }
      // An open challenge outranks a passed check, here as in the page the server sends.
      var held = ok && !!doc.querySelector(".dispute-banner");
      pollBanner.className = ok ? (held ? "verified-banner held" : "verified-banner") : ok === null ? "notice warn" : "notice bad";
      if (held) headTxt = headTxt.replace("Verified by compiler", "Compiler check passed, but challenged");
      if (pollHead) pollHead.textContent = headTxt;
      if (pollDetail) pollDetail.textContent = detailTxt;
      var standing = doc.getElementById("odl-claim-standing");      // there while the claim waits for its check
      if (standing) {
        standing.className = "pill " + (ok ? "cert" : ok === null ? "warn" : "bad");
        standing.textContent = ok ? "verified" : ok === null ? "not measured" : "check failed";
      }
      if (pollState) {
        pollState.textContent = "";
        var sp = doc.createElement("span");
        sp.textContent = metaTxt + " · ";
        var a = doc.createElement("a");
        a.href = window.location.pathname;
        a.textContent = "Reload full log";
        pollState.appendChild(sp);
        pollState.appendChild(a);
      }
    }

    function checkStatus() {
      if (!pollCid) return;
      attempts += 1;
      var elapsed = Math.round((Date.now() - startedAt) / 1000);
      if (pollState) pollState.textContent = "POLLING · " + elapsed + "s";
      fetch("/api/v1/claim_status/" + encodeURIComponent(pollCid), { credentials: "same-origin" })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (d) {
          if (!d || !d.ok) return;
          if (d.machine_verified && d.latest_machine_check) {
            var mc = d.latest_machine_check;
            var vd = mc.verdicts || {};
            var bits = [];
            if (vd.a_instructions !== undefined && vd.b_instructions !== undefined) {
              bits.push("A=" + vd.a_instructions + " insns · B=" + vd.b_instructions + " insns");
            }
            if (vd.checks_passed !== undefined && vd.checks_total !== undefined) {
              bits.push(vd.checks_passed + "/" + vd.checks_total + " assertions passed");
            }
            finishBanner(
              true,
              "Verified by compiler · " + (mc.kit_version || d.toolchain || "checker"),
              bits.join(" · ") || mc.note || "Compiler assertions passed.",
              "LIVE CERTIFIED (" + elapsed + "s)"
            );
          } else if (d.machine_not_measured && d.latest_machine_check) {
            var nm = d.latest_machine_check;
            finishBanner(
              null,
              "Not measured · " + (nm.kit_version || d.toolchain || "checker"),
              nm.note || "The compiler ignores a flag of this test.",
              "NOT MEASURED (" + elapsed + "s)"
            );
          } else if (d.machine_failed && d.latest_machine_check) {
            var fm = d.latest_machine_check;
            finishBanner(
              false,
              "Compiler check failed · " + (fm.kit_version || d.toolchain || "checker"),
              fm.note || "One or more probe assertions failed.",
              "FAILED (" + elapsed + "s)"
            );
          } else if (attempts >= maxAttempts) {
            if (timer) { clearInterval(timer); timer = null; }
            if (pollState) pollState.textContent = "STILL QUEUED — REFRESH LATER";
          }
        })
        .catch(function () {});
    }

    timer = setInterval(checkStatus, 4000);
    setTimeout(checkStatus, 1500);
  }

  // ------------------------------------------------------------------ One-click Copy Markdown for data tables (e.g. /facts/twins)
  doc.querySelectorAll("[data-copy-table-md]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var tid = btn.getAttribute("data-copy-table-md");
      var tbl = tid ? doc.getElementById(tid) : null;
      if (!tbl) return;
      var title = btn.getAttribute("data-copy-title") || doc.title || "ODL Table";
      var clean = function (el) {
        return (el.textContent || "").replace(/\s+/g, " ").trim().replace(/\|/g, "\\|");
      };
      var ths = Array.prototype.slice.call(tbl.querySelectorAll("thead th")).map(clean);
      var rows = Array.prototype.slice.call(tbl.querySelectorAll("tbody tr")).map(function (tr) {
        return Array.prototype.slice.call(tr.querySelectorAll("td")).map(clean);
      });
      var out = [
        "### " + title,
        "- **Source:** " + window.location.href,
        "",
        "| " + ths.join(" | ") + " |",
        "|" + ths.map(function () { return "---"; }).join("|") + "|",
      ];
      rows.slice(0, 60).forEach(function (r) {
        if (r.length === ths.length) out.push("| " + r.join(" | ") + " |");
      });
      if (navigator.clipboard && navigator.clipboard.writeText) {
        var orig = btn.textContent;
        navigator.clipboard.writeText(out.join("\n")).then(function () {
          btn.textContent = "Copied MD!";
          setTimeout(function () { btn.textContent = orig; }, 1800);
        }).catch(function () {});
      }
    });
  });

  // ------------------------------------------------------------------ One-click Copy Preformatted Block (e.g. C++ Header Stub)
  doc.querySelectorAll("[data-copy-pre]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var pid = btn.getAttribute("data-copy-pre");
      var pre = pid ? doc.getElementById(pid) : null;
      if (!pre || !navigator.clipboard || !navigator.clipboard.writeText) return;
      var orig = btn.textContent;
      navigator.clipboard.writeText(pre.textContent || "").then(function () {
        btn.textContent = "Copied!";
        setTimeout(function () { btn.textContent = orig; }, 1800);
      }).catch(function () {});
    });
  });
})();
