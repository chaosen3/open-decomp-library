/* Client-side zero-leak multi-ISA diff analyzer for The Open Decompilation Library (/search).
   Strict CSP (script-src 'self'), zero external dependencies, strict DOM construction (textContent only).
   The pasted diff NEVER leaves the browser: only fixed ISA vocabulary words, identifiers that already
   exist in /api/v1/search_terms, and ids of library rules are posted to /api/v1/find_fix. Those rules are
   found here: they name the instructions that differ (nearByInstructions). */
(function () {
  "use strict";

  var isDom = typeof document !== "undefined";
  var root = isDom ? document.getElementById("odl-diff-app") : null;
  if (isDom && !root) return;

  var elIsa = isDom ? document.getElementById("odl-diff-isa") : null;
  var elSec = isDom ? document.getElementById("odl-diff-sec") : null;
  var elTxt = isDom ? document.getElementById("odl-diff-input") : null;
  var elSymRack = isDom ? document.getElementById("odl-sym-rack") : null;
  var elPatRack = isDom ? document.getElementById("odl-pat-rack") : null;
  var elReasons = isDom ? document.getElementById("odl-diff-reasons") : null;
  var elWire = isDom ? document.getElementById("odl-wire-preview") : null;
  var elResults = isDom ? document.getElementById("odl-diff-results") : null;
  var elStatus = isDom ? document.getElementById("odl-diff-status") : null;
  var elBtnRun = isDom ? document.getElementById("odl-diff-run") : null;
  var elBtnClr = isDom ? document.getElementById("odl-diff-clear") : null;

  var MAX_PATTERNS_SENT = 4;
  var MAX_TERMS_SENT = 30;
  var MAX_NEAR_SENT = 60;

  // Keep in step with _ADDR, _BYTES and _HEX_H in odl/diff.py: `fadd` and `adde` are instructions, not addresses
  var RE_ADDR = /^\s*(?:(?:0x)?[0-9a-f]{1,16}h?:|[.\w$]+:(?:0x)?[0-9a-f]{8,16}h?|(?=\S*\d|\S{8})(?:0x)?[0-9a-f]{4,16}h?)\s+/i;
  var RE_BYTES = /^(?!b[acf]\s+[^\s]{3})(?:(?:[0-9a-f]{2}\s+){1,15}|(?=\S*\d)[0-9a-f]{8}\s+|(?=\S*\d)[0-9a-f]{4}\s+(?:[0-9a-f]{4}\s+)?)(?=[a-z])/i;
  var RE_HEX_H = /(^|[^\w$?@.])0*([0-9][0-9a-f]*|0[a-f][0-9a-f]*)h\b/gi; // no lookbehind: older Safari cannot read it
  var RE_MNEM = /^[a-z][a-z0-9._]{1,13}\b/;
  var RE_ORIG = /^\s*(?:orig(?:inal)?|expected|target|game|exe|left)\s*[:|]\s*/i;
  var RE_NEW = /^\s*(?:comp(?:iled)?|yours?|ours?|mine|actual|base|obj|right)\s*[:|]\s*/i;
  var RE_ROW = /^\s*([!~<>|]?)\s*(?:\+?0x([0-9a-f]+):?)?\s*(.*?)\s*\|\s?(.*?)\s*$/i;
  var RE_REL_X86 = /^(j[a-z]+)\s+([+-]?)(?:0x)?([0-9a-f]+)$/;
  var BARE_MNEMS = new Set("ret retn nop leave int3 cdq cqo cwd cbw cwde cdqe pushfq popfq pushfd popfd ud2 pause blr sc eieio sync isync eret rfe".split(" "));

  var RE_X87 = /^(?:fld|fstp?|faddp?|fsubr?p?|fmulp?|fdivr?p?|fxch|fcomi?p?p?|fucomi?p?p?|fnstsw|fabs|fchs|fild|fistp)\b/;
  var RE_RET_N = /^ret(?:n)?\s+(?:0x)?([0-9a-f]+)$/;
  var RE_BSTORE = /^mov (?:byte ptr \[(?!e?r?[sb]p)[^\]]+\], ?\S+|\[(?!e?r?[sb]p)[^\]]+\], ?(?:[abcd]l|[sd]il|r\d+b))$/;
  var RE_LOCKED = /^(?:lock |cmpxchg|xadd |mfence|xchg [^,]*\[|xchg \[)/;
  var RE_EXT = /^(?:movzx|movsx|movsxd|cdqe|cwde|cbw|cdq)\b|^mov (?:[abcd]l|[sd]il|r\d+b|[abcd]x|[sd]i|r\d+w), (?:byte|word) ptr/;
  var RE_ARITH = /^(?:add|sub|shl|imul|inc|dec) /;
  var RE_SIMD = /^v?(?:movaps|movups|movapd|movupd|movdqa|movdqu|movss|movsd|movlps|movhps|movq|movd|movlpd|movhpd|broadcasts[sd]|shufp[sd]|perm[a-z0-9]+) /;
  var RE_VEX_SIMD = /^v(?:mov[a-z]+|(?:add|sub|mul|div|min|max|and|or|xor|shuf|unpck|cmp|u?comi)[ps][sd]|f(?:n?m(?:add|sub))[0-9]{3}[ps][sd]|p(?:add|sub|mul|and|or|xor|shuf)[a-z0-9]*|broadcast[a-z0-9]+|perm[a-z0-9]+|zeroupper)\b/;
  var RE_SSE_LEGACY = /^(?:mov(?:aps|ups|apd|upd|dqa|dqu|ss|sd|lps|hps|lpd|hpd)|(?:add|sub|mul|div|min|max|and|or|xor|shuf|unpck|cmp|u?comi)[ps][sd]|p(?:add|sub|mul|and|or|xor|shuf)[a-z0-9]*)\b/;
  var RE_FMINMAX = /^v?(?:min|max)[ps][sd]\b/;
  var RE_FCOMI = /^v?u?comis[sd]\b/;
  var RE_FMA = /^vf(?:n?m(?:add|sub))[0-9]{3}[ps][sd]\b/;
  var RE_DEC = /^dec\s+[a-z0-9]+$/;
  var RE_SUB1 = /^sub\s+[a-z0-9]+,\s*(?:1|0x1)$/;
  var RE_INC = /^inc\s+[a-z0-9]+$/;
  var RE_ADD1 = /^add\s+[a-z0-9]+,\s*(?:1|0x1)$/;
  var RE_IMM = /^-?(?:0x[0-9a-f]+|\d+)$/;
  var RE_XORZ = /^xor ([a-z0-9]+), ?\1$/;
  var RE_MOVZ = /^mov ([a-z0-9]+), ?(?:0|0x0)$/;

  var SKIP_PREFIX = ["FUN_", "DAT_", "LAB_", "PTR_", "SUB_", "switchD_", "caseD_", "thunk_FUN", "lbl_", "fn_"];
  var ID_STOP = new Set(["github", "javascript", "typescript", "powershell", "openai", "deepseek", "youtube", "linkedin"]);
  var RE_TYPE_WORD = /^(?:u?int\d+_t|size_t|ptrdiff_t|nullptr_t|(?:static|dynamic|const|reinterpret)_cast)$/;

  var DEMOS = {
    "x64-msvc": {
      isa: "x64-msvc",
      sec: "x64/msvc-17.00",
      text: [
        "  +0x00: mov qword ptr [rsp+8], rcx      | mov qword ptr [rsp+10h], rbx",
        "! +0x05: push rdi                        | push rsi",
        "! +0x06: sub rsp, 30h                    | sub rsp, 40h",
        "! +0x0a: mov qword ptr [rsp+20h], -2     | xor eax, eax",
        "! +0x12: mov eax, dword ptr [rcx+10h]    | mov edx, dword ptr [rcx+10h]"
      ].join("\n")
    },
    "x86-msvc": {
      isa: "x86-msvc",
      sec: "x86/msvc-17.00",
      text: JSON.stringify({
        instructions: [
          { left: "push ebp", right: "sub esp, 0x10", diff_kind: "replace" },
          { left: "mov ebp, esp", right: "movss xmm0, dword ptr [esp+0x14]", diff_kind: "replace" },
          { left: "fld dword ptr [ebp+8]", right: "mulss xmm0, xmm1", diff_kind: "replace" },
          { left: "fmulp st(1), st(0)", right: "add esp, 0x10", diff_kind: "replace" },
          { left: "ret 8", right: "ret 0", diff_kind: "arg_mismatch" }
        ]
      }, null, 2)
    },
    "ppc-mwcc": {
      isa: "ppc-mwcc",
      sec: "ppc/mwcc-2.4.7",
      text: JSON.stringify({
        instructions: [
          { left: "lfs f1, lbl@sda21(r2)", right: "lis r4, lbl@ha", diff_kind: "replace" },
          { left: "rlwinm r3, r3, 0, 24, 31", right: "clrlwi r3, r3, 24", diff_kind: "opcode_mismatch" },
          { left: "b _restgpr_29", right: "lwz r29, 0x14(r1)", diff_kind: "replace" }
        ]
      }, null, 2)
    },
    "mips-ido": {
      isa: "mips-ido",
      sec: "mips/ido-5.3",
      text: JSON.stringify({
        instructions: [
          { left: "lw $v0, %gp_rel(g_state)($gp)", right: "lui $v0, %hi(g_state)", diff_kind: "replace" },
          { left: "bne $a0, $zero, .L1", right: "bne $a0, $zero, .L1", diff_kind: "none" },
          { left: "addiu $v0, $v0, 1", right: "nop", diff_kind: "replace" }
        ]
      }, null, 2)
    },
    "arm-gcc": {
      isa: "arm-gcc",
      sec: "arm/gcc",
      text: JSON.stringify({
        instructions: [
          { left: "push {r4, lr}", right: "stmfd sp!, {r4, lr}", diff_kind: "replace" },
          { left: "ldr r0, [pc, #0x10]", right: "mov r0, #0x12", diff_kind: "replace" },
          { left: "adds r0, r0, #1", right: "addgt r0, r0, #1", diff_kind: "replace" },
          { left: "pop {r4, pc}", right: "ldmfd sp!, {r4, pc}", diff_kind: "replace" }
        ]
      }, null, 2)
    },
    "x64-gcc": {
      isa: "x64-gcc",
      sec: "x64/gcc",
      text: JSON.stringify({
        instructions: [
          { left: "push rbp", right: "lea eax, [rdi + 3]", diff_kind: "replace" },
          { left: "mov rbp, rsp", right: "cmovns eax, edi", diff_kind: "replace" },
          { left: "mov dword ptr [rsp-4], edi", right: "sar eax, 2", diff_kind: "replace" },
          { left: "pop rbp", right: "ret", diff_kind: "replace" }
        ]
      }, null, 2)
    }
  };

  var packsById = {};
  var knownTerms = null;
  var manualSyms = new Set();
  var manualPats = new Set();
  var autoSyms = new Set();
  var autoPats = new Set();
  var lastReasons = {};
  var lastTerms = [];
  var lastInstructions = [];
  var wordTables = {};      // /api/v1/instruction_words, by ISA pack and toolchain
  var querySeq = 0;
  var debounceTimer = null;

  function compileRe(pat, flags) {
    try {
      return new RegExp(pat || "^$", flags || "i");
    } catch (_) {
      return /^$/;
    }
  }

  function hydratePack(raw, mnemonics) {
    var a = raw.asm || {};
    var m = mnemonics || { names: {}, alias: {}, same: {} };
    var arch = raw.arch || "any";
    return {
      id: raw.id,
      arch: arch,
      mnemonics: new Set((m.names[m.alias[arch] || arch] || "").split(" ").filter(Boolean)),
      sameMnemonic: m.same,
      description: raw.description || "",
      symptoms: raw.symptoms || [],
      patterns: raw.patterns || [],
      symptomIds: new Set((raw.symptoms || []).map(function (s) { return s.id; })),
      patternIds: new Set((raw.patterns || []).map(function (p) { return p.id; })),
      asm: {
        registersStr: a.registers || "\\br\\d+\\b",
        registers: compileRe(a.registers || "\\br\\d+\\b", "gi"),
        regFull: compileRe("^(?:" + (a.registers || "\\br\\d+\\b") + ")$", "i"),
        regEnd: compileRe("(?:" + (a.registers || "\\br\\d+\\b") + ")$", "i"),
        frameOps: compileRe(a.frame_ops, "i"),
        fpSetup: compileRe(a.fp_setup, "i"),
        storeOps: compileRe(a.store_ops, "i"),
        loadOps: compileRe(a.load_ops, "i"),
        branchCond: compileRe(a.branch_cond, "i"),
        branchUncond: compileRe(a.branch_uncond, "i"),
        callOps: compileRe(a.call_ops || "^call\\b", "i"),
        retOps: compileRe(a.ret_ops || "^ret\\b", "i"),
        constLoad: compileRe(a.const_load, "i"),
        stackSlot: compileRe(a.stack_slot, "i"),
        extraDetectors: a.extra_detectors || []
      }
    };
  }

  function cleanInstr(text) {
    if (!text) return null;
    var raw = String(text).trim();
    if (!raw || /^[#;@]|^\/\//.test(raw)) return null;
    var t = raw.split(";")[0].replace(/\s+(?:#\s|\/\/|@\s).*$/, "").trim();
    if (!t) return null;
    t = t.replace(RE_ADDR, "").replace(RE_BYTES, "").trim().toLowerCase();
    t = t.replace(RE_HEX_H, function (_all, before, hex) { return before + "0x" + hex.replace(/^0+(?=.)/, ""); }).replace(/\s+/g, " ");
    var m = RE_MNEM.exec(t);
    if (!m) return null;
    var mn = m[0];
    var rest = t.slice(mn.length).trim();
    if (!rest) return BARE_MNEMS.has(mn) ? t : null;
    if (mn.indexOf("(") !== -1) return null;
    return t;
  }

  // Keep in step with _LOCAL_LABEL / _LABEL_JMP in odl/diff.py: a jump inside the function, not a tail jump
  var RE_LOCAL_LABEL = /^(?:short\s+\S+|\$l\w*(?:@\S*)?|\.l\w+|(?:loc|locret|lab)_[0-9a-f]+)$/;
  var LABEL_JMP = "jmp $label";

  function canon(row, pack) {
    if (row == null) return null;
    var t = row.replace(/\[rip[^\]]*\]/g, "[rip]");
    t = t.replace(/\[[^\]]*\]/g, function (m) { return m.replace(/\s*([+\-*])\s*/g, "$1"); });
    t = t.replace(/,\s*/g, ", ").replace(/\s+/g, " ").trim();
    if (pack.arch === "x64" || pack.arch === "x86") {
      t = t.replace(/\?(\w+)@@3[\w@]*/g, "$1"); // a global's decorated name, as _GLOBAL_NAME in odl/diff.py
      var m = /^(call|jmp) (.+)$/.exec(t);
      if (m) {
        var op = m[2];
        if (pack.asm.regFull.test(op) || /\[(?!rip)/.test(op) || (m[1] === "jmp" && /^[+-]?0x[0-9a-f]+$/.test(op))) {
          return t;
        }
        return (m[1] === "jmp" && RE_LOCAL_LABEL.test(op)) ? LABEL_JMP : m[1];
      }
    } else if (pack.arch === "ppc") {
      if (/^bl\s+\S+$/.test(t)) return "bl";
    } else if (pack.arch === "mips") {
      if (/^jal\s+\S+$/.test(t)) return "jal";
    } else if (pack.arch === "arm") {
      if (/^bl\s+\S+$/.test(t)) return "bl";
    }
    return t;
  }

  function cmpKey(row, pack) {
    var c = canon(row, pack);
    if (c == null) return null;
    if (pack.arch === "x64" || pack.arch === "x86") {
      return c.replace(/^(j[a-z]+) [+-]?(?:0x)?[0-9a-f]+$/, "$1 T");
    }
    if (pack.arch === "ppc" || pack.arch === "mips" || pack.arch === "arm" || pack.arch === "arm64" || pack.arch === "sh4" || pack.arch === "m68k") {
      if (pack.asm.branchCond.test(c) || pack.asm.branchUncond.test(c)) {
        return c.replace(/\b(?:0x[0-9a-f]+|\.?l_[0-9a-f]+|lbl_[0-9a-f]+|\.?loc_[0-9a-f]+|[0-9a-f]+)$/, "T");
      }
    }
    return c;
  }

  function normRegs(row, pack) {
    return row.replace(pack.asm.registers, "R");
  }

  // Keep in step with _COMMUTATIVE / _SSE_COMM / _operand_swap in odl/diff.py
  var RE_COMMUTATIVE = /^(?:lea|imul|test|xchg|(?:add|and|or|xor|mul)[bwlq]?|v?(?:add|mul|and|or|xor|min|max)[ps][sd]|v?p(?:add[bwdq]|mul(?:l?[wd]|udq|hw|huw)|and|or|xor)|v?u?comis[sd]|addu|multu?|(?:add|mul)\.[sd]|orr|eor|f(?:add|mul)s?|mullw)\b\.?/i;
  var RE_SSE_COMM = /^v?(?:(?:add|mul|and|or|xor|min|max)[ps][sd]|p(?:add[bwdq]|mul(?:l?[wd]|udq|hw|huw)|and|or|xor))\b/i;
  var RE_REG_COPY = /^v?(?:mov|movaps|movups|movapd|movupd|movdqa|movdqu|movss|movsd)\s+([^,\[\s]+),\s*([^,\[\s]+)$/i;
  var RE_TWO_OP_REG = /^([a-z0-9._]+)\s+([^,\[\s]+),\s*([^,\[\s]+)$/i;
  var RE_THREE_OP_REG = /^([a-z0-9._]+)\s+([^,\[\s]+),\s*([^,\[\s]+),\s*([^,\[\s]+)$/i;
  var RE_WRITE_FIRST_REG = /^([a-z0-9._]+)\s+([^,\[\s]+)\s*,/i;

  function copyCommSwaps(aStream, bStream, pack) {
    function extract(stream) {
      var lastCopy = {};
      var found = new Set();
      stream.forEach(function (r) {
        var mc = RE_REG_COPY.exec(r);
        if (mc && pack.asm.regFull.test(mc[1]) && pack.asm.regFull.test(mc[2]) && mc[1] !== mc[2]) {
          Object.keys(lastCopy).forEach(function (k) { if (k === mc[1] || lastCopy[k] === mc[1]) delete lastCopy[k]; });
          lastCopy[mc[1]] = mc[2];
          return;
        }
        var mo = RE_TWO_OP_REG.exec(r);
        if (mo && RE_COMMUTATIVE.test(r) && pack.asm.regFull.test(mo[2]) && pack.asm.regFull.test(mo[3])) {
          var s1 = lastCopy[mo[2]];
          if (s1 && s1 !== mo[2] && s1 !== mo[3]) found.add(mo[1] + "|" + mo[2] + "|" + s1 + "|" + mo[3]);
          Object.keys(lastCopy).forEach(function (k) { if (k === mo[2] || lastCopy[k] === mo[2]) delete lastCopy[k]; });
          return;
        }
        var mw = RE_WRITE_FIRST_REG.exec(r);
        if (mw && NO_WRITE.indexOf(mw[1]) === -1 && pack.asm.regFull.test(mw[2])) {
          Object.keys(lastCopy).forEach(function (k) { if (k === mw[2] || lastCopy[k] === mw[2]) delete lastCopy[k]; });
        }
      });
      return found;
    }
    var sa = extract(aStream), sb = extract(bStream);
    var out = [];
    sa.forEach(function (k) {
      if (sb.has(k)) return;
      var parts = k.split("|");
      var rev = parts[0] + "|" + parts[1] + "|" + parts[3] + "|" + parts[2];
      if (sb.has(rev) && !sa.has(rev)) out.push(parts[0]);
    });
    return out;
  }

  // Keep in step with _pair_copy_comm_swaps in odl/diff.py: row-local form for diffs too long for copyCommSwaps.
  function pairCopyCommSwaps(pairs, pack) {
    var found = [];
    pairs.forEach(function (pr, k) {
      var ml = RE_TWO_OP_REG.exec(pr[0]), mr = RE_TWO_OP_REG.exec(pr[1]);
      if (!ml || !mr || !RE_COMMUTATIVE.test(pr[0]) || ml[1] !== mr[1]) return;
      var dst = ml[2], ls = ml[3], rs = mr[3];
      if (dst !== mr[2] || ls === rs || !pack.asm.regFull.test(dst) || !pack.asm.regFull.test(ls) || !pack.asm.regFull.test(rs)) return;
      for (var j = k - 1; j >= Math.max(0, k - 3); j--) {
        var cl = RE_REG_COPY.exec(pairs[j][0]), cr = RE_REG_COPY.exec(pairs[j][1]);
        if (cl && cr && cl[1] === dst && cr[1] === dst) {
          if (cl[2] === rs && cr[2] === ls) found.push(ml[1]);
          break;
        }
      }
    });
    return found;
  }

  // Keep in step with _traded_reg_swaps in odl/diff.py: two values trade registers, then meet in an unchanged `op A, B`.
  var NO_WRITE = ["cmp", "test", "ucomiss", "ucomisd", "comiss", "comisd", "vucomiss", "vucomisd", "vcomiss", "vcomisd"];
  function tradedRegSwaps(rows, pack) {
    var seq = rows.map(function (rw) {
      return [rw[1] != null ? canon(rw[1], pack) : null, rw[2] != null ? canon(rw[2], pack) : null,
        rw[1] != null && rw[2] != null && cmpKey(rw[1], pack) === cmpKey(rw[2], pack)];
    });
    var found = [];
    seq.forEach(function (row, k) {
      var m = (row[2] && row[0]) ? RE_TWO_OP_REG.exec(row[0]) : null;
      if (!m || !RE_COMMUTATIVE.test(row[0])) return;
      var a = m[2], b = m[3];
      if (a === b || !pack.asm.regFull.test(a) || !pack.asm.regFull.test(b)) return;
      var esc = function (x) { return x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); };
      var trade = new RegExp("\\b(?:" + esc(a) + "|" + esc(b) + ")\\b", "g");
      var swap = function (x) { return x.replace(trade, function (t) { return t === a ? b : a; }); };
      var left = [], right = [];
      for (var j = k - 1; j >= Math.max(0, k - 12); j--) {
        var p = seq[j];
        if (p[2]) {
          var w = RE_WRITE_FIRST_REG.exec(p[0] || "");
          if (w && (w[2] === a || w[2] === b) && NO_WRITE.indexOf(w[1]) === -1) break;
          continue;
        }
        if (p[0]) left.push(p[0]);
        if (p[1]) right.push(p[1]);
      }
      if (left.some(function (x) { return swap(x) !== x; }) && left.map(swap).sort().join("\n") === right.slice().sort().join("\n")) found.push(m[1]);
    });
    return found;
  }

  // Keep in step with _sse_row_swap in odl/diff.py: an operand swap, not a register rename.
  function sseRowSwap(l, r, pack) {
    if (l === r || !RE_SSE_COMM.test(l) || l.split(" ")[0] !== r.split(" ")[0]) return false;
    if (operandSwap(l, r)) return true;
    var ml = RE_TWO_OP_REG.exec(l), mr = RE_TWO_OP_REG.exec(r);
    if (!ml || !mr || normRegs(l, pack) !== normRegs(r, pack)) return false;
    return ml[2] === mr[3] || ml[3] === mr[2];
  }

  function operandSwap(l, r) {
    if (l === r || l.split(" ")[0] !== r.split(" ")[0]) return false;
    var m3l = RE_THREE_OP_REG.exec(l), m3r = RE_THREE_OP_REG.exec(r);
    if (m3l && m3r && RE_COMMUTATIVE.test(l)) {
      return m3l[2] === m3r[2] && m3l[3] === m3r[4] && m3l[4] === m3r[3];
    }
    function toks(x) { return (x.match(/[^\s,+\[\]()]+/g) || []).sort().join("|"); }
    if (toks(l) !== toks(r)) return false;
    function outside(x) { return x.replace(/\[[^\]]*\]/g, "[]"); }
    function inside(x) {
      return (x.match(/\[[^\]]*\]/g) || []).map(function (m) { return m.slice(1, -1).split("+").sort().join("+"); }).join("|");
    }
    return (outside(l) === outside(r) && inside(l) === inside(r)) || RE_COMMUTATIVE.test(l);
  }

  // Keep in step with _saved_reg_test / _width_changes / _unaligned_reg_trades in odl/diff.py
  var RE_SAVED_REG = /^mov (?:(?:qword ptr )?\[rsp(?:\+\w+)?\], (?:rbx|rbp|rsi|rdi|r1[2-5])|(?:rbx|rbp|rsi|rdi|r1[2-5]), (?:qword ptr )?\[rsp(?:\+\w+)?\])$/;
  var RE_WIDE_MEM = /\b(byte|word|dword|qword) ptr ((?:[^\s,\[]*\[[^\]]+\])|[^\s,]+)/;

  var RE_ALIAS_SAVE = /^mov (?:(?:qword ptr )?\[(rax|r11)(?:-\w+|\+(?:0x)?(?:8|10|16|18|24|20|32))\], (?:rbx|rbp|rsi|rdi|r1[2-5])|(?:rbx|rbp|rsi|rdi|r1[2-5]), (?:qword ptr )?\[(r11)[+-]\w+\])$/;

  function savedRegTest(pack, text) {
    if (pack.asm.extraDetectors.indexOf("home-slot") === -1) return function () { return false; };
    var copies = new Set(), re = /\b(?:mov (rax|r11), ?rsp\b|lea (r11), ?(?:qword ptr )?\[rsp)/g, m;
    var t = text.replace(/[ \t]+/g, " ");
    while ((m = re.exec(t)) !== null) copies.add(m[1] || m[2]);
    return function (row) {
      if (RE_SAVED_REG.test(row)) return true;
      var a = copies.size ? RE_ALIAS_SAVE.exec(row) : null;
      return Boolean(a) && copies.has(a[1] || a[2]);
    };
  }

  function widthChanges(orig, new_, pack) {
    function widths(rows) {
      var out = new Map();
      rows.forEach(function (r) {
        var m = RE_WIDE_MEM.exec(r);
        if (!m || /^\[[re][sb]p\b/.test(m[2])) return; // a bare stack slot may hold different variables
        var k = normRegs(m[2], pack);
        if (!out.has(k)) out.set(k, new Set());
        out.get(k).add(m[1]);
      });
      return out;
    }
    function lacks(a, b) { return Array.from(a).some(function (x) { return !b.has(x); }); }
    var wo = widths(orig), wn = widths(new_), n = 0;
    wo.forEach(function (ws, k) { if (wn.has(k) && lacks(ws, wn.get(k)) && lacks(wn.get(k), ws)) n++; });
    return n;
  }

  // Whether two rows name the same registers, at most at another width (`test al, al` and `test eax, eax`).
  function sameRegisters(l, r, pack) {
    var fams = [l, r].map(function (x) { return (x.match(pack.asm.registers) || []).map(function (m) { return regFamily(m.toLowerCase()); }).join(" "); });
    return fams[0] === fams[1];
  }
  function widthOnly(pr, pack) {
    return pr[0] !== pr[1] && pr[0].split(" ")[0] === pr[1].split(" ")[0] && normRegs(pr[0], pack) === normRegs(pr[1], pack) && sameRegisters(pr[0], pr[1], pack);
  }
  function regFamily(reg) {
    var m = /^[re]?([abcd])[xlh]$/.exec(reg);
    if (m) return "r" + m[1] + "x";
    m = /^[re]?(si|di|bp|sp)l?$/.exec(reg);
    if (m) return "r" + m[1];
    m = /^(r\d+)[dwb]$/.exec(reg);
    return m ? m[1] : reg;
  }

  function unalignedRegTrades(orig, new_, pack) {
    if (!orig.length || !new_.length || orig.length > 200 || new_.length > 200) return 0;
    var ko = orig.map(function (r) { return normRegs(r, pack); }), kn = new_.map(function (r) { return normRegs(r, pack); });
    var best = [], i, j;
    for (i = 0; i <= ko.length; i++) best.push(new Array(kn.length + 1).fill(0));
    for (i = ko.length - 1; i >= 0; i--) {
      for (j = kn.length - 1; j >= 0; j--) {
        best[i][j] = ko[i] === kn[j] ? best[i + 1][j + 1] + 1 : Math.max(best[i + 1][j], best[i][j + 1]);
      }
    }
    if (5 * best[0][0] < 4 * Math.min(ko.length, kn.length)) return 0;
    var fams = function (r) { return (r.match(pack.asm.registers) || []).map(function (x) { return regFamily(x.toLowerCase()); }); };
    var renames = [], seen = new Set();
    i = 0; j = 0;
    while (i < ko.length && j < kn.length) {
      if (ko[i] === kn[j]) {
        var fo = fams(orig[i]), fn = fams(new_[j]), row = [];
        fo.forEach(function (a, k) { if (k < fn.length && a !== fn[k]) { row.push([a, fn[k]]); seen.add(a + ">" + fn[k]); } });
        renames.push(row);
        i++; j++;
      } else if (best[i + 1][j] >= best[i][j + 1]) i++;
      else j++;
    }
    return renames.filter(function (row) { return row.some(function (p) { return seen.has(p[1] + ">" + p[0]); }); }).length;
  }

  function parseIntAuto(s) {
    var t = String(s || "").trim().toLowerCase();
    if (/^-?0x[0-9a-f]+$/.test(t)) return parseInt(t, 16);
    if (/^-?[0-9a-f]+h$/.test(t)) return parseInt(t.slice(0, -1), 16);
    if (/^-?\d+$/.test(t)) return parseInt(t, 10);
    return NaN;
  }

  function parseSlot(row, pack) {
    var m = pack.asm.stackSlot.exec(row);
    if (!m) return null;
    if (m.length >= 4 && m[3] !== undefined) {
      var n = parseIntAuto(m[3]);
      if (isNaN(n)) return null;
      return [m[1].toLowerCase(), (m[2] === "-" ? -1 : 1) * n];
    }
    if (m.length >= 3 && m[2] !== undefined) {
      var n2 = parseIntAuto(m[1]);
      if (isNaN(n2)) return null;
      return [m[2].toLowerCase(), n2];
    }
    return null;
  }

  function formatObjdiffSide(side) {
    if (side == null) return [null, null, ""];
    if (typeof side === "string") return [null, cleanInstr(side), ""];
    if (typeof side !== "object") return [null, null, ""];
    var off = side.offset !== undefined ? side.offset : side.address;
    if (typeof off === "string") off = parseIntAuto(off);
    if (typeof off !== "number" || isNaN(off)) off = null;
    var dk = String(side.diff_kind || side.kind || "").toLowerCase();
    var rawTxt = side.formatted || side.text || side.instruction || side.disasm;
    var text = Array.isArray(rawTxt)
      ? rawTxt.map(function (x) { return (x && typeof x === "object") ? String(x.text || "") : String(x || ""); }).join("")
      : rawTxt;
    if (!text) {
      var mn = side.mnemonic || side.opcode || side.op;
      var args = side.args !== undefined ? side.args : side.operands;
      if (mn) {
        if (Array.isArray(args)) {
          text = (mn + " " + args.map(function (a) {
            return (a && typeof a === "object") ? String(a.formatted || a.value || a.text || "") : String(a == null ? "" : a);
          }).filter(Boolean).join(", ")).trim();
        } else if (args) {
          text = (mn + " " + args).trim();
        } else {
          text = String(mn);
        }
      }
    }
    return [off, cleanInstr(text), dk];
  }

  function extractObjdiff(data, pack) {
    if (!data || typeof data !== "object" || Array.isArray(data)) return null;
    if (Array.isArray(data.functions) && data.functions.every(function (f) { return f && typeof f === "object" && "errors" in f && !("instructions" in f); })) {
      var errs = [];
      data.functions.forEach(function (f) { (f.errors || []).forEach(function (e) { errs.push(String(e)); }); });
      return { format: "f4check-json", orig: [], new_: [], other: errs.join("\n"), rows: [], relocMismatches: 0 };
    }
    var rawRows = [];
    function collectPaired(items) {
      items.forEach(function (it) {
        if (!it || typeof it !== "object") return;
        var dk = String(it.diff_kind || it.kind || "").toLowerCase();
        var lObj, rObj;
        if ("current" in it && "base" in it && !("left" in it)) {
          lObj = it.base;
          rObj = it.current;
        } else {
          lObj = "left" in it ? it.left : ("target" in it ? it.target : it.orig);
          rObj = "right" in it ? it.right : ("base" in it ? it.base : it.compiled);
        }
        var l = formatObjdiffSide(lObj);
        var r = formatObjdiffSide(rObj);
        var eff = dk || l[2] || r[2];
        if (l[1] || r[1]) rawRows.push([l[0] != null ? l[0] : r[0], l[1], r[1], eff]);
      });
    }
    function collectTwoSided(ls, rs) {
      var n = Math.max(ls.length, rs.length);
      for (var i = 0; i < n; i++) {
        var l = i < ls.length ? formatObjdiffSide(ls[i]) : [null, null, ""];
        var r = i < rs.length ? formatObjdiffSide(rs[i]) : [null, null, ""];
        if (l[1] || r[1]) rawRows.push([l[0] != null ? l[0] : r[0], l[1], r[1], l[2] || r[2]]);
      }
    }
    var matched = false, fmtName = "objdiff-json";
    if (data.diff_output && Array.isArray(data.diff_output.rows)) {
      collectPaired(data.diff_output.rows); matched = true; fmtName = "decompme-json";
    } else if (Array.isArray(data.instructions)) { collectPaired(data.instructions); matched = true; }
    else if (Array.isArray(data.rows)) {
      collectPaired(data.rows); matched = true;
      if (data.rows.some(function (r) { return r && typeof r === "object" && "current" in r && "base" in r; })) fmtName = "decompme-json";
    }
    else if (data.left && data.right && Array.isArray(data.left.instructions || data.left.rows) && Array.isArray(data.right.instructions || data.right.rows)) {
      collectTwoSided(data.left.instructions || data.left.rows, data.right.instructions || data.right.rows);
      matched = true;
    } else if (Array.isArray(data.symbols)) {
      data.symbols.forEach(function (s) {
        if (!s || typeof s !== "object") return;
        if (Array.isArray(s.instructions)) { collectPaired(s.instructions); matched = true; }
        else if (s.left && s.right && Array.isArray(s.left.instructions) && Array.isArray(s.right.instructions)) {
          collectTwoSided(s.left.instructions, s.right.instructions); matched = true;
        }
      });
    } else if (Array.isArray(data.sections)) {
      data.sections.forEach(function (sec) {
        if (!sec || !Array.isArray(sec.symbols)) return;
        sec.symbols.forEach(function (s) {
          if (s && Array.isArray(s.instructions)) { collectPaired(s.instructions); matched = true; }
        });
      });
    }
    if (!matched) return null;
    var rows = [], orig = [], new_ = [], reloc = 0;
    rawRows.forEach(function (rw) {
      rows.push([rw[0], rw[1], rw[2]]);
      if (rw[3].indexOf("reloc") !== -1) reloc++;
      var exp = Boolean(rw[3]) && ["none", "equal", "match", "same"].indexOf(rw[3]) === -1;
      if (exp || cmpKey(rw[1], pack) !== cmpKey(rw[2], pack)) {
        if (rw[1] != null) orig.push(canon(rw[1], pack) || rw[1]);
        if (rw[2] != null) new_.push(canon(rw[2], pack) || rw[2]);
      }
    });
    return { format: fmtName, orig: orig, new_: new_, other: "", rows: rows, relocMismatches: reloc };
  }

  function parseDiff(text, pack) {
    var norm = String(text || "").replace(/\r\n/g, "\n");
    var st0 = norm.trimStart();
    if (st0.startsWith("{") || st0.startsWith("[")) {
      try {
        var parsed = extractObjdiff(JSON.parse(st0), pack);
        if (parsed) return parsed;
      } catch (_) {}
    }
    var orig = [], new_ = [], other = [], rows = [];
    norm.split("\n").forEach(function (raw) {
      var line = raw.replace(/\s+$/, "");
      if (!line.trim()) return;
      var st = line.trimStart();
      if (st.startsWith("---") || st.startsWith("+++") || st.startsWith("@@")) { other.push(line); return; }
      var side = null, body = "";
      if (RE_ORIG.test(st)) { side = "o"; body = st.replace(RE_ORIG, ""); }
      else if (RE_NEW.test(st)) { side = "n"; body = st.replace(RE_NEW, ""); }
      else if ((st[0] === "-" || st[0] === "<") && st.length > 1 && !st.startsWith("<-")) { side = "o"; body = st.slice(1); }
      else if ((st[0] === "+" || st[0] === ">") && st.length > 1 && !st.startsWith("+0x")) { side = "n"; body = st.slice(1); }
      else {
        var m = RE_ROW.exec(line);
        if (m) {
          var lraw = m[3], rraw = m[4];
          if (/^(?:original|target|left)/i.test(lraw) && /^(?:yours|ours|compiled|base|right)$/i.test(rraw.trim())) {
            other.push(line); return;
          }
          var lt = cleanInstr(lraw), rt = cleanInstr(rraw);
          if ((lt || rt) && (!lraw.trim() || lt) && (!rraw.trim() || rt)) {
            var off = m[2] != null ? parseInt(m[2], 16) : null;
            rows.push([off, lt, rt]);
            return;
          }
        }
        var parts = st.split(/\s+(?:!=|<>|=>|->)\s+/);
        if (parts.length === 2) {
          var il = cleanInstr(parts[0]), ir = cleanInstr(parts[1]);
          if (il && ir && il !== ir) {
            orig.push(canon(il, pack) || il);
            new_.push(canon(ir, pack) || ir);
            return;
          }
        }
        other.push(line);
        return;
      }
      var ins = cleanInstr(body);
      if (!ins) other.push(line);
      else (side === "o" ? orig : new_).push(canon(ins, pack) || ins);
    });
    rows.forEach(function (rw) {
      if (cmpKey(rw[1], pack) !== cmpKey(rw[2], pack)) {
        if (rw[1] != null) orig.push(canon(rw[1], pack) || rw[1]);
        if (rw[2] != null) new_.push(canon(rw[2], pack) || rw[2]);
      }
    });
    return { format: rows.length ? "aligned" : "unified", orig: orig, new_: new_, other: other.join("\n"), rows: rows, relocMismatches: 0 };
  }

  function extractIdentifiers(text) {
    var out = {};
    function bump(tok) {
      var k = tok.toLowerCase().replace(/\.(?:h|hpp|inl|cpp)$/, "");
      out[k] = (out[k] || 0) + 1;
    }
    var m, reImp = /__imp_([A-Za-z_][A-Za-z0-9_]{3,})/g;
    while ((m = reImp.exec(text)) !== null) bump(m[1]);
    var reId = /[A-Za-z_][A-Za-z0-9_]*(?:\.(?:h|hpp|inl|cpp))?/g;
    while ((m = reId.exec(text)) !== null) {
      var tok = m[0];
      if (tok.length < 4 || /^[0-9A-Fa-f_]+$/.test(tok)) continue;
      if (SKIP_PREFIX.some(function (p) { return tok.startsWith(p); })) continue;
      if (ID_STOP.has(tok.toLowerCase()) || RE_TYPE_WORD.test(tok)) continue;
      if (/\.(?:h|hpp|inl|cpp)$/.test(tok) || /[a-z][A-Z]|[A-Z]{2}[a-z]|[A-Za-z0-9]_[A-Za-z0-9]/.test(tok)) {
        bump(tok);
      }
    }
    return out;
  }

  // Rows of each side outside the matching blocks, as Python's difflib.SequenceMatcher(autojunk=False) finds them.
  function unmatched(ka, kb) {
    var inA = new Array(ka.length).fill(false), inB = new Array(kb.length).fill(false);
    var todo = [[0, ka.length, 0, kb.length]];
    while (todo.length) {
      var q = todo.pop(), bi = q[0], bj = q[2], size = 0, prev = new Map();
      for (var i = q[0]; i < q[1]; i++) {
        var cur = new Map();
        for (var j = q[2]; j < q[3]; j++) {
          if (ka[i] !== kb[j]) continue;
          var n = (prev.get(j - 1) || 0) + 1;
          cur.set(j, n);
          if (n > size) { size = n; bi = i - n + 1; bj = j - n + 1; }
        }
        prev = cur;
      }
      if (!size) continue;
      for (var x = 0; x < size; x++) { inA[bi + x] = true; inB[bj + x] = true; }
      todo.push([q[0], bi, q[2], bj], [bi + size, q[1], bj + size, q[3]]);
    }
    return [inA, inB];
  }

  function movedRows(a, b, pack) {
    var keys = [function (r) { return r; }, function (r) { return normRegs(r, pack); }];
    for (var k = 0; k < keys.length; k++) {
      var ka = a.map(keys[k]), kb = b.map(keys[k]);
      var hit = unmatched(ka, kb);
      var left = kb.filter(function (_, j) { return !hit[1][j]; });
      var out = a.filter(function (_, i) {
        if (hit[0][i]) return false;
        var at = left.indexOf(ka[i]);
        if (at === -1) return false;
        left.splice(at, 1);
        return true;
      });
      if (out.length) return out;
    }
    return [];
  }

  // Keep in step with _analyse_branches in odl/diff.py: aligned x86/x64 rows, read with their jump targets.
  function analyseBranchRows(rows, pack, addSym) {
    var offs = new Map();
    rows.forEach(function (rw, k) { if (rw[0] != null && !offs.has(rw[0])) offs.set(rw[0], k); });
    var sorted = Array.from(offs.keys()).sort(function (a, b) { return a - b; });
    var same = rows.map(function (rw) { return rw[1] != null && rw[2] != null && cmpKey(rw[1], pack) === cmpKey(rw[2], pack); });
    var oneSided = rows.map(function (rw) { return (rw[1] == null) !== (rw[2] == null); });
    var target = function (m) { return parseInt(m[3], 16) * (m[2] === "-" ? -1 : 1); };
    var anchor = 0, layout = false, rot = false;
    rows.forEach(function (rw, k) {
      if (rw[0] != null) anchor = rw[0];
      var cl = canon(rw[1], pack), cr = canon(rw[2], pack);
      if (cl && cr) {
        var ml = RE_REL_X86.exec(cl), mr = RE_REL_X86.exec(cr);
        var jl = ml ? ml[1] === "jmp" : null, jr = mr ? mr[1] === "jmp" : null; // null: not a jump
        if (jl !== jr && cl !== cr) {
          layout = true;
          if ((ml || mr)[1] === "jmp" && target(ml || mr) <= anchor) rot = true;
          return;
        }
        if (!ml || !mr) return;
        var tl = target(ml), tr = target(mr);
        if (ml[1] !== mr[1]) { layout = true; return; }
        if (tl === tr || rw[0] == null) return;
        var key = sorted.find(function (x) { return x >= tl; });
        if (key !== undefined) {
          var t = offs.get(key), lo = Math.min(k, t), hi = Math.max(k, t);
          if (same.slice(lo, hi + 1).every(Boolean) && !oneSided.slice(0, hi + 1).some(Boolean)) layout = true;
        }
        if ((tl < anchor) !== (tr < anchor) && Math.abs(tl - tr) > 8) { layout = true; rot = true; }
      } else if (Boolean(cl) !== Boolean(cr)) {
        var m = RE_REL_X86.exec(cl || cr);
        if (m) {
          layout = true;
          if (m[1] === "jmp" && target(m) <= anchor) rot = true;
        }
      }
    });
    if (layout) addSym("branch-layout", "conditional jumps differ in order or direction", 1);
    if (rot) addSym("loop-rotation", "a loop is entered or closed with a different jump", 1);
  }

  // Keep in step with mnemonic() in odl/mnemonics.py
  function mnemonic(word, pack) {
    var known = pack.mnemonics, w = word.toLowerCase();
    if ((pack.arch === "x86" || pack.arch === "x64") && Object.prototype.hasOwnProperty.call(pack.sameMnemonic, w)) w = pack.sameMnemonic[w];
    if (known.has(w)) return w;
    var bare = w.replace(/[.+-]+$/, "");
    if (["ppc", "sh4", "m68k", "mips", "arm64"].indexOf(pack.arch) !== -1 && known.has(bare)) return bare;
    var head = w.split(".")[0];
    return ["m68k", "mips", "arm"].indexOf(pack.arch) !== -1 && known.has(head) ? head : "";
  }

  // Keep in step with _instructions_that_differ in odl/diff.py
  function instructionsThatDiffer(orig, new_, pack) {
    var count = new Map();
    [[orig, 1], [new_, -1]].forEach(function (side) {
      side[0].forEach(function (r) {
        var m = mnemonic(r.split(" ")[0], pack);
        if (m) count.set(m, (count.get(m) || 0) + side[1]);
      });
    });
    return Array.from(count.keys()).filter(function (m) { return count.get(m) !== 0; }).sort();
  }

  // Keep in step with near_by_instructions in odl/diff.py: the rules whose text names the instructions that differ.
  // Worked out here, so that the names of the instructions need not be sent.
  function nearByInstructions(ops, index) {
    var words = function (s) { return new Set(String(s).split(" ")); };
    var texts = ((index && index.rules) || []).map(function (r) { return { id: String(r[0]), head: words(r[1]), body: words(r[2]) }; });
    var n = texts.length, weight = {}, total = 0, best = {};
    ops.forEach(function (op) {
      var df = texts.filter(function (t) { return t.head.has(op) || t.body.has(op); }).length;
      if (df) total += weight[op] = Math.max(0.05, Math.log(n / df) / Math.log(n + 1));
    });
    texts.forEach(function (t) {
      var got = 0;
      Object.keys(weight).forEach(function (op) {
        if (t.head.has(op)) got += weight[op];
        else if (t.body.has(op)) got += 0.5 * weight[op];
      });
      if (got) best[t.id] = Math.max(best[t.id] || 0, Math.round(1000 * got / total) / 1000);
    });
    var out = {};
    Object.keys(best).sort(function (a, b) { return (best[b] - best[a]) || (a < b ? -1 : 1); })
      .slice(0, MAX_NEAR_SENT).forEach(function (id) { out[id] = best[id]; });
    return out;
  }

  function analyseDiff(text, pack) {
    var parsed = parseDiff(text, pack);
    var orig = parsed.orig, new_ = parsed.new_, rows = parsed.rows, other = parsed.other;
    var low = (other + "\n" + orig.concat(new_).join("\n")).toLowerCase();
    var raw = rows.map(function (r) { return r[1] || ""; }).concat(rows.map(function (r) { return r[2] || ""; }), orig, new_, [other]).join("\n").toLowerCase();
    var pairs = [], blank = 0;
    if (rows.length) {
      rows.forEach(function (rw) {
        if (rw[1] != null && rw[2] != null && cmpKey(rw[1], pack) !== cmpKey(rw[2], pack)) {
          pairs.push([canon(rw[1], pack), canon(rw[2], pack)]);
        } else if (rw[1] != null && rw[2] == null) blank++;
        else if (rw[1] == null && rw[2] != null) blank--;
      });
    } else if (orig.length === new_.length) {
      for (var i = 0; i < orig.length; i++) pairs.push([orig[i], new_[i]]);
    }

    var symWhy = {}, symSup = {}, patWhy = {}, patSup = {};
    function addSym(s, why, w) {
      if (!pack.symptomIds.has(s)) return;
      if (!symWhy[s]) symWhy[s] = why;
      symSup[s] = Math.max(symSup[s] || 0, Math.max(1, w || 1));
    }
    function addPat(p, w, why) {
      if (w > 0 && pack.patternIds.has(p) && !patWhy[p]) {
        patWhy[p] = why;
        patSup[p] = w;
      }
    }

    // 1. Frame size & stack layout
    var fo = orig.filter(function (r) { return pack.asm.frameOps.test(r); });
    var fn = new_.filter(function (r) { return pack.asm.frameOps.test(r); });
    var frameDelta = 0;
    pairs.forEach(function (pr) {
      if (pack.asm.frameOps.test(pr[0]) && pack.asm.frameOps.test(pr[1]) && pr[0].split(" ")[0] === pr[1].split(" ")[0]) {
        var dl = parseIntAuto(pr[0].split(",").pop()), dr = parseIntAuto(pr[1].split(",").pop());
        if (!isNaN(dl) && !isNaN(dr)) frameDelta = dr - dl;
      }
    });
    var frames = new Set(fo.concat(fn));
    if (frames.size !== new Set(fo).size || frames.size !== new Set(fn).size) {
      addSym("frame-size", "stack frame allocation amounts differ", frames.size);
    } else if (rows.length) {
      var fpo = orig.some(function (r) { return pack.asm.fpSetup.test(r); });
      var fpn = new_.some(function (r) { return pack.asm.fpSetup.test(r); });
      if (fpo !== fpn) addSym("frame-size", "a frame pointer is set up on one side only", 1);
    }
    for (var pi = 0; pi < pairs.length; pi++) {
      var sl = parseSlot(pairs[pi][0], pack), sr = parseSlot(pairs[pi][1], pack);
      if (sl && sr && sl[0] === sr[0] && (sr[1] - sl[1]) !== frameDelta && (sr[1] - sl[1]) !== 0 && pairs[pi][0].split(" ")[0] === pairs[pi][1].split(" ")[0]) {
        addSym("stack-layout", "a stack slot is placed at a different offset", 1);
        break;
      }
    }

    // 2. Register swap & commutative operand order
    var rswaps = pairs.filter(function (pr) {
      return pr[0] !== pr[1] && pr[0].split(" ")[0] === pr[1].split(" ")[0] && normRegs(pr[0], pack) === normRegs(pr[1], pack) && !sameRegisters(pr[0], pr[1], pack);
    }).length;
    var fullO = rows.length ? rows.filter(function (rw) { return rw[1] != null; }).map(function (rw) { return canon(rw[1], pack); }) : orig;
    var fullN = rows.length ? rows.filter(function (rw) { return rw[2] != null; }).map(function (rw) { return canon(rw[2], pack); }) : new_;
    var copySwaps = (fullO.length <= 200 && fullN.length <= 200) ? copyCommSwaps(fullO, fullN, pack) : pairCopyCommSwaps(pairs, pack);
    var traded = rows.length ? tradedRegSwaps(rows, pack) : [];
    var oswaps = pairs.filter(function (pr) { return operandSwap(pr[0], pr[1]); }).length;
    if (!oswaps && orig.length <= 50 && new_.length <= 50) {
      var origSet = new Set(orig), newSet = new Set(new_);
      var uOrig = orig.filter(function (r) { return !newSet.has(r); });
      var uNew = new_.filter(function (r) { return !origSet.has(r); });
      oswaps = uOrig.filter(function (lo) { return uNew.some(function (rn) { return operandSwap(lo, rn); }); }).length;
    }
    if (oswaps) addSym("operand-order", "same instruction and operands, but the operands are in a different order", 2 * oswaps + 1);
    else if (copySwaps.length) addSym("operand-order", "a 2-operand destructive copy+commutative-op sequence swaps its two input registers", 2 * copySwaps.length + 1);
    else if (traded.length) addSym("operand-order", "two values trade registers before an unchanged commutative operation, so its operands are swapped", 2 * traded.length + 1);
    copySwaps = copySwaps.concat(traded);
    if (rswaps > oswaps) addSym("register-swap", "same mnemonics and structure, only registers differ", 2 * (rswaps - oswaps));
    else if (rswaps && !oswaps) addSym("register-swap", "same mnemonics and structure, only registers differ", 2 * rswaps);
    else if (!rows.length && orig.length !== new_.length) {
      var trades = unalignedRegTrades(orig, new_, pack);
      if (trades) addSym("register-swap", "two registers trade places in rows that are otherwise the same", 2 * trades);
    }

    // 3. Store & load order
    var mv = (orig.length && new_.length && orig.length + new_.length <= 50) ? movedRows(orig, new_, pack) : [];
    if (rows.length && orig.length + new_.length <= 50) {
      var onlyL = rows.filter(function (rw) { return rw[1] != null && rw[2] == null; }).map(function (rw) { return canon(rw[1], pack); });
      var onlyR = rows.filter(function (rw) { return rw[1] == null && rw[2] != null; }).map(function (rw) { return canon(rw[2], pack); });
      if (onlyL.length && onlyR.length) {
        var rest = onlyR.slice();
        var crossed = onlyL.filter(function (r) {
          var at = rest.indexOf(r);
          if (at !== -1) rest.splice(at, 1);
          return at !== -1;
        });
        mv = mv.concat(crossed.length ? crossed : movedRows(onlyL, onlyR, pack));
      }
    }
    var saved = savedRegTest(pack, raw);
    mv = mv.filter(function (r) { return !saved(r); });
    var stMv = mv.filter(function (r) { return pack.asm.storeOps.test(r); });
    var ldMv = mv.filter(function (r) { return pack.asm.loadOps.test(r) && !pack.asm.storeOps.test(r); });
    if (stMv.length) addSym("store-order", "same memory stores appear in a different order", stMv.length);
    if (ldMv.length) addSym("load-order", "same memory loads appear in a different order", ldMv.length);

    // 4. Constant-pool loads
    var co = orig.filter(function (r) { return pack.asm.constLoad.test(r); }).map(function (r) { return normRegs(r, pack); }).sort();
    var cn = new_.filter(function (r) { return pack.asm.constLoad.test(r); }).map(function (r) { return normRegs(r, pack); }).sort();
    if (co.join("|") !== cn.join("|")) addSym("constant-load", "constant-pool or literal loads differ", Math.abs(co.length - cn.length) + 1);

    // 5. Tail-call
    var tail = false;
    if (orig.length && new_.length) {
      var ends = function (r) { return pack.asm.branchUncond.test(r) && r !== LABEL_JMP; };
      var leaves = function (r) { return ends(r) && !RE_REL_X86.test(r); };
      var jo = orig.filter(leaves), jn = new_.filter(leaves);
      var hco = orig.some(function (r) { return pack.asm.callOps.test(r); });
      var hcn = new_.some(function (r) { return pack.asm.callOps.test(r); });
      var hro = orig.slice(-3).some(function (r) { return pack.asm.retOps.test(r); });
      var hrn = new_.slice(-3).some(function (r) { return pack.asm.retOps.test(r); });
      var leg = (ends(orig[orig.length - 1]) && hcn && hrn) || (ends(new_[new_.length - 1]) && hco && hro);
      if (leg || (jo.length !== jn.length && ((jo.length && hcn) || (jn.length && hco)))) {
        tail = true;
        addSym("tail-call", (jo.length && jn.length && !leg) ? "the number of tail jumps differs" : "one side tail-calls (jump) while the other emits call + return", 2);
      }
    }

    // 6. Extent & unresolved symbols
    if (low.indexOf("extent differs") !== -1) addSym("extent", "checker reports function extent differs", 2);
    else if (blank) addSym("extent", "rows are present on one side only", Math.abs(blank));
    if (parsed.relocMismatches > 0 || low.indexOf("unresolved original symbol") !== -1 || low.indexOf("relocation target differs") !== -1) {
      addSym("unresolved-symbol", "a relocation target or original symbol mismatches", Math.max(1, parsed.relocMismatches));
    }

    // 7. Branch layout & loop rotation
    var bco = orig.filter(function (r) { return pack.asm.branchCond.test(r); }).map(function (r) { return r.split(" ")[0]; });
    var bcn = new_.filter(function (r) { return pack.asm.branchCond.test(r); }).map(function (r) { return r.split(" ")[0]; });
    var buo = orig.filter(function (r) { return pack.asm.branchUncond.test(r); });
    var bun = new_.filter(function (r) { return pack.asm.branchUncond.test(r); });
    if (rows.length && (pack.arch === "x64" || pack.arch === "x86")) {
      analyseBranchRows(rows, pack, addSym);
    } else if ((bco.length || bcn.length) && bco.join(",") !== bcn.join(",")) {
      addSym("branch-layout", "conditional branches differ in order or direction", 1);
      if (orig.length && new_.length && (pack.asm.branchUncond.test(orig[0]) !== pack.asm.branchUncond.test(new_[0]))) {
        var tailSide = pack.asm.branchUncond.test(orig[0]) ? new_ : orig;
        if (pack.asm.branchCond.test(tailSide[tailSide.length - 1])) {
          addSym("loop-rotation", "one side jumps into the loop test while the other ends in a conditional branch", 1);
        }
      }
    } else if ((bco.length || bcn.length) && buo.length !== bun.length) {
      addSym("branch-layout", "unconditional and conditional branch layout differs", 1);
    }

    // 8. Dead store, inlining, flags
    var soAll = orig.filter(function (r) { return pack.asm.storeOps.test(r) && !saved(r); });
    var snAll = new_.filter(function (r) { return pack.asm.storeOps.test(r) && !saved(r); });
    if ((orig.length && new_.length || rows.length) && soAll.length !== snAll.length && !tail) {
      addSym("dead-store", "one side has memory stores the other lacks", Math.abs(soAll.length - snAll.length));
    }
    var callO = orig.filter(function (r) { return pack.asm.callOps.test(r); }).length;
    var callN = new_.filter(function (r) { return pack.asm.callOps.test(r); }).length;
    if (callO !== callN && Math.abs(orig.length - new_.length) >= 4 && !tail) {
      addSym("inlining", "call count and instruction count diverge: check inlining", Math.abs(callO - callN) + 1);
    }
    if (/__security_c|__chkstk|_rtc_|__gshandler|__stack_chk/.test(low)) {
      addSym("flags", "stack-protection or runtime-check code differs", 2);
    }

    // 9. ISA extra detectors
    var dets = new Set(pack.asm.extraDetectors);
    var both = orig.concat(new_);

    if (dets.has("home-slot")) {
      function isHome(r) {
        var s = parseSlot(r, pack);
        if (!s || s[0] !== "rsp" || s[1] < 8 || s[1] > 0x20 || !pack.asm.storeOps.test(r) || r.indexOf("xmm") !== -1 || /\S\[/.test(r)) return false;
        return pack.asm.regEnd.test(r.split(",").pop().trim());
      }
      var ho = orig.filter(isHome).map(function (r) { return parseSlot(r, pack)[1] + ":" + r.split(",").pop().trim(); }).sort();
      var hn = new_.filter(isHome).map(function (r) { return parseSlot(r, pack)[1] + ":" + r.split(",").pop().trim(); }).sort();
      if ((ho.length || hn.length) && ho.join("|") !== hn.join("|")) {
        addSym("home-slot", "Win64 prologue saves to [rsp+8..0x20] differ", Math.max(ho.length, hn.length));
      } else if (rows.length && pairs.some(function (pr) {
        var a = parseSlot(pr[0], pack), b = parseSlot(pr[1], pack);
        return a && b && a[0] === "rsp" && b[0] === "rsp" && b[1] - a[1] !== frameDelta && b[1] !== a[1];
      })) {
        addSym("home-slot", "a Win64 rsp stack slot is at a different offset", 1);
      }
    }
    if (dets.has("eh-frame-x64")) {
      if (low.indexOf("0xfffffffffffffffe") !== -1 || low.indexOf("cxxframehandler") !== -1 || low.indexOf("unwind") !== -1 || /\bmov\s[^\n|]*\]\s*,\s*-2\b/.test(low)) {
        addSym("eh-frame", "Win64 exception-handling frame state or handler differs", 2);
      }
    }
    if (dets.has("eh-frame-x86")) {
      if (low.indexOf("fs:[0") !== -1 || low.indexOf("fs:0") !== -1 || low.indexOf("__eh_prolog") !== -1 || low.indexOf("cxxframehandler") !== -1 || low.indexOf("__ehhandler") !== -1) {
        addSym("eh-frame", "Win32 fs:[0] SEH/C++ EH registration chain differs", 2);
      }
    }
    if (dets.has("x87-fpu-stack")) {
      var xo = orig.filter(function (r) { return RE_X87.test(r); }).length;
      var xn = new_.filter(function (r) { return RE_X87.test(r); }).length;
      if (xo || xn) addSym("x87-fpu-stack", "x87 FPU stack instructions (fld/fstp/fxch/fmulp) differ", xo + xn);
    }
    if (dets.has("ebp-frame")) {
      var hasFp = function (rs) { return rs.some(function (r) { return r === "push ebp" || r === "mov ebp, esp" || r === "pop ebp" || r === "leave"; }); };
      if (hasFp(orig) !== hasFp(new_)) addSym("ebp-frame", "an ebp frame pointer is set up on one side only (/Oy FPO mismatch)", 2);
    }
    if (dets.has("rbp-frame")) {
      var hasRbp = function (rs) { return rs.some(function (r) { return r === "push rbp" || r === "mov rbp, rsp" || r === "pop rbp" || r === "leave"; }); };
      if (hasRbp(orig) !== hasRbp(new_)) addSym("rbp-frame", "an rbp frame pointer is emitted on one side only (-fno-omit-frame-pointer)", 2);
    }
    if (dets.has("red-zone")) {
      var hasRz = function (rs) { return rs.some(function (r) { return /\[rsp\s*-/.test(r); }); };
      if (hasRz(orig) !== hasRz(new_)) addSym("red-zone", "SysV negative [rsp-N] red-zone access differs (-mno-red-zone)", 2);
    }
    if (dets.has("arm-gcc-patterns")) {
      var to = orig.filter(function (r) { return /^(?:adds|subs|movs|lsls|lsrs|asrs|push|pop)\b/.test(r); }).length;
      var tn = new_.filter(function (r) { return /^(?:adds|subs|movs|lsls|lsrs|asrs|push|pop)\b/.test(r); }).length;
      var ao = orig.filter(function (r) { return /^(?:stmfd|ldmfd|stmia|ldmia|mov\s+pc,\s*lr)\b/.test(r); }).length;
      var an = new_.filter(function (r) { return /^(?:stmfd|ldmfd|stmia|ldmia|mov\s+pc,\s*lr)\b/.test(r); }).length;
      if (to !== tn && (ao !== an || (to === 0) !== (tn === 0))) {
        addSym("thumb-mode", "Thumb 16-bit vs ARM 32-bit encoding differs (-mthumb vs -marm)", Math.abs(to - tn) + Math.abs(ao - an));
      }
      var lp = both.filter(function (r) { return r.indexOf("[pc,") !== -1 || /^(?:movw|movt)\b/.test(r); }).length;
      if (lp) addSym("literal-pool", "PC-relative literal pool loads differ", lp);
      var ce = both.filter(function (r) { return /^(?:mov|add|sub|orr|and|ldr|str)(?:eq|ne|lt|le|gt|ge|hi|ls|cs|cc)\b|^it[te]{0,3}\b/.test(r); }).length;
      if (ce) addSym("arm-cond-exec", "ARM predicated/conditional execution differs from branches", ce);
      var ppA = both.filter(function (r) { return /^(?:push|pop|stmfd|ldmfd|stm|ldm)\b/.test(r); }).length;
      if (ppA) addPat("push-pop-regs", ppA, "callee-saved push/pop or stm/ldm lists differ");
      var shA = both.filter(function (r) { return /\b(?:lsl|lsr|asr|ror)s?\b/.test(r); }).length;
      if (shA) addPat("barrel-shift", shA, "ARM shift or barrel-shifter operands differ");
      var wxA = both.filter(function (r) { return /^(?:ldrs?[bh]|[us]xt[bh])\b/.test(r); }).length;
      if (wxA) addPat("width-extend", wxA, "ldrb/ldrsb, ldrh/ldrsh, or uxt/sxt extension differs");
    }
    if (dets.has("mips-gcc-patterns")) {
      var sdM = both.filter(function (r) { return r.indexOf("$gp") !== -1 || r.indexOf("%gp_rel") !== -1; }).length;
      if (sdM) addSym("small-data-g", "MIPS small-data (-G threshold) $gp addressing differs", sdM);
      var hlM = both.filter(function (r) { return /^(?:multu?|divu?|mflo|mfhi|mul)\b/.test(r); }).length;
      if (hlM) addSym("hi-lo-mul", "MIPS HI/LO multiply/divide (mult/mflo/div) differs", hlM);
      var wxM = both.filter(function (r) { return /^(?:lbu|lb|lhu|lh|seb|seh)\b/.test(r); }).length;
      if (wxM) addPat("width-extend", wxM, "MIPS byte/halfword load extension differs");
    }
    if (dets.has("calling-conv-x86")) {
      var ro = orig.map(function (r) { var m = RE_RET_N.exec(r); return (m && parseInt(m[1], 16) > 0) ? m[1] : null; }).filter(Boolean);
      var rn = new_.map(function (r) { var m = RE_RET_N.exec(r); return (m && parseInt(m[1], 16) > 0) ? m[1] : null; }).filter(Boolean);
      var plo = orig.some(function (r) { return r === "ret" || r === "retn" || r === "ret 0"; });
      var pln = new_.some(function (r) { return r === "ret" || r === "retn" || r === "ret 0"; });
      if (ro.join(",") !== rn.join(",") || (ro.length && pln) || (rn.length && plo)) {
        addSym("calling-conv", "ret N vs ret stack cleanup differs: check __thiscall/__stdcall/__cdecl", 2);
      } else {
        var ao = orig.filter(function (r) { return /^add esp, /.test(r); }).length;
        var an = new_.filter(function (r) { return /^add esp, /.test(r); }).length;
        if (ao !== an && both.some(function (r) { return r.startsWith("call"); })) {
          addSym("calling-conv", "caller stack cleanup (add esp, N) differs", Math.abs(ao - an));
        }
      }
    }
    if (dets.has("push-arg-order")) {
      var po = orig.filter(function (r) { return r.startsWith("push ") && ["push ebp", "push ebx", "push esi", "push edi"].indexOf(r) === -1; });
      var pn = new_.filter(function (r) { return r.startsWith("push ") && ["push ebp", "push ebx", "push esi", "push edi"].indexOf(r) === -1; });
      if ((po.length || pn.length) && po.join("|") !== pn.join("|")) {
        addPat("push-arg-order", Math.max(po.length, pn.length), "stack argument pushes differ in count or order");
      }
    }
    if (dets.has("vtable-store-x64") || dets.has("vtable-store-x86")) {
      var vt = (raw.indexOf("??_7") !== -1 || raw.indexOf("vftable") !== -1) ? 1 : 0;
      if (dets.has("vtable-store-x64")) {
        [orig, new_].forEach(function (side) {
          var regs = new Set();
          side.forEach(function (r) { var m = /^lea ([a-z0-9]+), \[rip\]$/.exec(r); if (m) regs.add(m[1]); });
          side.forEach(function (r) { var m = /^mov (?:qword ptr )?\[[^\]]+\], ([a-z0-9]+)$/.exec(r); if (m && regs.has(m[1])) vt++; });
        });
      } else {
        vt += both.filter(function (r) { return /^mov dword ptr \[[^\]]+\], (?:offset )?(?:\?\?_7|0x[0-9a-f]+)/.test(r); }).length;
      }
      addPat("vtable-store", vt, "a vtable pointer store differs, or an address from lea [rip] is stored to memory");
    }
    if (dets.has("x86-common-patterns")) {
      var cnt = function (rs, fn) { return rs.filter(fn).length; };
      addPat("byte-store", cnt(orig, function (r) { return RE_BSTORE.test(r); }) + cnt(new_, function (r) { return RE_BSTORE.test(r); }), "byte-sized stores differ");
      var starts = function (p) { return function (r) { return r.startsWith(p); }; };
      var retJmp = pairs.filter(function (pr) {
        return (pr[0].startsWith("ret") && pr[1].startsWith("jmp")) || (pr[1].startsWith("ret") && pr[0].startsWith("jmp"));
      }).length;
      addPat("return-shape", Math.abs(cnt(orig, starts("ret")) - cnt(new_, starts("ret"))) + retJmp, "return count or ret versus jump-to-shared-epilogue differs");
      var direct = function (r) { return r === "call"; };
      var indMem = function (r) { return r.startsWith("call ") && r.indexOf("[") !== -1; };
      var indReg = function (r) { return r.startsWith("call ") && r.indexOf("[") === -1; };
      addPat("call-target", Math.abs(cnt(orig, direct) - cnt(new_, direct)) + Math.abs(cnt(orig, indMem) - cnt(new_, indMem)) + Math.abs(cnt(orig, indReg) - cnt(new_, indReg)), "the number or kind (direct, indirect register, indirect memory) of calls differs");
      var fmO = cnt(orig, function (r) { return RE_FMINMAX.test(r); }), fmN = cnt(new_, function (r) { return RE_FMINMAX.test(r); });
      var fcO = cnt(orig, function (r) { return RE_FCOMI.test(r); }), fcN = cnt(new_, function (r) { return RE_FCOMI.test(r); });
      var jcO = cnt(orig, function (r) { return pack.asm.branchCond.test(r); }), jcN = cnt(new_, function (r) { return pack.asm.branchCond.test(r); });
      var testD = cnt(orig, starts("test ")) - cnt(new_, starts("test ")), cmpD = cnt(orig, starts("cmp ")) - cnt(new_, starts("cmp "));
      var cmpSwap = pairs.filter(function (pr) {
        var l = pr[0], r = pr[1];
        return /^(?:cmp|test|v?u?comis[sd]) /.test(l) && l.split(" ")[0] === r.split(" ")[0] && l !== r && l.indexOf(", ") !== -1 &&
          l.slice(l.indexOf(" ") + 1).split(", ").reverse().join(", ") === r.slice(r.indexOf(" ") + 1);
      }).length;
      var fcompMinmax = ((fcO > fcN && fmN > fmO) || (fcN > fcO && fmO > fmN)) ? Math.abs(fcO - fcN) : 0;
      addPat("compare-form", cmpSwap + fcompMinmax + (testD * cmpD < 0 ? Math.min(Math.abs(testD), Math.abs(cmpD)) : 0), "test versus cmp, comiss/ucomiss vs minss/maxss, or compare operands swapped");
      addPat("lock-prefix", cnt(both, function (r) { return RE_LOCKED.test(r); }) + (/interlocked|spinlock/.test(raw) ? 1 : 0), "locked/atomic instructions differ");
      addPat("width-extend", Math.abs(cnt(orig, function (r) { return RE_EXT.test(r); }) - cnt(new_, function (r) { return RE_EXT.test(r); })) + widthChanges(orig, new_, pack) + pairs.filter(function (pr) { return widthOnly(pr, pack); }).length, "movzx/movsx differs, or one address or register is used at a different width");
      var callsBeforeLoads = function (rs) {
        var out = [], calls = 0;
        rs.forEach(function (r) {
          if (pack.asm.callOps.test(r)) calls++;
          else if (pack.asm.loadOps.test(r) && !saved(r)) out.push(calls);
        });
        return out;
      };
      var lpO = callsBeforeLoads(orig), lpN = callsBeforeLoads(new_);
      if (lpO.join(",") !== lpN.join(",") && (callO || callN)) {
        addSym("load-order", "memory load count or load-vs-call placement differs across calls (aliasing/reload)", Math.max(1, Math.abs(lpO.length - lpN.length)));
      }
      var cmovO = orig.filter(function (r) { return r.startsWith("cmov"); }).map(function (r) { return r.split(" ")[0]; });
      var cmovN = new_.filter(function (r) { return r.startsWith("cmov"); }).map(function (r) { return r.split(" ")[0]; });
      var cmovW = Math.abs(cmovO.length - cmovN.length);
      var fminBranch = ((fmO > fmN && fcN > fcO && jcN > jcO) || (fmN > fmO && fcO > fcN && jcO > jcN)) ? Math.abs(fmO - fmN) : 0;
      addPat("cmov-vs-branch", cmovW + fminBranch, "cmov or branchless minss/maxss differs from conditional branches");
      var zer = pairs.filter(function (pr) { return (RE_XORZ.test(pr[0]) && RE_MOVZ.test(pr[1])) || (RE_XORZ.test(pr[1]) && RE_MOVZ.test(pr[0])); }).length;
      addPat("zero-idiom", zer, "xor reg, reg vs mov reg, 0");
      var go = orig.filter(function (r) { return RE_SIMD.test(r); }).map(function (r) { return r.split(" ")[0]; });
      var gn = new_.filter(function (r) { return RE_SIMD.test(r); }).map(function (r) { return r.split(" ")[0]; });
      var simdOdd = go.filter(function (x) { return gn.indexOf(x) === -1; }).length + gn.filter(function (x) { return go.indexOf(x) === -1; }).length;
      var vexO = cnt(orig, function (r) { return RE_VEX_SIMD.test(r); }), vexN = cnt(new_, function (r) { return RE_VEX_SIMD.test(r); });
      var sseO = cnt(orig, function (r) { return RE_SSE_LEGACY.test(r); }), sseN = cnt(new_, function (r) { return RE_SSE_LEGACY.test(r); });
      var fmaO = cnt(orig, function (r) { return RE_FMA.test(r); }), fmaN = cnt(new_, function (r) { return RE_FMA.test(r); });
      var vexMismatch = ((vexO > 0) !== (vexN > 0) && (sseO > 0 || sseN > 0)) ? Math.abs(vexO - vexN) : 0;
      var fmaMismatch = ((fmaO > 0) !== (fmaN > 0)) ? Math.abs(fmaO - fmaN) : 0;
      if (vexMismatch > 0) {
        addSym("flags", "one side uses AVX/VEX/FMA instructions while the other uses legacy SSE (/arch:AVX2 mismatch)", vexMismatch);
      } else if (fmaMismatch > 0) {
        addSym("flags", "one side contracts multiply-add into FMA (vfmadd/vfmsub) while the other does not (/fp:fast or /arch:AVX2)", fmaMismatch);
      }
      addPat("simd-move", simdOdd + vexMismatch + fmaMismatch, "different SSE/AVX move or VEX/FMA vector encodings are used");
      var sseSw = pairs.filter(function (pr) { return sseRowSwap(pr[0], pr[1], pack); }).length;
      var isMemOp = function (r) { return r.indexOf("[") !== -1 || r.indexOf(" ptr ") !== -1; };
      var sseMemO = new Set(orig.filter(function (r) { return RE_SSE_COMM.test(r) && isMemOp(r); }).map(function (r) { return r.split(" ")[0]; }));
      var sseRegO = new Set(orig.filter(function (r) { return RE_SSE_COMM.test(r) && !isMemOp(r); }).map(function (r) { return r.split(" ")[0]; }));
      var sseMemN = new Set(new_.filter(function (r) { return RE_SSE_COMM.test(r) && isMemOp(r); }).map(function (r) { return r.split(" ")[0]; }));
      var sseRegN = new Set(new_.filter(function (r) { return RE_SSE_COMM.test(r) && !isMemOp(r); }).map(function (r) { return r.split(" ")[0]; }));
      var foldCnt = 0;
      sseMemO.forEach(function (m) { if (sseRegN.has(m)) foldCnt++; });
      sseMemN.forEach(function (m) { if (sseRegO.has(m)) foldCnt++; });
      if (foldCnt > 0) {
        sseSw += foldCnt;
        addSym("operand-order", "a commutative SSE operation folds memory directly on one side while loading first on the other", 2 * foldCnt + 1);
      }
      if (orig.length <= 50 && new_.length <= 50) {
        var oSet = new Set(orig), nSet = new Set(new_);
        var uoSse = orig.filter(function (r) { return !nSet.has(r) && RE_SSE_COMM.test(r); });
        var unSse = new_.filter(function (r) { return !oSet.has(r) && RE_SSE_COMM.test(r); });
        sseSw += uoSse.filter(function (lo) { return unSse.some(function (rn) { return operandSwap(lo, rn); }); }).length;
      }
      sseSw += copySwaps.filter(function (op) { return RE_SSE_COMM.test(op); }).length;
      addPat("sse-operand-swap", sseSw, "commutative SSE/XMM instructions (addps/mulps/andps/addss/mulss) have swapped or memory-folded operands");
      var lo = cnt(orig, function (r) { return r.startsWith("lea "); }), ln = cnt(new_, function (r) { return r.startsWith("lea "); });
      var aro = cnt(orig, function (r) { return RE_ARITH.test(r); }), arn = cnt(new_, function (r) { return RE_ARITH.test(r); });
      var leaW = ((lo < ln && aro > arn) || (ln < lo && arn > aro)) ? Math.abs(lo - ln) : 0;
      var decO = cnt(orig, function (r) { return RE_DEC.test(r); }), decN = cnt(new_, function (r) { return RE_DEC.test(r); });
      var sub1O = cnt(orig, function (r) { return RE_SUB1.test(r); }), sub1N = cnt(new_, function (r) { return RE_SUB1.test(r); });
      var incO = cnt(orig, function (r) { return RE_INC.test(r); }), incN = cnt(new_, function (r) { return RE_INC.test(r); });
      var add1O = cnt(orig, function (r) { return RE_ADD1.test(r); }), add1N = cnt(new_, function (r) { return RE_ADD1.test(r); });
      var stepW = 0;
      if ((decO > decN && sub1N > sub1O) || (decN > decO && sub1O > sub1N)) stepW += Math.max(Math.abs(decO - decN), Math.abs(sub1O - sub1N));
      if ((incO > incN && add1N > add1O) || (incN > incO && add1O > add1N)) stepW += Math.max(Math.abs(incO - incN), Math.abs(add1O - add1N));
      if (leaW + stepW) addPat("lea-arith", leaW + stepW, "lea vs add/sub/shl/imul, or sub/add 1 vs dec/inc");
      var pp = function (rs) { return rs.filter(function (r) { return r.startsWith("push ") || r.startsWith("pop "); }); };
      var so_ = pp(orig), sn_ = pp(new_);
      if (so_.join(",") !== sn_.join(",") && so_.slice().sort().join(",") === sn_.slice().sort().join(",")) {
        addPat("save-order", so_.length, "callee-saved push/pop order differs");
      }
      var imm = 0;
      pairs.forEach(function (pr) {
        var a = pr[0].split(" "), b = pr[1].split(" ");
        if (a.length > 1 && b.length > 1 && a[0] === b[0] && a[0][0] !== "j" && a[0] !== "call" && !pack.asm.frameOps.test(pr[0])) {
          var ca = pr[0].lastIndexOf(","), cb = pr[1].lastIndexOf(",");
          if (ca === -1 || cb === -1 || pr[0].slice(0, ca) !== pr[1].slice(0, cb)) return;
          var va = pr[0].slice(ca + 1).trim(), vb = pr[1].slice(cb + 1).trim();
          if (RE_IMM.test(va) && RE_IMM.test(vb) && va !== vb && Number(va.replace("-", "")) !== 0 && Number(vb.replace("-", "")) !== 0) imm++;
        }
      });
      addPat("imm-diff", imm, "same instruction with different immediate");
    }
    // The number of calls / returns on the packs whose Python detector also compares it
    var CALLS = { "ppc-mwcc-patterns": "bl", "mips-ido-patterns": "jal", "arm-gcc-patterns": "bl" };
    Object.keys(CALLS).forEach(function (det) {
      if (!dets.has(det)) return;
      var n = function (rs, p) { return rs.filter(function (r) { return r.startsWith(p); }).length; };
      addPat("call-target", Math.abs(n(orig, CALLS[det]) - n(new_, CALLS[det])), "the number of calls differs");
      if (det === "ppc-mwcc-patterns") addPat("return-shape", Math.abs(n(orig, "blr") - n(new_, "blr")), "the number of blr returns differs");
    });
    if (dets.has("ppc-mwcc-patterns")) {
      var cr = both.filter(function (r) { return /\b(?:cr[0-7]|cror|crxor|crand|mfcr)\b/.test(r); }).length;
      if (cr) addSym("cr-ops", "PowerPC condition register operations differ", cr);
      var rlw = both.filter(function (r) { return /^(?:rlwinm|rlwimi|clrlwi|extrwi|insrwi|slwi|srwi)\b/.test(r); }).length;
      if (rlw) addSym("rlwinm-mask", "PowerPC rotate/mask instructions differ", rlw);
      var sda = both.filter(function (r) { return r.indexOf("@sda21") !== -1 || r.indexOf("(r2)") !== -1 || r.indexOf("(r13)") !== -1; }).length;
      if (sda) addSym("sdata2-reloc", "small-data area (@sda21 / r2 / r13) loads differ", sda);
      var ep = both.filter(function (r) { return /_restgpr|_savegpr|\blmw\b|\bstmw\b/.test(r); }).length;
      if (ep) addPat("epilogue-restore", ep, "PowerPC GPR save/restore helpers differ");
      var ps = both.filter(function (r) { return /^psq?_[a-z]+\b/.test(r); }).length;
      if (ps) addPat("paired-singles", ps, "paired-single instructions differ");
    }
    if (dets.has("mips-ido-patterns")) {
      var gp = both.filter(function (r) { return r.indexOf("$gp") !== -1 || r.indexOf("%gp_rel") !== -1 || r.indexOf("%hi(") !== -1 || r.indexOf("%lo(") !== -1; }).length;
      if (gp) addSym("gp-reloc", "MIPS $gp or %hi/%lo address materialization differs", gp);
      var fp = both.filter(function (r) { return /\$f\d+|\bmtc1\b|\bmfc1\b|\bcvt\./.test(r); }).length;
      if (fp) addSym("float-regalloc", "MIPS floating-point registers or conversions differ", fp);
      var ds = 0;
      for (var ri = 0; ri < rows.length - 1; ri++) {
        var l = rows[ri][1], r = rows[ri][2], l2 = rows[ri + 1][1], r2 = rows[ri + 1][2];
        if ((l && /^[bj]/.test(l)) || (r && /^[bj]/.test(r))) {
          if ((l2 === "nop") !== (r2 === "nop")) ds++;
        }
      }
      if (ds || orig.filter(function (x) { return x === "nop"; }).length !== new_.filter(function (x) { return x === "nop"; }).length) {
        addSym("delay-slot", "branch delay-slot instruction or nop padding differs", Math.max(1, ds));
      }
    }
    if (dets.has("aarch64-gcc-patterns")) {
      var ap = both.filter(function (r) { return /^(?:adrp|movz|movk)\b/.test(r); }).length;
      if (ap) addSym("adrp-literal", "AArch64 ADRP or movz/movk constant load differs", ap);
      var cs = both.filter(function (r) { return /^(?:csel|csinc|csinv|csneg|cset|csetm)\b/.test(r); }).length;
      if (cs) addSym("csel-vs-branch", "AArch64 conditional select vs branch differs", cs);
      var hasA64Fp = function (rs) { return rs.some(function (r) { return /\bstp\s+x29,\s*x30\b|\bmov\s+x29,\s*sp\b/.test(r); }); };
      if (hasA64Fp(orig) !== hasA64Fp(new_)) addSym("stp-ldp-frame", "AArch64 x29/x30 frame-pointer setup differs", 2);
      var wxA64 = both.filter(function (r) { return /^(?:[us]xt[bhw]|ldrs?[bhw])\b/.test(r); }).length;
      if (wxA64) addPat("width-extend", wxA64, "AArch64 uxt/sxt or sign/zero-extending load differs");
      var cbA64 = both.filter(function (r) { return /^(?:cbn?z|tbn?z)\b/.test(r); }).length;
      if (cbA64) addPat("cbz-branch", cbA64, "AArch64 cbz/cbnz/tbz/tbnz branch differs");
      var fpA64 = both.filter(function (r) { return /^(?:fmadd|fmsub|fnmadd|fadd|fmul|fdiv|fmov|scvtf|fcvtzs)\b/.test(r); }).length;
      if (fpA64) addPat("simd-neon", fpA64, "AArch64 FP/NEON ops differ");
    }
    if (dets.has("sh4-gcc-patterns")) {
      var ds4 = both.filter(function (r) { return /^(?:bf\/s|bt\/s|nop)\b/.test(r); }).length;
      if (ds4) addSym("delay-slot", "SH-4 branch delay-slot scheduling differs", ds4);
      var pc4 = both.filter(function (r) { return /mov\.[lw]\s+.*(?:pc|<)/.test(r) || /^fldi[01]\b/.test(r); }).length;
      if (pc4) addSym("pc-pool", "SH-4 PC-relative constant pool load differs", pc4);
      var tb4 = both.filter(function (r) { return /^(?:cmp\/|tst|movt)\b/.test(r); }).length;
      if (tb4) addSym("t-bit-cmp", "SH-4 T-bit comparison differs", tb4);
      var wx4 = both.filter(function (r) { return /^ext[su]\.[bw]\b/.test(r); }).length;
      if (wx4) addPat("width-extend", wx4, "SH-4 extu/exts extension differs");
      var pr4 = both.filter(function (r) { return /\b(?:sts\.l\s+pr|lds\.l\s+.*pr)\b/.test(r); }).length;
      if (pr4) addPat("pr-save", pr4, "SH-4 link register (pr) save/restore differs");
      var fp4 = both.filter(function (r) { return /^(?:fmov|fmac|fadd|fmul|fdiv|fsub|fldi[01])\b/.test(r); }).length;
      if (fp4) addPat("fpu-fpscr", fp4, "SH-4 FPU ops differ");
    }
    if (dets.has("m68k-gcc-patterns")) {
      var hasLk = function (rs) { return rs.some(function (r) { return /^(?:linkw?|unlk)\b/.test(r); }); };
      if (hasLk(orig) !== hasLk(new_)) addSym("link-frame", "M68k linkw %fp / unlk %fp frame setup differs", 2);
      var ad6 = both.filter(function (r) { return /^(?:movea[wl]?|lea)\b/.test(r); }).length;
      if (ad6) addSym("addr-vs-data-reg", "M68k address vs data register moves differ", ad6);
      var mq6 = both.filter(function (r) { return /^(?:moveq|addq[bwl]?|subq[bwl]?)\b/.test(r); }).length;
      if (mq6) addSym("moveq-quick", "M68k quick immediate encoding differs", mq6);
      var mm6 = both.filter(function (r) { return /^movem[wl]?\b/.test(r); }).length;
      if (mm6) addPat("movem-save", mm6, "M68k movem save mask differs");
      var wx6 = both.filter(function (r) { return /^extb?[wl]\b/.test(r); }).length;
      if (wx6) addPat("width-extend", wx6, "M68k extw/extl sign extension differs");
      var sm6 = both.filter(function (r) { return /^(?:[al]s[rl][bwl]?|mul[su][wl]?)\b/.test(r); }).length;
      if (sm6) addPat("shift-mul", sm6, "M68k shift vs multiply choice differs");
    }

    if (!Object.keys(symWhy).length && Math.abs(orig.length - new_.length) >= 8) {
      addSym("flags", "instruction counts differ widely with no other pattern: check compiler flags", 1);
    }

    var orderedSyms = Object.keys(symWhy).sort(function (a, b) { return (symSup[b] - symSup[a]) || a.localeCompare(b); });
    var orderedPats = Object.keys(patWhy).sort(function (a, b) { return (patSup[b] - patSup[a]) || a.localeCompare(b); });
    return {
      format: parsed.format,
      origCount: orig.length,
      newCount: new_.length,
      symptoms: orderedSyms,
      patterns: orderedPats,
      reasons: Object.assign({}, symWhy, patWhy),
      instructions: instructionsThatDiffer(orig, new_, pack),
      identifiers: extractIdentifiers(text)
    };
  }

  function currentPack() {
    return packsById[elIsa.value] || packsById["x64-msvc"] || Object.values(packsById)[0];
  }

  function tableKey(q) {
    return q.isa + "|" + (q.toolchain || "");
  }

  // Loads which instructions each rule names, once for each ISA pack and toolchain. Without it the search goes on as before.
  function loadWordTable(q) {
    var key = tableKey(q);
    if (!lastInstructions.length || wordTables[key]) return Promise.resolve();
    return fetch("/api/v1/instruction_words", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ isa: q.isa, toolchain: q.toolchain || "" })
    })
      .then(function (r) { return r.json(); })
      .then(function (data) { if (data.ok) wordTables[key] = data; })
      .catch(function () {});
  }

  function buildWireQuery() {
    var pack = currentPack();
    var syms = [], pats = [];
    if (pack) {
      pack.symptoms.forEach(function (s) {
        if (autoSyms.has(s.id) || manualSyms.has(s.id)) syms.push(s.id);
      });
      pack.patterns.forEach(function (p) {
        if (autoPats.has(p.id) || manualPats.has(p.id)) pats.push(p.id);
      });
    }
    var q = {
      isa: pack ? pack.id : elIsa.value,
      symptoms: syms,
      patterns: pats.slice(0, MAX_PATTERNS_SENT),
      terms: lastTerms.slice(0, MAX_TERMS_SENT),
      limit: 12
    };
    if (elSec && elSec.value) q.toolchain = elSec.value;
    var near = nearByInstructions(lastInstructions, wordTables[tableKey(q)]);
    if (Object.keys(near).length) q.near = near;
    return q;
  }

  function renderChips() {
    var pack = currentPack();
    if (!pack) return;

    function fill(container, list, autoSet, manSet) {
      container.textContent = "";
      list.forEach(function (item) {
        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = "vchip";
        btn.title = item.help || item.id;
        var active = autoSet.has(item.id) || manSet.has(item.id);
        btn.setAttribute("aria-pressed", String(active));
        if (autoSet.has(item.id)) btn.classList.add("auto");
        btn.textContent = item.id;
        btn.addEventListener("click", function () {
          if (autoSet.has(item.id)) {
            autoSet.delete(item.id);
            manSet.delete(item.id);
          } else if (manSet.has(item.id)) {
            manSet.delete(item.id);
          } else {
            manSet.add(item.id);
          }
          renderChips();
          updateWirePreview();
          runQuery();
        });
        container.appendChild(btn);
      });
    }
    fill(elSymRack, pack.symptoms, autoSyms, manualSyms);
    fill(elPatRack, pack.patterns, autoPats, manualPats);
  }

  function renderReasons(feats) {
    elReasons.textContent = "";
    var keys = Object.keys(lastReasons);
    if (lastInstructions.length) {
      var ins = document.createElement("div");
      ins.className = "small muted";
      ins.textContent = "Instructions that differ: " + lastInstructions.join(", ") + ". Your browser looks up which rules name them; the names are not sent.";
      elReasons.appendChild(ins);
    }
    if (!keys.length) {
      if (elTxt.value.trim()) {
        var p = document.createElement("div");
        p.className = "small muted";
        p.textContent = "Parsed " + feats.format + " (" + feats.origCount + " left / " + feats.newCount + " right differing rows). No automatic symptoms fired — click chips above to filter manually.";
        elReasons.appendChild(p);
      }
      return;
    }
    var ul = document.createElement("ul");
    ul.className = "reason-list";
    keys.forEach(function (k) {
      var li = document.createElement("li");
      var code = document.createElement("code");
      code.className = "mono";
      code.textContent = k;
      li.appendChild(code);
      li.appendChild(document.createTextNode(": " + lastReasons[k]));
      ul.appendChild(li);
    });
    elReasons.appendChild(ul);
  }

  function updateWirePreview() {
    var q = buildWireQuery();
    elWire.textContent = JSON.stringify(q, null, 2);
    return q;
  }

  function renderResults(items, q) {
    elResults.textContent = "";
    if (!items.length) {
      var empty = document.createElement("div");
      empty.className = "muted small";
      empty.textContent = asksSomething(q)
        ? "No library claims matched this yet."
        : "Paste a diff or toggle symptoms above to find matching compiler fixes.";
      elResults.appendChild(empty);
      return;
    }
    items.forEach(function (c) {
      var box = document.createElement("article");
      box.className = "res-item";

      var top = document.createElement("div");
      top.className = "res-top";
      var link = document.createElement("a");
      link.href = "/claim/" + encodeURIComponent(c.id);
      var idSpan = document.createElement("strong");
      idSpan.className = "mono";
      idSpan.textContent = c.id + " ";
      link.appendChild(idSpan);
      link.appendChild(document.createTextNode(c.title));
      top.appendChild(link);

      var pills = document.createElement("span");
      pills.className = "res-pills";
      var sc = document.createElement("span");
      sc.className = "pill sec";
      sc.textContent = "score " + c.overlap;
      pills.appendChild(sc);
      var checked = !!(c.latest_machine_check && c.latest_machine_check.agrees);
      if (checked) {
        var mc = document.createElement("span");
        mc.className = "pill cert";
        mc.textContent = "Verified · " + (c.latest_machine_check.kit_version || "compiler");
        pills.appendChild(mc);
      }
      // "proposed" only says that no other member has confirmed the rule yet: nothing to add to "Verified".
      if (c.status !== "proposed" || !checked) {
        var st = document.createElement("span");
        st.className = "pill " + (c.status === "confirmed" ? "ok" : (c.status === "disputed" ? "bad" : "warn"));
        st.textContent = c.status === "proposed" ? "not verified yet" : c.status;
        pills.appendChild(st);
      }
      top.appendChild(pills);
      box.appendChild(top);

      if (c.fix) {
        var fixEl = document.createElement("div");
        fixEl.className = "res-fix";
        var lbl = document.createElement("strong");
        lbl.textContent = "Fix: ";
        fixEl.appendChild(lbl);
        fixEl.appendChild(document.createTextNode(c.fix));
        box.appendChild(fixEl);
      }

      var meta = document.createElement("div");
      meta.className = "small muted";
      var bits = [];
      if (c.why) bits.push(c.why);
      if (c.sections && c.sections.length) bits.push(c.sections.join(", "));
      if (c.results_text) bits.push(c.results_text);
      meta.textContent = bits.join(" · ");
      box.appendChild(meta);

      elResults.appendChild(box);
    });
  }

  function asksSomething(q) {
    return !!(q.symptoms.length || q.patterns.length || q.terms.length || q.near);
  }

  function runQuery() {
    var seq = ++querySeq;
    if (lastInstructions.length) elStatus.textContent = "Comparing your diff with the rules in this browser…";
    loadWordTable(buildWireQuery()).then(function () {
      if (seq === querySeq) sendQuery(seq);
    });
  }

  function sendQuery(seq) {
    var q = updateWirePreview();
    if (!asksSomething(q)) {
      elStatus.textContent = elTxt.value.trim() ? "Nothing in this diff to search for. Pick a symptom above." : "Waiting for diff or symptom selection.";
      renderResults([], q);
      return;
    }
    elStatus.textContent = "Asking /api/v1/find_fix; your diff is not sent…";
    fetch("/api/v1/find_fix", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(q)
    })
      .then(function (r) { return r.json(); })
      .then(function (data) {
        if (seq !== querySeq) return; // a newer question is on its way
        if (!data.ok) {
          elStatus.textContent = "Error: " + (data.error || "request failed");
          return;
        }
        var res = data.results || [];
        elStatus.textContent = res.length + " matching claim" + (res.length === 1 ? "" : "s") + ". Your diff was not sent.";
        renderResults(res, q);
      })
      .catch(function (err) {
        if (seq === querySeq) elStatus.textContent = "Network error: " + err.message;
      });
  }

  function runLocalAnalysis(andQuery) {
    var pack = currentPack();
    if (!pack) return;
    var text = elTxt.value || "";
    autoSyms = new Set();
    autoPats = new Set();
    lastReasons = {};
    lastTerms = [];
    lastInstructions = [];

    if (text.trim()) {
      var feats = analyseDiff(text, pack);
      feats.symptoms.forEach(function (s) { autoSyms.add(s); });
      feats.patterns.forEach(function (p) { autoPats.add(p); });
      lastReasons = feats.reasons;
      lastInstructions = feats.instructions;
      if (knownTerms) {
        lastTerms = Object.keys(feats.identifiers)
          .filter(function (k) { return knownTerms.has(k); })
          .sort(function (a, b) { return (feats.identifiers[b] - feats.identifiers[a]) || a.localeCompare(b); })
          .slice(0, MAX_TERMS_SENT);
      }
      renderReasons(feats);
    } else {
      renderReasons({ format: "empty", origCount: 0, newCount: 0 });
    }
    renderChips();
    updateWirePreview();
    if (andQuery) runQuery();
  }

  function scheduleAnalysis() {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(function () { runLocalAnalysis(true); }, 180);
  }

  if (!isDom) {
    if (typeof module !== "undefined" && module.exports) {
      module.exports = { hydratePack: hydratePack, parseDiff: parseDiff, analyseDiff: analyseDiff, nearByInstructions: nearByInstructions, DEMOS: DEMOS };
    }
    return;
  }

  // Wire demo buttons
  document.querySelectorAll("[data-demo-isa]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var key = btn.getAttribute("data-demo-isa");
      var demo = DEMOS[key];
      if (!demo) return;
      elIsa.value = demo.isa;
      if (elSec) elSec.value = "";
      manualSyms.clear();
      manualPats.clear();
      elTxt.value = demo.text;
      runLocalAnalysis(true);
    });
  });

  if (elTxt) elTxt.addEventListener("input", scheduleAnalysis);
  if (elIsa) elIsa.addEventListener("change", function () { manualSyms.clear(); manualPats.clear(); runLocalAnalysis(true); });
  if (elSec) elSec.addEventListener("change", runQuery);
  if (elBtnRun) elBtnRun.addEventListener("click", function () { runLocalAnalysis(true); });
  if (elBtnClr) {
    elBtnClr.addEventListener("click", function () {
      elTxt.value = "";
      manualSyms.clear();
      manualPats.clear();
      runLocalAnalysis(true);
    });
  }

  // Bootstrap: load ISA packs + public library search_terms once
  Promise.all([
    fetch((elIsa && elIsa.getAttribute("data-packs")) || "/isa_packs.json").then(function (r) { return r.json(); }),
    fetch("/api/v1/search_terms", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" })
      .then(function (r) { return r.json(); }).catch(function () { return { ok: false }; })
  ]).then(function (both) {
    var packsResp = both[0], termsResp = both[1];
    (packsResp.packs || []).forEach(function (p) { packsById[p.id] = hydratePack(p, packsResp.mnemonics); });
    if (termsResp && termsResp.ok && Array.isArray(termsResp.terms)) {
      knownTerms = new Set(termsResp.terms.map(function (t) { return t.term; }));
    } else {
      knownTerms = new Set();
    }
    renderChips();
    updateWirePreview();
    if (elTxt && elTxt.value.trim()) runLocalAnalysis(true);
  }).catch(function () {
    elStatus.textContent = "Could not load ISA pack metadata.";
  });
})();
