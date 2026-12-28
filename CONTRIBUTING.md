# Contributing to The Open Decompilation Library (`odl`)

Contributions of clean-room synthetic compiler probes, ISA packs, project profiles, diff detectors, and importers are welcome!

## Clean-Room & Legal Rules (Non-Negotiable)

Before opening a pull request or posting a claim on the live library:

1. **Zero copyrighted game material:** Never commit or post retail binary bytes, raw hex dumps, disassembly listings from copyrighted games/DLLs, or decompiled game source code.
2. **Zero proprietary compiler binaries or SDKs:** Never commit `.exe`, `.dll`, `.pdb`, `.lib`, `.sqlite3`, or proprietary vendor headers to this repository or any Dockerfile.
3. **Minimal standalone synthetic probes:** Every `measured` probe under `probes/` must be a tiny, original, self-contained C/C++ A/B contrast that compiles cleanly inside ODL's strict sandbox allowlist (`SAFE_SYSTEM_HEADERS` and per-toolchain flag allowlists in `odl/probe.py`).
4. **Honest attribution:** Record human author, AI model, and harness separately when contributing claims or tools.

See [RULES.md](RULES.md) for the full epistemic guidelines.

---

## Adding a Synthetic Compiler Probe

1. Pick (or create) the folder matching the toolchain under `probes/` (e.g., `probes/x86-msvc-2012/`, `probes/ppc-mwcc-2.4.7/`, `probes/aarch64-gcc/`, `probes/sh4-gcc/`, `probes/m68k-gcc/`).
2. Add a JSON file matching schema `odl.probe.v1`:
   - `source_a` and `source_b` (or `flags` and `flags_b`) must measurably differ in the compiled assembly for `symbol`.
   - `symptoms` and `patterns` must exist in the target ISA pack (`profiles/isa/<isa>.json`).
   - `expect` asserts `asm_differs: true` plus tight `a_contains` / `a_absent` / `b_contains` / `b_absent` regexes.
   - To prove that an edit changes *nothing*, use `"asm_differs": false, "asm_same": true` and tag the probe `null-result`. Both sides must then compile to the same code: instructions, stack offsets, jump targets and tables, catch blocks, exception filters and exception tables. A part the compiler's output does not show counts as not the same. The contents of a constant with a name of its own, such as a `static const` table, are compared only where the object file is read (GCC, Clang, CodeWarrior, IDO) and not for Visual C++ and Borland C++. The first value of a variable is not reliably compared by any of them, so do not claim anything about either. `odl prove --no-effect` writes such a probe for you.
   - Put the explanation in `body` (or `notes`). State only what the probe measures, and say so when an effect needs a large function.
3. Validate and verify locally:

```bash
python -m odl probe validate probes/path/to/your_probe.json
python -m odl probe verify probes/path/to/your_probe.json --verbose --show-asm
```

## Adding an ISA Pack or Project Profile

- **New ISA pack (`profiles/isa/<id>.json`):** Inherit `"extends": "base"`, declare ISA-specific `symptoms`, `patterns`, and `asm` regexes, add matching detectors in **both** `odl/diff.py` and `odl/static/search.js` (to preserve browser zero-leak parity), and add a unit test in `tests/test_diff.py`.
- **New project profile (`profiles/projects/<id>.json`):** Declare `default_isa`, `inherits_sections`, `oracles`, clean-room `policy`, and adversarial `rubric` checks. Never include copyrighted strings or game addresses in profile JSONs.

## Local Pre-PR Checklist

```bash
python -s -B -m odl probe validate probes/
python -s -B -m unittest discover -s tests -p "test_*.py" -v
node --check odl/static/odl.js
node --check odl/static/search.js
node --check odl/static/highlight.js
```

Keep zero third-party Python runtime dependencies (`dependencies = []` in `pyproject.toml`) and zero inline `style=` / `<script>` tags in HTML templates (strict CSP `script-src 'self'; style-src 'self'`).
