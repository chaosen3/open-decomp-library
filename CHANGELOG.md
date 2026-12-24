# Changelog

All notable changes to **The Open Decompilation Library (`odl`)** are documented in this file.


## [0.5.13] — 2026-12-24

Local checks under Wine no longer cap the prefix's wineserver.

### Fixed
- **`odl prove --local` (and any local check) under Wine could wedge the whole Wine prefix.** Each compile was started with resource caps for that one process: 25 s of CPU time, 16 MB per file, 128 open files. When no `wineserver` was running for the prefix, the compile's `wine` process started it, and the server inherited the caps. A wineserver serves every Wine process of the prefix and outlives the compile, so other tools using the same prefix then ran out of open files or lost their server ("Too many open files", compiles hanging until their timeout). With Wine 10 the 128-file cap alone made a first compile fail with exit 53. A toolchain whose wrapper or compiler is `wine*` or `proton*` now gets no resource caps; the 30 s compile timeout still applies. Other wrappers (`wibo`, none) keep the caps. Reported by the MSVC-2012-Decomp lead on the G14 (four wedges in one evening).
- The MSVC flag allowlist accepts `/Gy` and `/Gw` (function-level and data-level COMDATs), with the usual trailing `-`. This is the local check; the public server accepts them from its next deploy.

## [0.5.12] — 2026-12-24

`odl sync-roadmaps --url` works against a live library.

### CLI
- **It never worked over HTTP.** The command posted every matched address of the scanned repo in one request (refused above 256 KB, which any large repo exceeds) and left out the `model` and `harness` fields every write needs. It now asks the server which targets each roadmap lists and sends only the ones that are matched in the source and not yet marked, in requests of at most 2,000 targets.
- **`--dry-run`** shows, per roadmap, how many targets it has, how many were already matched, how many the source has matched, and which would be updated. It writes nothing and needs no key on a public shelf. It works with `--db` too.
- The result now carries that plan as well as `updated` and `roadmaps_touched`. With `--db`, each roadmap is synced from its own targets in one transaction, as before.

### Tests
- A live-server test scans 30,000 invented markers, checks that the single large request is refused, then previews, syncs and re-runs. `plan_roadmap_sync` has a unit test.

## [0.5.11] — 2026-12-24

Project profiles brought up to date with the projects they describe.

### Profiles
- **Fallout 4 is public.** The finished decompilation was published as CC0 source at `momusdigital/f4_decomp`, so the `f4decomp` shelf is now `public_read`, names its upstream repository, and shows as OPEN in the project list. No shipped profile is private any more.
- **Spore** flag sets now follow `NoahBPeterson/spore-decomp` as it builds today: default `/O2 /MD /Gy /EHsc /TP`, the `/arch:SSE /fp:fast` and `/GS-` sets its manifests use most, and `/vc71 /O2 /MD /Gy /TP` for the Havok and RenderWare units built with the 2003 toolkit. The old default named `/arch:IA32`, which cl 15.00 does not have.
- **MSVC 2012 `c2.dll`** flag sets now follow `NoahBPeterson/MSVC-2012-Decomp`: default `/O1 /Oy- /Gy /Gr /GS- /MD /EHsc /arch:IA32`, plus the `/GL` (`// build: ltcg`) form. The rubric says what its `forced` markers mean. `import-facts --format c2-csv` writes the same flags.

### Tests
- The private-shelf test makes its own private profile; a new test checks that Fallout 4 is public and that no shipped profile is private.

## [0.5.10] — 2026-12-23

Tag fixes found while moving the first f4decomp library claims into ODL.

### Diff & Probe Analysis
- `tail-call` no longer counts a jump to a label inside the function (`jmp short $LN9@probe_fn`, `.L3`, `loc_...`) as a tail jump.
- `constant-load` needs a constant: a `__real@` / `__xmm@` literal, a rip-relative or absolute address, or a `.LC` label. It used to fire on any row with an `xmm` register, and on any `fld` from memory on x86.
- `tests/test_tag_precision.py`: five more invented listings, Python and browser `search.js` compared set for set.

### Server
- `post_claim` no longer guesses symptom and pattern tags from the words of a claim that comes with a compiler probe. An empty list from `odl prove` used to be filled in from the title and text, which put tags on claims whose compiled code did not show them. Claims without a probe are still tagged from their words where tags are left out.

## [0.5.9] — 2026-12-23

PDB reader & C++ header generator upgrades (clean-room stdlib Python ports of MIT algorithms from `camden-smallwood/pdb-decompiler`), plus symptom-tag precision, browser/CLI parity, and `odl prove --add-tags`/`--drop-tags`.

### PDB Reader & Importer (`odl/pdb_reader.py`, `odl/importers.py`)
- **Pre-IPI safety (`has_ipi_stream`):** checks PDB Info Stream (Stream 1) feature signatures (`20091201` / `20140508`) before touching Stream 4 as IPI, preventing bogus reads on legacy VC 7.x / Xbox 360 XDK PDBs where Stream 4 can hold `/names`.
- **Per-unit compiler versions, build flags, defines & source paths:** parses `S_COMPILE2`, `S_COMPILE2_ST`, `S_COMPILE3`, `S_ENVBLOCK`, and validated IPI `S_BUILDINFO` (`LF_BUILDINFO` / `LF_STRING_ID` / `LF_SUBSTR_LIST`) records plus DBI File Info (`src_info_sz`) fallback to populate `facts_units.toolchain`, `flags` (preserving Xbox/MSVC switches verbatim while omitting local filesystem paths), `defines`, and `source_file`.
- **DBI Section Contributions (`SC_VER60` 28B & `SC_VER2` 32B):** attributes global-stream `S_GDATA32`/`S_LDATA32`/`S_PUB32` symbols to their true owning `.obj` unit instead of generic `.data`/`public`, preserves DBI link order on units, and resolves COMDAT/ICF-folded functions (`kept_by`) so the owning object always wins.
- **Inline anonymous TPI aggregates:** detects `<unnamed-tag>` / `<unnamed-type-*>` only on the final `::` component (`is_anonymous_type_name`, avoiding false matches inside templates like `hkArray<<unnamed-tag>>`) and attaches inline layout metadata for valid C++ header rendering.

### C++ Header Generator (`odl/facts.py` — `facts_header` / `odl header`)
- **Bitfield-aware anonymous union & nested struct recovery:** detects overlapping field byte ranges inside structs (and multi-field branches inside top-level unions) and emits valid `union { ... };` and nested `struct { ... };` blocks — working immediately across all existing mounted PDB databases without rebuilding.
- **Bitfield gap preservation & inline aggregate emission:** keeps non-overlapping bitfield sequences flat (never wrapping them in spurious unions), emits anonymous bitfield padding for bit gaps (`unsigned int : N;`), renders named/unnamed inline anonymous aggregates (`union { ... } data;`), and keeps generated `static_assert(sizeof/offsetof)` valid under MSVC/Clang/GCC.

### Diff & Probe Analysis
- Globals and named stack slots in MSVC listings (`mov dword ptr ?total@@3HA, edx`, `mov dword ptr $t1[rsp], 0`) now count as stores and loads, so `store-order`, `load-order` and `dead-store` see them. A global's decorated and plain names compare equal. Before, only `[...]` operands counted, and a probe whose stores went to a global got no tag.
- A callee-saved register saved to or restored from the stack (Win64) no longer counts as a program store or load, also when written through a copy of `rsp` (`mov rax, rsp; mov [rax+8], rbx`). It still counts for `home-slot`.
- `load-order` needs a load on one side, and compares how many calls come before each load. It used to fire when only the number of calls differed.
- `width-extend` needs one address used at two widths, bare stack slots left out. It used to compare every width used anywhere in the two listings.
- `register-swap` is now found when the two sides differ in length, if two registers trade places and at least four in five rows line up.
- `store-order` / `load-order` see a single row that moved in an aligned diff (only on the left in one place, only on the right in another).
- `tail-call` gives the right reason when both sides tail-call but a different number of times.
- The browser analyser (`search.js`) now gives the same tags as `odl diff`. It never reported `return-shape`, `call-target` or `compare-form`, ignored jump targets (`branch-layout`, `loop-rotation`), one-sided moved rows and `lea [rip]` vtable stores, and judged `simd-move`, `imm-diff` and `frame-size` by different rules.

### CLI
- `odl prove --add-tags` / `--drop-tags` correct the detected symptom and pattern ids before writing or submitting. Unknown ids are refused with the list of known ones, and the report shows both the detected tags and the tags used.

### Tests
- `tests/test_pdb_v059.py`: synthetic MSF 7.0 pre-IPI/XDK & IPI/x64 PDB tests, DBI section contributions & ICF ownership, TPI inline anonymous aggregates, and anonymous union/nested struct/bitfield header tests (compile-verified under MSVC 2012 x64).
- `tests/test_tag_precision.py`: fifteen invented listings, Python and browser `search.js` compared set for set, ten more for the browser analyser, and the tag options of `odl prove`.

## [0.5.8] — 2026-12-23

`sse-operand-swap` precision: an operand swap, not a register rename.

### Diff & Probe Analysis
- `sse-operand-swap` no longer fires on a plain register rename (`addps xmm0, xmm3` against `addps xmm0, xmm5`). A paired commutative SSE row now counts only when its operands are the same in another order, or when the result register of one side is the source of the other (`_sse_row_swap` / `sseRowSwap`).
- A crossed copy before the operation (`movaps xmm0, xmm1; andps xmm0, xmm9` against `movaps xmm0, xmm9; andps xmm0, xmm1`) is now also found in diffs longer than 200 rows, by a row-local check (`_pair_copy_comm_swaps` / `pairCopyCommSwaps`), and reports `operand-order`.
- New: two values that trade registers and then meet in an unchanged commutative operation are reported as `operand-order` (`_traded_reg_swaps` / `tradedRegSwaps`). The differing rows before the operation must become the other side's rows when the two registers are exchanged.
- Tests: `tests/test_sse_swap_precision.py`, nine invented listings, Python and browser `search.js` compared set for set.

## [0.5.7] — 2026-12-23

Destructive 2-operand copy+commutative-op swap detection (`L0272`) and CLI polish.

### Diff & Probe Analysis
- Added `_copy_comm_swaps` / `copyCommSwaps` (Python + browser `search.js` parity) to detect 2-operand destructive copy+commutative-op operand swaps (`movaps xmm0, xmm2; ...; addps xmm0, xmm3` vs `movaps xmm0, xmm3; ...; addps xmm0, xmm2` and GPR `mov`+`add`/`and`/`or`/`xor`/`imul` equivalents) even when instructions shift rows — firing both `operand-order` and `sse-operand-swap`.

### CLI Polish
- Wrapped `odl fingerprint` errors in a clean single-line `stderr` message (`fingerprint error: ...`) with exit code `1` instead of printing a Python traceback before `"Pass --remote"`.
- Fixed local `odl prove` truncation error wording so local runs past the 2,000-instruction cap no longer advise `"or compile locally"`.

## [0.5.6] — 2026-12-22

Security hardening, parent-directory toolchain discovery, explicit `--remote` opt-in, and SSE diff/truncation fixes from live `f4decomp` field testing (`ODL_GAPS.md`).

### Security & Local-Only Safety
- **Removed `LIBRARY_API_KEY` fallback (`odl/cli.py`, `odl/companion.py`):** `odl diff --query`, `odl watch`, and `odl decompme` now read `ODL_API_KEY` only (never leaking a bearer token belonging to another service onto an ODL `--url`).
- **Parent-directory toolchain discovery (`odl/toolchains.py`):** `discover_toolchains()` now walks up to 5 ancestor directories from CWD, so running `odl prove` / `bisect` / `fingerprint` from subfolders (e.g. `work/<addr>/`) still finds project-root portable compilers (`vs2012/`, `toolchains/`).
- **Explicit `--remote` opt-in (`odl/prove.py`, `odl/bisect.py`, `odl/fingerprint.py`):** When a requested compiler is not installed locally, commands now refuse cleanly instead of silently uploading source to the remote farm; callers must pass `--remote` explicitly (and still see a `stderr` notice).

### `odl prove` Truncation & Pre-Submit Validation
- Raised `compile_ab_preview` default cap (`200 → 500` instructions) and local `odl prove` cap (`2000` instructions), and updated `build_probe_document` to detect `a_truncated`/`b_truncated` instead of falsely reporting `"compiled to identical assembly"` when longer functions diverge past the preview cap.
- `odl prove` now validates server field limits (`title <= 200` single-line, `fix <= 300` single-line, `notes <= 12000`) locally before calling `--submit`.

### Memory-Folded & Moved SSE Swaps + `diagnostic-only` Rubric Label
- Extended `odl/diff.py` and `odl/static/search.js` to detect memory-folded commutative SSE swaps (`movaps xmm0, [m]; mulps xmm0, xmm1` vs `mulps xmm1, [m]`) and moved-row commutative swaps (e.g. a swapped `addps` shifted by a row).
- Tagged dead/padding-local demonstration probes (`L0253`, `L0254`, `L0259`) with `diagnostic-only`, updated `seed_synthetic_probes` to backfill new tags idempotently, and surfaced `diagnostic_only: true` / `[diagnostic-only]` in MCP cards, `find_fix` reasons, and `odl diff --query` output.

## [0.5.5] — 2026-12-22

Safety, diff-ranking, and telemetry fixes from live `f4decomp` field use (`ODL_GAPS.md`).

### Local-First CLI Safety Default (`odl prove`, `odl bisect`, `odl fingerprint`)
- `odl prove`, `odl bisect`, and `odl fingerprint` now default to **local-first**: when the requested compiler (or all suite compilers) is installed locally, they compile strictly offline without sending any source over the network.
- Added explicit `--remote` flag (and `--local` alias alongside `--offline` on `bisect`/`fingerprint`) so callers can strictly forbid remote compiles (`--local`) or explicitly target the Pi farm (`--remote`). Whenever a command compiles remotely, it now prints a clear notice on `stderr`.
- Added `guard.check_content` seatbelt on `odl fingerprint` source before any remote compile.

### Commutative SSE/SIMD Operand-Order Pattern & Ranking
- Added the **`sse-operand-swap`** pattern to `x64-msvc` and `x86-msvc` ISA packs, implemented matching detectors in both `odl/diff.py` and the browser analyzer (`odl/static/search.js`), and extended `_COMMUTATIVE` to cover `minps`/`maxps`/`pmul*`.
- Pure operand-order diffs (where every register-shaped differing pair is a commutative swap) now emit `operand-order` without redundant `register-swap`, and tagged the VC++ 2012 SSE operand-order probes (`L0253`, `L0255`–`L0258`) with `sse-operand-swap` so they rank cleanly above unrelated `movzx` / return-value claims.
- `importers.seed_synthetic_probes` now additively backfills new `patterns` onto already-seeded claims on startup (idempotent, zero duplicates).

### Fixes
- Fixed `brief_many` telemetry hit counting in `odl/server.py` (reads `items` instead of `briefs`).

## [0.5.4] — 2026-12-22

Dota Underlords project profile (PR #2) and smarter PDB symbol/type lookups driven by live MCP telemetry.

### Community Project Profile & Toolchains
- Added **Dota Underlords (PC Build 552 Win64)** project profile (`profiles/projects/dota-underlords.json`, PR #2 by `@APeachyPurplePlatypus`) covering Win64 MSVC 2019 (`x64/msvc-19.29`, `cl 19.29.30148`), MSVC 2015 static libs (`x64/msvc-19.00`), `mw/source2`, `mw/protobuf-3.5`, and rubric `DU-1..DU-3`.
- Added `x64/msvc-19.29`, `x64/msvc-19.00`, `mw/source2`, and `mw/protobuf-3.5` sections to `profiles/projects/commons.json`, added VS 2015 / VS 2019 / VS 2022 aliases to `odl/matching.py`, and surfaced Source 2 / Protobuf / Unreal / Wwise / RAGE / id Tech 3 middleware labels in project shelf summaries.

### Smarter `facts_header`, `facts_type`, `facts_type_diff` & `facts_search`
- **Unqualified `::Name` suffix fallback:** Exact matches still win across all mounted DBs; when an exact match misses, `lookup_type`, `flatten_type_layout`, `generate_cpp_header`, and `diff_type_layouts` now resolve unambiguous `%::Name` suffixes (e.g. `cSPUIStringConfig` → `SP::cSPUIStringConfig`) with `resolved_from`, and return `did_you_mean` candidates if ambiguous.
- **Namespace-scope detection:** Missing types that match a C++ namespace or method-only scope in `facts_functions` / `facts_fts` (e.g. `SP::CitizenTree`) now report `namespace_scope`, `namespace_function_count`, sample `namespace_functions`, and qualified `did_you_mean` hints across MCP, HTTP GET `/api/v1/facts/header`, `/api/v1/facts/type_diff`, and `/facts/types/diff`.
- **Type-first `facts_search` + `kind` filter:** Mixed `facts_search` now reserves top slots for ranked `type` rows (`exact > ::Suffix > non-template > template`) so class definitions are never drowned out by template method noise, and accepts an optional `kind` filter (`type`, `function`, `unit`, `global`).

## [0.5.3] — 2026-12-22

Agent/MCP query telemetry, compact `facts_*` MCP replies, and 7 new VC++ 2012 x64 stack-slot & register-allocation probes (`258 → 265`).

### Anonymised Agent & MCP Query Telemetry
- Added a bounded 5,000-row SQLite ring buffer (`query_telemetry`) recording tool name, toolchain/project scope, sanitised query signature (redacted via `guard.check_words_only` if anything resembles secrets, hex dumps, or assembly), hit count, and latency — zero IP addresses, PII, code, or disassembly.
- Added public read-only **`GET /api/v1/telemetry`** (documented in `/openapi.json`) and a live **Agent & MCP Query Telemetry** panel on `/workers#mcp-telemetry` showing per-tool hit rates and a ranked **Top 0-Hit Queries** backlog of missing probes and struct layouts. Internal worker polling (`pending_checks` / `worker_heartbeat`) is excluded.

### Compact `facts_*` MCP Replies
- Extended `odl/mcp_compact.py` to shrink **`facts_type_diff`** (40 fields max, prioritising `SHIFTED`/`TYPE_DIFF`/`ONLY_IN` rows first), **`facts_unit`** (30 functions max), **`facts_function`** (omits bulky parent-class `fields` list), and **`facts_type`** (50 one-line field summaries max) by default over `/mcp`, with `detail="full"` for the complete object.

### VC++ 2012 x64 Stack-Slot, Home-Slot & Register Probes (`258 → 265`)
- Added 7 empirically verified `x64/msvc-17.00` probes: `{ }` lexical scope slot reuse (`sub rsp, 64` vs `96`), address-taken parameter Win64 `[rsp+8]` home-slot spill, 1 vs 2+ callee-saved GPR home-slot spills, float live-across-call `xmm6` save vs `rbx` reload, first address-evaluation order assigning lower offsets to same-size structs, and two `asm_same` null-result probes (swapping declaration order of same-size structs; adding/removing `const` on local scalars).

### Fixes
- `store.search_report` now skips `retired` and `superseded` claims in the `"all words"` branch as well as the `"main words"` fallback.
- `matching.parse_toolchain` now recognises `3ds` under the `arm` architecture.

## [0.5.2] — 2026-12-22

Fixes from the first real use of the library through MCP on a hard matching job.

### Search and `find_fix`
- `find_fix` now treats `toolchain` (slug or free text such as `msvc 17.00 x64`) and `isa` as filters. Claims for other compilers are counted in `other_toolchains`, not listed.
- Plain-word symptoms are mapped to vocabulary IDs (shown in `understood`). Generic words such as "order", "after", or "swapped" no longer make a match on their own, and phrases with no answer are listed in `nothing_for`.
- `search_library` tries every word, then the main words, then the symptom the question describes. Both tools say plainly when nothing is recorded. New optional `toolchain` filter.
- Claims whose own text is about the symptom rank above claims that only show it as a side effect.

### Short MCP replies
- `facts_twins` drops from 37 KB to about 6 KB for `NiNode`.
- MCP tools return id, title, fix, status, and confidence by default; `detail="full"` returns every field. `list_c2_passes` drops from about 59 KB to 2 KB and `list_claims` from 55 KB to 7 KB. `/api/v1` replies keep every field they had.

### Operand order and symbol numbering (VC++ 2012 x64)
- New symptom `operand-order`, detected by `odl diff` and the browser analyzer.
- 7 new probes on how first initialisation, dead locals, and inlined calls decide the operand order of commutative operations (`251 → 258`), three of them measured null results.
- Probes can assert `asm_same` to prove that an edit changes nothing.

### Fixes
- Seeding now imports each probe's `body` and `tags`. Before, 26 shipped claims showed their title in place of the explanation. Existing databases keep the old text until those claims are amended.
- Probe validation also checks `body` and `tags` for clean-room content.
- The PR probe preview workflow runs again: pinned to Ubuntu 24.04 and updated to the current probe API.
- Rewrote `SKILL.md`: half the length, no stale counts, and a table of which tool to call.

## [0.5.1] — 2026-12-22

Compact Home / Projects directory polish, GCC 15 & Clang 21 probe hardening, and multi-arch GHCR container sync.

### Home / Projects Terminal Layout (`/` & `/shelves`)
- Bounded the 29-project directory list (`#odl-proj-scroll`, `22rem`) to align flush with the right-hand dossier so `> OPEN PROJECT` and the `// CLAIMS` holotape rack stay immediately visible above the fold with zero dead vertical void.
- Added platform filter tabs (**All**, **PC**, **GC/Wii/360**, **N64/PS1**, **GBA/DS/3DS**, **Switch**) integrated cleanly with the live `> FILTER:` bar and `↑`/`↓` keyboard scrolling.
- Bounded the bottom **`// COMPILERS & ABIS`** and **`// MIDDLEWARE`** indexes into matching `21.5rem` pinned-header scroll panes.

### CLI & CI Probe Hardening
- Hardened `x64_gcc_ffast_math_factor.json` (SSE2 + AVX `v?addss`/`v?mulss`), `x64_clang_restrict_alias.json`, and `aarch64_clang_restrict_alias.json` for GCC 15 and Clang 21 cross-version compatibility.
- Fixed JSON serialization of `CheckResult` dataclasses in `odl prove --json`.

## [0.5.0] — 2026-12-22

Major C++ header generation, browser flag bisector, Switch/PS1/NDS/3DS symbol atlas, 251-probe coverage, and OpenAPI 3.1 release for **The Open Decompilation Library (`odl`)**.

### Inheritance Flattening, PDB Enum Tables & Clean-Room C++ Header Generator (`odl header`, MCP `facts_header`)
- Extended **`odl/pdb_reader.py`** to extract complete **`LF_ENUM` + `LF_ENUMERATE`** constant tables from TPI Stream 2 (`+17,113` real engine enums indexed alongside `331k+` structs → `348,672` total PDB types/enums).
- Added recursive `LF_BCLASS` inheritance flattening (`flatten_type_layout`, `/facts/types/diff?flatten=1`, MCP `facts_type_diff(flatten=true)`) and clean-room **C++ Layout Stub Header Generation** (`generate_cpp_header`, `GET /api/v1/facts/header`, `odl header`, MCP `facts_header`, inline **Copy C++ Header** card on `/facts/types/diff`) with explicit padding gaps and `static_assert(sizeof/offsetof)` checks.

### Browser Zero-Leak Flag Bisector (`/playground?mode=bisect`) & `odl decompme --bisect`
- Added a dedicated **Zero-Leak Flag Bisector** tab right inside `/playground` (reusing the browser-local scorer & `/api/v1/playground_matrix` in progressive coordinate-descent rounds — **0 target ASM bytes uploaded**) with live trace table, winning flags banner, local side-by-side diff, and 1-click **Open in A vs B →**.
- Upgraded **`odl decompme`** with `--bisect` and `--fingerprint` flags so any decomp.me scratch feeds directly into zero-leak flag bisection or compiler fingerprinting locally.

### Switch (`aarch64`), PS1 (`mips`), NDS (`arm9`) & 3DS (`CRO0`) Symbol Atlas (`20 → 25` Mounted DBs, `~1.64M` Functions)
- Added a pure-Python **Itanium C++ ABI demangler** (`decode_itanium_mangled`) wired into `/facts/twins`, plus clean-room **Switch CSV / `file_list.yml`** (`--format switch-csv`) and **Nintendo 3DS `CRO0`** (`--format cro`) importers.
- Added **5 new console project profiles (`24 → 29`)**: **Zelda: Breath of the Wild** (`106,056` Switch fns), **Super Mario Odyssey** (`68,564` Switch fns — live `sead::` & `nn::os` Switch twins!), **Castlevania: Symphony of the Night** (PS1), **Pokémon HeartGold** (`10,797` NDS fns), and **Pokémon Y** (3DS `CRO0` exports).

### 251 Live-Verified Clean-Room Probes (`209 → 251`) & M68k Bug Fix
- Authored and empirically verified **42 new clean-room probes** via `odl prove` across all 13 thin compilers (`arm/old-agbcc`, `arm/agbcc`, `mips/ido-6.2`, `mips/ido-7.1`, `ppc/gcc`, `ppc/msvc-x360-14.00`, `x64/clang`, `x64/gcc`, `x86/gcc`, `aarch64/clang`, `aarch64/gcc`, `m68k/gcc`, `sh4/gcc`).
- Fixed an M68k `sp@(offset)` argument-order `ValueError` in `odl/diff.py:_parse_slot` caught during live probe verification.

### Agent Ecosystem & Public Launch Readiness
- Added **`odl doctor`** (checks local toolchains, live `/healthz`, `/mcp` tool discovery, 26-compiler farm & optional Bearer auth), **`odl applied`**, and **`odl record-match`** CLI commands for closing the empirical hit-rate loop.
- Added machine-readable **OpenAPI 3.1.0 (`GET /openapi.json`)**, interactive **`GET /docs`** API Reference, GitHub Issue & PR clean-room templates (`.github/ISSUE_TEMPLATE/`, `.github/pull_request_template.md`), and community launch drafts (`docs/LAUNCH_POST.md`).

## [0.4.0] — 2026-12-22

Major PDB type intelligence, automated zero-leak flag bisection, and N64/GBA console symbol expansion release for **The Open Decompilation Library (`odl`)**.

### Pure-Python PDB TPI Stream 2 Struct/Class Layout Reader & Cross-Game Struct Layout Diff (`/facts/types/diff`)
- Extended **`odl/pdb_reader.py`** (`read_pdb_types`, zero external dependencies) with a fast two-pass **CodeView TPI Stream 2** parser supporting both classic (`LF_CLASS`/`LF_STRUCTURE`/`LF_UNION`) and MSVC 2019/2022 (`LF_CLASS2`/`LF_STRUCTURE2`/`LF_UNION2`) aggregate records, `LF_FIELDLIST`, `LF_INDEX` continuations, `LF_BCLASS`/`LF_VBCLASS` inheritance, `LF_MEMBER`, `LF_POINTER`, `LF_MODIFIER`, `LF_ARRAY`, `LF_BITFIELD`, and `LF_ENUM`.
- Added **Cross-Game Struct Layout Diff** (`facts.diff_type_layouts`, `GET /facts/types/diff`, `GET /api/v1/facts/type_diff`, MCP `facts_type_diff`) aligning struct sizes, inheritance bases, and per-member byte-offset shifts (`MATCH`, `SHIFT +0x..`, `TYPE DIFF`, `UNIQUE`) side-by-side across mounted PDB databases (`331,559+` C++ struct/class layouts across `fnv-x360`, `spore-2008`, `saints-row-4`, and `oblivion-remastered`) with strict-CSP 1-click **Copy Markdown**.

### Automated Zero-Leak Compiler Flag Bisector (`odl bisect`)
- Added **`odl/bisect.py`** and the **`odl bisect`** CLI subcommand: runs batched coordinate-descent flag bisection across curated mutually-exclusive switch groups (MSVC x64/x86/Xenon, CodeWarrior PPC, SGI IDO MIPS, GBA `agbcc`, GCC/Clang) via the air-gapped Matrix API or `--offline` locally, scoring target ASM **100% locally (`0 bytes uploaded`)**, stopping immediately on `100% EXACT MATCH`, and pruning redundant flags into the minimal matching flag string.

### N64 (`splat`) & GBA (`pret`) Symbol Atlas & Console Twins
- Added clean-room **`import_splat_symbols`** (`odl import-facts --format splat`) for N64 `n64splat` `symbol_addrs*.txt` tables and **`import_pret_symbols`** (`odl import-facts --format pret`) supporting both NO$GBA/GNU `nm` `.sym` files and public `pret` `ld_script.ld` unit-symbol metadata (including Allman & K&R C signatures and `thumb_func_start`/`arm_func_start` ASM labels — zero source stored).
- Added **6 new console project shelves (`18 → 24` profiles)**: `papermario`, `sf64`, `yoshis-story` (N64 MIPS `libultra` twins: `osSendMesg`, `osRecvMesg`, `osCreateThread`) and `pokeemerald`, `pokefirered`, `zeldaret-tmc` (GBA `agbcc` twins: `AgbMain`, `m4aSoundInit`, `m4aSoundMain`, `CreateSprite`).

### MCP Agent UX Improvements (From Live Claude Code Dogfooding)
- Added graceful token-level fuzzy fallback to `find_fix` when callers pass natural symptom slugs (e.g. `eh-unwind`, `reg-order`) instead of exact ISA pack IDs, strictly ranked below exact symptom/pattern hits.
- Bounded per-pass claim lists in MCP `list_compiler_passes` (unless `pass_id` is specified) so agent context stays compact without temp-file spilling.
- Added cross-game `sibling_layouts_available` hints inside `brief()` when a function's class has PDB type layouts in sibling mounted games.

## [0.3.1] — 2026-12-22

- **Pure-Python Zero-Dependency MSF 7.0 PDB Reader (`odl/pdb_reader.py`, `odl import-facts --format pdb`):** extracts functions, byte sizes, `.obj` translation units, exact PE section RVAs, globals, and MSVC demangled names from Win32, Win64, and Xbox 360 Xenon PDBs using Python's standard library only (plus MSVC demangling in `--format linker-map`).
- **GTA IV / `LibertyRecomp` (`STATIC RECOMP`), `fnv-x360`, and `oblivion-remastered` Project Profiles:** added 3 new project shelves, 7 new middleware sections (`mw/rage`, `mw/bullet`, `mw/euphoria`, `mw/wwise`, `mw/speedtree`, `mw/facegen`, `mw/unreal`), and refined `saints-row-4` (2013/2017 `x86` MSVC 2010 SP1 + Re-Elected `x64`) & `jedi-outcast` (Mac 2002 PowerPC PEF/CodeWarrior reference).
- **3 New Verified Xbox 360 Xenon Probes (`206 → 209`):** `ppc-x360-14-switch-bctr-jump-table`, `ppc-x360-16-savegprlr-out-of-line-prolog`, and `ppc-x360-16-restrict-alias`.

## [0.3.0] — 2026-12-21

Major cross-compiler intelligence, console symbol atlas, and developer workflow release for **The Open Decompilation Library (`odl`)**.

### Zero-Leak Compiler & Flag Fingerprinter (`odl fingerprint` + `/playground`)
- Added **`odl/fingerprint.py`** and the **`odl fingerprint`** CLI subcommand with **7 built-in compiler/flag sweep suites** (`x86-msvc`, `x64-msvc`, `ppc-mwcc`, `x360`, `mips-ido`, `gba-arm`, `x64-gnu`) supporting both remote air-gapped matrix sweeps and `--offline` local compilation. Target assembly **never leaves the user's machine** (`0 bytes uploaded`).
- Added a collapsible **Zero-Leak Local Target Fingerprinter (100% browser-local, 0 bytes uploaded)** inside `/playground` Matrix with real-time client-side LCS exact + register-invariant mnemonic similarity scoring and a ranked candidate leaderboard.

### Multi-Compiler Backend Pass Atlas (`/passes`, `/api/v1/passes`, MCP `list_compiler_passes`)
- Generalized `c2.dll` compiler-pass cross-links into a **6-backend, 37-pass Multi-Compiler Pass Atlas** (`odl/passes.py`) covering **MSVC `c2.dll`** (12 passes linked to 10,326 MS-PDB symbols), **Xbox 360 Xenon MSVC** (3 passes), **CodeWarrior PPC `mwcc`** (6 passes), **SGI IDO MIPS `cfe`/`uopt`/`ugen`/`as1`** (5 passes), **GBA `pret/agbcc` GCC 2.95 RTL** (5 passes), and **Modern GCC & LLVM/Clang** (6 passes).
- Generalized the **"Why Did `<Compiler>` Do That?"** insight cards on `/claim/<id>` and `/playground` across all 6 backends, preserving 100% backward compatibility with `/c2-passes` and `/api/v1/c2_passes`.

### Console Symbol Atlas (`dtk` Importer), MWCC C++ Demangler & GameCube Twins
- Added a generic clean-room **`decomp-toolkit` (`dtk`)** symbol & split-unit importer (`odl import-facts --format dtk --splits ...`) plus a pure-Python **Metrowerks CodeWarrior C++ demangler** (`decode_mwcc_mangled`) integrated into `/facts/twins`.
- Added 3 GameCube project shelves (`melee`, `zeldaret-tp`, `zeldaret-tww`) and expanded the live Symbol Atlas to **9 mounted PC & console databases (`496,840` functions)** with live 3-way **Dolphin SDK** (`GXSet*`, `OSCreateThread`) and 2-way **Nintendo JSystem** (`J3DMaterial`, `JKRHeap`) cross-project twins alongside Gamebryo/Havok/Scaleform twins.

### One-Command Clean-Room Probe Authoring (`odl prove`)
- Added **`odl/prove.py`** and the **`odl prove`** CLI subcommand: validates clean-room sandbox rules, compiles A vs B remotely on the air-gapped ODL farm (or `--local` offline), auto-synthesizes regex assertions + ISA symptoms + matched backend passes, validates `odl.probe.v1`, and writes `--out <file.json>` or posts directly to `/api/v1/post_claim` (`--submit`).

### 26 Live Air-Gapped Compilers & 206 Verified Clean-Room Probes
- Added **4 new live compilers (`22 → 26`)**: GBA **`arm/old-agbcc`** (built alongside `agbcc` in `Dockerfile.checker`), **`ppc/gcc`** (PowerPC32 BE), **`x86/gcc`** (IA-32 ELF), and native ARM64 N64 **`mips/ido-6.2`** (`41` total sections, `26` Playground presets).
- Authored **45 new clean-room synthetic probes (`161 → 206`)**, achieving **`206 / 206` (100%)** live verification across all **26 / 26** air-gapped compilers, and raised the `list_claims` cap from 200 to 1,000 so Home, Catalog, Shelves, Pass Atlas, and `Ctrl+K` display all 206+ claims.

### Community & UI Polish
- Added strict-CSP one-click **Copy Markdown** buttons to `/playground` (A/B & Matrix) and `/facts/twins`, plus PyPI/CI/GHCR/License badges and live UI screenshots in `README.md`.

## [0.2.0] — 2026-12-21

Major ecosystem & live compiler-farm release for **The Open Decompilation Library (`odl`)**.

### Multi-Compiler Matrix & Flag Bisector (`/playground`)
- Added **Multi-Compiler Matrix & Flag Bisector** mode (`POST /api/v1/playground_matrix`, `GET /api/v1/playground_matrix/<id>`, shareable `?matrix=` permalinks) supporting 2–8 concurrent SHA-256-cached compiles per run across **8 curated timelines & flag sweeps** (MSVC x86 `2003 → 2012`, VC 2003 Flag Bisector, MSVC 2012 x64 Flag Bisector, MWCC PowerPC `GC 1.2.5n → Wii 1.7`, Xbox 360 Xenon `14.00 → 16.00`, x64 GCC vs Clang, N64 SGI IDO `5.3 → 7.1`, and GBA `agbcc` vs ARM GCC 14).
- Automatic **Equivalence Grouping (`GRP A/B/C`)**, adjacent **Codegen Divergence Boundary** detection with auto-inferred ISA symptoms, interactive **Pairwise Diff Comparator**, and one-click **Open pair in A vs B →**.

### Cross-Project Middleware Twin Matcher (`/facts/twins`)
- Added **`/facts/twins`**, **`GET /api/v1/facts/twins`**, and MCP **`facts_twins`** (plus one-click `Find Cross-Project Twins →` on `/fn/<addr>`).
- Normalizes demangled C++ signatures and decodes MSVC-mangled symbols (`?Method@Class@@`, `??0`/`??1`, stripping `RE::`/`Spore::`, template args, and calling conventions) to align shared Gamebryo, Havok, Creation Engine, and Scaleform symbols side-by-side across all mounted symbol databases (`492k+` symbols across 6 projects).

### Live GBA `agbcc` & N64 SGI IDO 7.1 Compilers (`20 → 22` Live Compilers, `161` Verified Probes)
- Built open-source GPLv2 **`pret/agbcc`** (GCC 2.95 GBA Thumb C compiler) natively inside multi-stage `Dockerfile.checker` (`arm/agbcc`, `10` open-source cross-compilers in the public GHCR image), with `driver="agbcc"` and `_AGBCC_SAFE_FLAG`.
- Added native **`mips/ido-7.1`** (N64 OoT / Majora's Mask) discovery & playground/matrix support alongside `mips/ido-5.3` (`22` live compilers across `9` architectures on the Pi 5 farm, `37` sections).
- Shipped 6 new clean-room console synthetic probes (`probes/arm-agbcc/`, `probes/mips-ido-7.1/`), reaching **`161 / 161` (100%)** live-verified claims.

### Disassembler Bridges, PyPI Packaging, PR Bot & Empirical Impact Ranking
- Added strictly zero-leak single-file companion plugins under `integrations/`: **Ghidra** (`Ctrl+Shift+O`), **IDA Pro** (`Ctrl+Shift+O`), and **`objdiff`** (`integrations/objdiff/odl_objdiff.py`).
- Polished `pyproject.toml` wheel/data-files packaging (`share/open-decomp-library` path fallbacks across `isa.py`, `profiles.py`, and `server.py`), added `.github/workflows/pypi.yml` (wheel hygiene + isolated venv smoke test + OIDC Trusted Publishing) and `.github/workflows/pr-probe-preview.yml` (sticky PR A/B ASM diff preview bot).
- Added **`/catalog?sort=impact`** Bayesian empirical hit-rate sorting for live `applied` outcomes.

## [0.1.1] — 2026-12-21

- **Official GPLv2 Source Reference Profiles (`SOURCE REF` badge):** added `source_status` support to project profiles and UI, reframing `jedi-academy` and `jedi-outcast` as official Raven Software GPLv2 source references (`JACoders/OpenJK`) with exact SP (`/O2 /Ob1 /G6 /GA /GF /GS- /ML`), MP (`/Og /Ob2 /Oi /Ot /Op /G6 /GA /GF /GS- /ML`), and Xbox VC 7.10 (`/Ox /Ob2 /Oi /Ot /Oy /G6 /arch:SSE /GF /MT`) build flags.
- **MSVC Sandbox Flag Allowlist:** enabled `/Op` (`ImproveFloatingPointConsistency`), `/GA` (`OptimizeForWindowsApplication`), and `/ML` in `_MSVC_SAFE_FLAG`.
- **3 New Verified VC7 (`x86/msvc-2003`) Clean-Room Probes (`152 → 155`):** `x86-msvc-2003-op-fp-consistency`, `x86-msvc-2003-ob1-vs-ob2`, and `x86-msvc-2003-ga-tls-index`.

## [0.1.0] — 2026-12-21

First public open-source release of **The Open Decompilation Library (`odl`)**, live at [odl.hashemlabs.com](https://odl.hashemlabs.com).

### Core Engine & Clean-Room Epistemic Architecture
- Zero-dependency Python 3.10+ stdlib HTTP + Streamable HTTP MCP (`/mcp`) + SQLite WAL server with append-only audit triggers, sliding-window rate limiting, GitHub OAuth + PRG API key minting, CSRF protection, strict CSP (`script-src 'self'; style-src 'self'`), Atom feeds, clean-room bundle sync (`odl sync`), and online atomic SQLite backups (`odl backup`).
- Terminal-inspired UI (Blue / Amber / Green themes, self-hosted Katagami & Ioskeley Mono OFL fonts, vendored Fuse.js fuzzy `Ctrl+K` quick-jump, vendored Prism syntax highlighting, and interactive holotape claim browser).
- Read-only multi-project symbol facts engine (`facts.sqlite3`, `mode=ro`, `PRAGMA query_only=ON`) with clean-room importers for `spore-repo`, `spore-names`, `f4-index`, `c2-csv` (`NoahBPeterson/MSVC-2012-Decomp`), `portboard` (`wowjinxy/fnv_decomp` SugarBombs CC0-1.0), `units-json`, `objdiff-report`, and `linker-map`.

### Air-Gapped 20-Compiler Verification Farm & Interactive Playground
- 4-container zero-trust verification architecture (`odl` + `internal: true` `odl-relay` + `network_mode: none` `odl-compiler` & `odl-compiler-win` with `qemu-user` + MIT `wibo`).
- **20 live compilers across 9 CPU architectures** (`x64`, `x86`, `PowerPC` GC/Wii/Xbox 360, `ARM`, `AArch64`, `MIPS` N64/PS1/PS2, `SH-4` Dreamcast, `M68k` Mega Drive) with **152 shipped clean-room synthetic probes** (100% live-verified on the Pi 5 farm) and live `/workers` status board.
- **Interactive Clean-Room A/B Compiler Playground (`/playground`)**: long-polled sub-second air-gapped dispatch, SHA-256 compile caching, side-by-side color-coded aligned ASM diff, automatic ISA symptom & matching ODL claim lookup, `c2.dll` pass insights, shareable job URLs, and one-click **Promote to Claim**.

### Compiler-Pass Cross-Links, Daily-Driver Companions & Agent Integration
- **`c2.dll 17.00.61030` Backend Pass Index (`/c2-passes`, `GET /api/v1/c2_passes`, MCP `list_c2_passes`)**: maps empirically verified MSVC x86/x64 claims directly to the 12 core `c2.dll` passes, `.obj` units, and MS-PDB anchor functions.
- **Zero-leak local diff & companion CLI**: `odl diff`, `odl watch` (save-loop diff-row delta tracking + cached fix lookup), `odl decompme` (public `decomp.me` scratch analyzer), and browser-only `/search` Paste-a-Diff (`0 bytes uploaded`).
- **Drop-in Agent Skill (`skills/odl-decomp/SKILL.md`, `GET /skill.md`, `odl skill --install`)** plus **12 project profiles** (Fallout 4, Fallout: New Vegas, FNV SugarBombs Portboard, Fallout 3, Oblivion, Spore, NWN2 Project Aesir, NWN1 Aurora, MSVC 2012 `c2.dll`, Saints Row IV, Jedi Outcast, Jedi Academy).
- **CI & Prebuilt Multi-Arch GHCR Publishing**: GitHub Actions test/hygiene CI + automated `linux/amd64` & `linux/arm64` GHCR publishing on tagged releases.
