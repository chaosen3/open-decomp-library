# The Open Decompilation Library (`odl`)

[![PyPI](https://img.shields.io/pypi/v/open-decomp-library?style=flat-square&logo=pypi&logoColor=white)](https://pypi.org/project/open-decomp-library/)
[![CI](https://img.shields.io/github/actions/workflow/status/chaosen3/open-decomp-library/ci.yml?style=flat-square&label=CI)](https://github.com/chaosen3/open-decomp-library/actions)
[![GHCR](https://img.shields.io/badge/GHCR-amd64%20%7C%20arm64-2496ED?style=flat-square&logo=docker&logoColor=white)](https://github.com/chaosen3/open-decomp-library/pkgs/container/open-decomp-library)
[![Verified Probes](https://img.shields.io/badge/verified%20probes-313%2F313-22c55e?style=flat-square)](https://odl.hashemlabs.com/catalog)
[![Live Compilers](https://img.shields.io/badge/live%20compilers-26-38bdf8?style=flat-square)](https://odl.hashemlabs.com/workers)
[![Runtime Deps](https://img.shields.io/badge/runtime%20deps-0%20(stdlib)-a855f7?style=flat-square)](https://pypi.org/project/open-decomp-library/)
[![License: MIT](https://img.shields.io/badge/license-MIT-eab308?style=flat-square)](LICENSE)

An open, zero-dependency, compiler-verified knowledge base, interactive air-gapped 26-compiler A/B playground, Matrix & browser zero-leak flag bisector (`/playground?mode=bisect`), zero-leak CLI fingerprinter (`odl fingerprint`) & bisector (`odl bisect`), multi-compiler backend pass atlas (`/passes`), one-command probe authoring CLI (`odl prove`), cross-game PDB struct layout diff, inheritance flattener & C++ header generator (`/facts/types/diff`, `odl header`), cross-project PC & console middleware twin matcher (`/facts/twins`), daily-driver CLI companion (`odl watch`, `odl decompme`, `odl doctor`), OpenAPI 3.1 REST API (`/docs`, `/openapi.json`), and Streamable HTTP MCP server for matching decompilation.

**Live Commons:** [odl.hashemlabs.com](https://odl.hashemlabs.com) · [Playground & Bisector (`/playground`)](https://odl.hashemlabs.com/playground) · [Multi-Compiler Pass Atlas (`/passes`)](https://odl.hashemlabs.com/passes) · [Struct Layout Diff & C++ Headers (`/facts/types/diff`)](https://odl.hashemlabs.com/facts/types/diff) · [Cross-Project Twins (`/facts/twins`)](https://odl.hashemlabs.com/facts/twins) · [Live 26-Compiler Farm (`/workers`)](https://odl.hashemlabs.com/workers) · [API & OpenAPI (`/docs`)](https://odl.hashemlabs.com/docs) · [Agent Bootstrap (`/start.md`)](https://odl.hashemlabs.com/start.md)

---

## Visual Tour

### Multi-Compiler Matrix, Flag Bisector & Zero-Leak Local Target Fingerprinter (`/playground`)
Compile one clean-room snippet across 2–8 compiler generations or flag sets on the air-gapped 26-compiler farm, cluster byte-identical equivalence groups, pinpoint exact divergence boundaries, copy clean Markdown summaries, and score local target assembly **100% client-side in browser memory (`0 bytes uploaded`)**:

![ODL Multi-Compiler Matrix & Zero-Leak Local Compiler Fingerprinter](docs/screenshots/matrix-fingerprinter.png)

### Cross-Game Struct Layout Diff, Inheritance Flattener & C++ Header Generator (`/facts/types/diff`)
Compare C++ struct/class sizes, base inheritance, enum tables, and member byte-offset shifts (`MATCH`, `SHIFT +0x..`, `UNIQUE`) side-by-side across 32-bit x86, Xbox 360 PowerPC, and 64-bit engine generations — parsed purely in stdlib Python from PDB TPI Stream 2 (`348,672` indexed structs/classes/enums), with 1-click **Flatten Bases** and **`static_assert` C++ Layout Stub Header Generation** (`odl header`, MCP `facts_header`):

![ODL Cross-Game Struct Layout Diff](docs/screenshots/type-diff-live.png)

### Cross-Project Middleware Twin Matcher (`/facts/twins`)
Align shared **Gamebryo, Havok, Scaleform, Creation Engine, Dolphin SDK, Nintendo JSystem, N64 `libultra`, GBA `m4a`/`agbcc`, and Switch `sead::`/`nn::`** symbols side-by-side across **1.64M+ functions** in **25 mounted PC & console symbol databases** (with pure-Python MSVC, CodeWarrior, and Itanium C++ demangling and 1-click **Copy Markdown**):

![ODL Cross-Project Middleware Twin Matcher](docs/screenshots/cross-project-twins.png)

---

## Core Design

- **Zero external runtime dependencies:** pure Python standard library (`3.10+`) + SQLite WAL + progressive-enhancement JS under a strict CSP (`script-src 'self'; style-src 'self'`, zero inline scripts/styles, zero external CDNs).
- **Clean-room & zero-leak by architecture:** binary bytes and retail disassembly **never leave your machine**. `odl diff`, `odl watch`, `odl decompme`, `odl fingerprint`, browser `/search`, and the `/playground` Local Target Fingerprinter keep all target ASM strictly local — only fixed ISA symptom/pattern vocabulary words, ids of library rules that `odl diff` or the diff page matched on your machine, or clean-room snippets ever cross the wire. Symbol maps live in separate read-only `facts.sqlite3` files (`mode=ro`, `PRAGMA query_only=ON`) with atomic swaps and instant takedown.
- **Mechanically verified synthetic probes (`313` shipped probes):** compiler and middleware codegen claims are proven with minimal, self-contained, clean-room A/B C/C++ snippets compiled directly against real toolchains — no copyrighted binaries required.
- **Zero-Leak Compiler Fingerprinter (`odl fingerprint`) & Automated Flag Bisector (`odl bisect`, `/playground?mode=bisect`):** identify which compiler version and minimal optimization flags produced a target function without uploading a single byte of target disassembly (supports both remote air-gapped matrix sweeps and `--offline` local compilation).
- **Pure-Python PDB TPI Reader, Enum Extractor, Inheritance Flattener & C++ Header Generator (`odl import-facts --format pdb`, `odl header`, `/facts/types/diff`, MCP `facts_type_diff` / `facts_header`):** extracts functions, units, globals, `LF_ENUM` tables, and complete TPI Stream 2 C++ struct/class layouts (both classic and MSVC 2019/2022 `LF_CLASS2`/`LF_STRUCTURE2`) using Python's stdlib only, plus generic clean-room console symbol importers (`--format dtk`, `--format splat`, `--format pret`, `--format switch-csv`, `--format cro`).
- **Multi-Compiler Backend Pass Atlas (`/passes`, `/c2-passes`, MCP `list_compiler_passes`):** maps empirically verified claims across **6 compiler backends** (**37 passes** total: MSVC `c2.dll` linked to 10,326 MS-PDB symbols and checked by name in six versions from 2005 to 2019, Xbox 360 Xenon MSVC, CodeWarrior PPC `mwcc`, SGI IDO MIPS `cfe`/`uopt`/`ugen`/`as1`, GBA `pret/agbcc` GCC 2.95 RTL, and Modern GCC/LLVM) directly to "Why Did `<Compiler>` Do That?" insight cards on every claim and Playground run.
- **One-Command Probe Authoring (`odl prove`):** turn any clean-room A/B experiment into a validated `odl.probe.v1` JSON (or live `POST /api/v1/post_claim` submission) with auto-synthesized regex assertions, ISA symptoms, and pass attribution — using either the remote 26-compiler farm or `--local` offline compilers. `--no-effect` records the opposite finding: a change that leaves the generated code the same.
- **Disassembler & `objdiff` Zero-Leak Bridges (`integrations/`):** drop-in Ghidra (`Ctrl+Shift+O`), IDA Pro (`Ctrl+Shift+O`), and `objdiff-cli` companion scripts that extract only abstract ISA symptoms locally.
- **4-Container Zero-Trust Air-Gapped Verification Farm:**
  - `odl` — web/API/MCP server (zero compilers, zero `/spool` mount)
  - `odl-relay` — network-only sidecar on an `internal: true` Docker bridge (zero internet/LAN, zero compilers, zero `/data` access) with `<50ms` long-poll wakeup for interactive Playground & Matrix runs
  - `odl-compiler` — `network_mode: none` open-source compiler sandbox (`13` live compilers: GBA `arm/agbcc` & `arm/old-agbcc`, `arm/gcc`, `aarch64/clang`, `aarch64/gcc`, `m68k/gcc`, `mips/gcc`, `ppc/gcc`, `sh4/gcc`, `x64/clang`, `x64/gcc`, `x86/gcc`, `x86/mingw-gcc`)
  - `odl-compiler-win` — `network_mode: none` open-source `qemu-user` + MIT `wibo` + `llvm`/`binutils` runner mounting a private user-supplied `/toolchains:ro` volume for legacy Win32/console compilers (`13` live compilers: `msvc` 2003–2012 x86/x64, `mwcc` GC 1.2.5n/2.4.7 & Wii 1.7, Xbox 360 Xenon MSVC 14/16, `ido-5.3`/`6.2`/`7.1`). **Zero proprietary binaries are stored in this repository or its Docker images.**

## Supported Architectures, Toolchains & Profiles

- **12 Declarative ISA Packs (`profiles/isa/`):** `base`, `x64-msvc`, `x86-msvc`, `x86-borland`, `ppc-mwcc`, `mips-ido`, `arm-gcc`, `mips-gcc`, `x64-gcc`, `aarch64-gcc`, `sh4-gcc`, `m68k-gcc`.
- **26 Live Compilers Across 9 Architectures:**
  - **x64:** `x64/msvc-16.00` (VS 2010), `x64/msvc-17.00` (VS 2012), `x64/gcc`, `x64/clang` *(plus Clang for 64-bit Windows, found wherever LLVM is installed: `x64/clang-msvc-<version>`, such as `x64/clang-msvc-19.1.7`)*
  - **x86:** `x86/msvc-13.10` (VC 2003), `x86/msvc-14.00` (VS 2005 SP1), `x86/msvc-15.00` (VS 2008 SP1), `x86/msvc-16.00` (VS 2010), `x86/msvc-17.00` (VS 2012), `x86/mingw-gcc`, `x86/gcc` (IA-32 ELF) *(plus drop-in discovery for Visual C++ 6.0: `x86/msvc-6.0-rtm`, `x86/msvc-6.0-sp5`, `x86/msvc-6.0-sp5pp` with the Processor Pack; plain `x86/msvc-6.0` means SP5)*
  - **x86, on your own machine only:** `x86/borland-5.02` (Borland C++ 5.02, `bcc32`). Its licence lets one person use a copy, so no compiler farm runs it and the Playground does not offer it. If you have it, set `BORLAND_ROOT` to the folder that holds `BIN` and `INCLUDE`, and use `odl prove --local`.
  - **PowerPC (GameCube / Wii / Xbox 360 / Linux):** `ppc/mwcc-1.2.5n` (GC 2.3.3 · Melee), `ppc/mwcc-2.4.7` (GC · Zelda TP/TWW), `ppc/mwcc-wii-1.7` (Wii 4.3 · Mario Galaxy / MKWii), `ppc/gcc` (PPC32 BE GCC), `ppc/msvc-x360` (Xbox 360 Xenon MSVC 16.00), `ppc/msvc-x360-14.00` (Xbox 360 Launch MSVC 14.00)
  - **ARM / ARM64:** `arm/agbcc` & `arm/old-agbcc` (authentic GBA `pret/agbcc` GCC 2.95 · Pokémon/Zelda), `arm/gcc` (GBA/NDS/Embedded), `aarch64/clang` & `aarch64/gcc` (Nintendo Switch / ARM64) *(plus drop-in discovery for `arm/mwccarm`)*
  - **MIPS:** `mips/ido-5.3` (N64 · SM64), `mips/ido-6.2` (N64 · Mid-Era IRIX), `mips/ido-7.1` (N64 · OoT / Majora's Mask), `mips/gcc` (PS1/PS2/PSP)
  - **SuperH / 68k:** `sh4/gcc` (Sega Dreamcast/Saturn), `m68k/gcc` (Sega Mega Drive/Genesis/Amiga)
- **33 projects on the home page (`profiles/projects/`):** Fallout 4, Fallout: New Vegas (PC & Xbox 360), FNV SugarBombs Portboard (`wowjinxy/fnv_decomp`), Fallout 3, TES IV: Oblivion, Oblivion Remastered (2025 x64), Spore, Neverwinter Nights 2 (Project Aesir), Neverwinter Nights 1 (Aurora), MSVC 2012 Backend (`c2.dll`), Saints Row IV (PC Win32 & Re-Elected), Super Smash Bros. Melee (`doldecomp/melee`), Zelda: Twilight Princess (`zeldaret/tp`), Zelda: The Wind Waker (`zeldaret/tww`), Paper Mario (`pmret/papermario`), Star Fox 64 (`sonicdcer/sf64`), Yoshi's Story (`decompals/yoshis-story`), Pokémon Emerald (`pret/pokeemerald`), Pokémon FireRed (`pret/pokefirered`), Zelda: The Minish Cap (`zeldaret/tmc`), Zelda: Breath of the Wild (`zeldaret/botw`), Super Mario Odyssey (`MonsterDruide1/OdysseyDecomp`), Castlevania: SOTN (`Xeeynamo/sotn-decomp`), Pokémon HeartGold (`pret/pokeheartgold`), Pokémon Y 3DS (`CRO0`), **GTA IV Xbox 360 (`OZORDI/LibertyRecomp`, `STATIC RECOMP`)**, Cyberpunk 2077 (2.51), Skyrim Special Edition (`Mudcrab-Team/skyrim_decomp`), Drug Dealer Simulator (`mauselol/DrugDealerSim1Decomp`), plus Official GPLv2 Source References (`SOURCE REF`): Jedi Knight II: Jedi Outcast & Jedi Knight: Jedi Academy (`JACoders/OpenJK`).

---

## Quick Start (Install from PyPI & Daily-Driver CLI)

```bash
# Install from PyPI (zero runtime dependencies — Python 3.10+ stdlib only)
pip install open-decomp-library

# Inspect ISA packs, project profiles, and locally discovered compilers
odl isa list
odl profile list
odl toolchains

# 1. Zero-leak compiler & flag fingerprinter + automated flag bisector (0 target ASM bytes uploaded!)
odl fingerprint --list-suites
odl fingerprint snippet.cpp --target target.asm --suite x86-msvc --show-diff
odl bisect snippet.cpp --target target.asm --toolchain x64/msvc-17.00 --show-diff

# 2. One-command clean-room probe authoring (compiles via farm or --local, synthesizes regexes, validates)
odl prove --toolchain ppc/mwcc-2.4.7 \
    --source-a "float probe_fn(float a, float b, float c) { return a * b + c; }" \
    --flags "-O4,p -fp hard -fp_contract on" --flags-b "-O4,p -fp hard -fp_contract off" \
    --out my_probe.json
# Detected tags not right? Correct them: --add-tags store-order --drop-tags dead-store (ids: odl isa show x64-msvc)
# The change does nothing? Add --no-effect: it writes a null-result probe, and refuses if A and B compile differently.
# Say what the test must prove with --expect '{"a_contains": ["fmadds"], "b_absent": ["fmadds"]}': it is refused if it does not hold,
# or if it also holds with A and B swapped.

# 3. Zero-leak local diff analysis (objdiff JSON, decomp.me JSON, f4check, or unified ASM)
odl diff --isa x86-msvc path/to/objdiff.json --explain --query --url https://odl.hashemlabs.com

# 4. Watch source/diff files on save with diff-row deltas & cached zero-leak ODL fix hints
odl watch src/foo.cpp --isa x86-msvc --toolchain x86/msvc-2008-sp1 \
    --cmd "python tools/check.py 0x00a01230" --url https://odl.hashemlabs.com

# 5. Analyze any public decomp.me scratch zero-leak and surface ranked ODL fixes
odl decompme https://decomp.me/scratch/<slug> --explain --url https://odl.hashemlabs.com

# 6. Take back a result or match you recorded by mistake (needs ODL_API_KEY)
odl my-records --claim L0001
odl withdraw-applied L0001 --target 0x00401000 --model human --reason "wrong claim"
odl withdraw-match M12 --model human

#    Which rules of one compiler still hold on another? Runs the probes on your local target compiler and
#    prints or saves the results; --submit posts them (needs a checker or admin key, never changes a claim)
odl cross-check --from x64/msvc-17.00 --to x64/msvc-19.29 --url https://odl.hashemlabs.com --out results.json
odl cross-check --from-file results.json --submit --url https://odl.hashemlabs.com

# 7. Validate & locally verify all clean-room synthetic compiler probes
odl probe validate probes/
odl probe verify probes/
```

## Connect an AI Coding Agent via MCP & Drop-In Skill

Read-only access to the public commons requires **no API key**:

```bash
# Claude Code
claude mcp add --transport http odl-commons https://odl.hashemlabs.com/mcp

# Codex CLI
codex mcp add odl-commons --url https://odl.hashemlabs.com/mcp

# Drop the clean-room Agent Skill into any decompilation repository
# (works with Antigravity, Claude Code, Codex CLI, OpenCode, and Cursor)
curl -fsSL https://odl.hashemlabs.com/skill.md -o .agents/skills/odl-decomp/SKILL.md
# Or via the CLI:
odl skill --install .agents/skills/odl-decomp
```

Or read [`https://odl.hashemlabs.com/start.md`](https://odl.hashemlabs.com/start.md) and [`https://odl.hashemlabs.com/skill.md`](https://odl.hashemlabs.com/skill.md) for the full empirical loop (`brief`, `find_fix`, `list_compiler_passes`, `list_c2_passes`, `list_cross_checks`, `facts_twins`, `list_workers`, `rubric`, `tried`, `record_match`, and `my_records` / `withdraw_applied` / `withdraw_match` to take back a record posted by mistake).

---

## Self-Hosting, Prebuilt GHCR Images & Operations

Prebuilt open-source multi-arch (`linux/amd64` + `linux/arm64`) images are published on GitHub Container Registry for every tagged release:

- `ghcr.io/chaosen3/open-decomp-library:latest` (server + internal relay)
- `ghcr.io/chaosen3/open-decomp-library-checker:latest` (`13` air-gapped open-source cross-compilers, including GBA `pret/agbcc` & `old_agbcc`, `ppc/gcc`, `x86/gcc`)
- `ghcr.io/chaosen3/open-decomp-library-checker-win:latest` (open-source `qemu-user` + MIT `wibo` + `llvm`/`binutils` runner for user-mounted `/toolchains:ro`)

```bash
# Self-hosted zero-trust Docker stack (odl + internal odl-relay + air-gapped odl-compiler)
docker compose up -d --build

# Or run natively with Python 3.10+
odl serve --profile commons --db odl.sqlite3 \
    --seed-probes probes/ --seed-roadmaps seeds/roadmaps.json \
    --backup-hours 24 --port 8080

# Mirror clean-room upstream sections, claims, and roadmaps into a local SQLite instance
# (never touches local API keys, tried notes, or local facts.sqlite3).
# A mirror keeps the upstream's ids: L0496 on the mirror is L0496 upstream, whatever the export leaves out.
# What you post on the mirror itself is numbered from L900000001 up, so it cannot pass for an upstream id.
# For each claim it also follows the upstream's words, diff tags and probe (not its sections or tags, not
# roadmaps). A rule that the upstream retired, or folded onto another, is retired or folded on the mirror too,
# unless it was edited there (an upstream of 0.5.19 or newer lists those rules; the result names them).
# The results of rules on other compilers (cross-checks) come along from an upstream of 0.5.35 or newer. The
# ones posted on the mirror itself stay, and the newer of two results for a rule and a compiler is shown.
# A rule is followed while the mirror's copy still shares its title or its body with it, or says what the rule
# said before and was not edited on the mirror (an upstream of 0.5.18 or newer sends a fingerprint of each
# earlier text). Any other row under that number is set aside under a local id and listed, and the upstream's
# rule is copied in. Another library's bundle is refused: for certain once both sides have synced with this
# version (exports then carry a library id), before that by comparing the texts under shared ids.
odl sync --db odl.sqlite3 --upstream https://odl.hashemlabs.com
# A mirror made by odl 0.5.12 or older numbered the rules itself. The next sync renumbers it to the
# upstream's ids and prints the old-to-new table (stop a server running on that file first). If the
# database also holds claims or roadmaps made on it, sync first asks for --mirror (move those to the
# local range) or --import (keep this database's own numbering; its ids are then not the upstream's).

# Integrity-checked online SQLite snapshot
odl backup --db odl.sqlite3 --keep 14
```

### Building Read-Only `facts.sqlite3` Symbol Databases

```bash
odl import-facts --format dtk            --input config/GZ2E01/symbols.txt     --splits config/GZ2E01/splits.txt --out zeldaret-tp.sqlite3 --profile zeldaret-tp --toolchain ppc/mwcc-2.4.7
odl import-facts --format portboard      --input path/to/portboard-export      --out fnv-sugarbombs.sqlite3 --profile fnv-sugarbombs
odl import-facts --format spore-repo     --input path/to/spore-decomp          --out spore.sqlite3 --profile spore
odl import-facts --format f4-index       --input path/to/function_index.json   --out f4decomp.sqlite3 --symbols path/to/f4decomp_symbols.json --unit-sets path/to/pdb_unit_sets.json
odl import-facts --format c2-csv         --input path/to/data/functions.csv    --out msvc2012-c2.sqlite3 --profile msvc2012-c2
odl import-facts --format objdiff-report --input path/to/objdiff_report.json   --out project.sqlite3 --profile myproject
odl import-facts --format units-json     --input path/to/units.json            --out f3decomp.sqlite3 --profile f3decomp
odl import-facts --format linker-map     --input path/to/game.map              --out project.sqlite3 --profile myproject
# Cyberpunk 2077 2.51 names, source files and class layouts, from a clone of https://codeberg.org/bartmoss/cp2077-symbols (MIT, cp2077-symbols contributors):
odl import-facts --format names-csv      --input path/to/cp2077-symbols        --out cyberpunk2077.facts.sqlite3 --profile cyberpunk2077
# The same format takes any CSV of `ea,name` (hex addresses) with optional `kind,class,size,tier,toolchain,source` columns (the last five need `kind`; a column of your own must start with `x_`).
# `source`, `licence` and `credit` are required, in <csv name>.meta.json beside it (which may also give `licence_text` or `licence_file`) or as --source, --licence and --credit:
odl import-facts --format names-csv      --input path/to/skyrim_names.csv      --out skyrim-se.facts.sqlite3 --profile skyrim-se
# Pure-Python zero-dependency MSF 7.0 PDB importer (strictly for Layer 2 private/local facts.sqlite3 — never publish non-public PDBs):
odl import-facts --format pdb            --input path/to/local.pdb             --out local_private.sqlite3 --profile local-pdb --image-base 0x82000000
```

## Testing & Verification

```bash
python -m unittest discover -s tests -v
```

## Contributing & License

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [CHANGELOG.md](CHANGELOG.md). Released under the [MIT License](LICENSE).
