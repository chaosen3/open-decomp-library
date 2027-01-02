# Changelog

All notable changes to **The Open Decompilation Library (`odl`)** are documented in this file.

## [Unreleased]

## [0.5.48] — 2027-01-02

**The flags that GameCube, Wii, Nintendo 64 and GBA projects build with are accepted.** Upgrade the command line and the server.

### Playground, `odl prove` and the command line
- **Flags that GameCube, Wii, Nintendo 64 and GBA projects build with are accepted.** They were refused, so a project's own flags could not be pasted in. CodeWarrior: `-fp hardware|software`, `-inline auto,deferred` (and `deferred,auto`, `noauto`, `smart`), `-common on|off`, `-char signed|unsigned`, `-func_align N` and lists such as `-str reuse,pool,readonly`. IDO: `-g` to `-g3`, `-32`, `-Olimit N`, `-Xfullwarn` and `-Wab,-r4300_mul`. agbcc: `-fprologue-bugfix`. Of 99 CodeWarrior projects with a public build file, 95 use `-fp hardware` and 78 use `-common off`.

## [0.5.47] — 2027-01-02

**A burst of a crawler is no longer refused in part.** Upgrade the server. The command line is unchanged.

### Server
- **A burst of a crawler waits for its turn instead of being refused in part.** Crawlers ask for 30 to 40 function pages or symbol pages in the same moment and then pause. Only eight of each kind could wait, so the live server refused 374 of 10,980 requests in 13 minutes, although it had time for all of them. Now 30 of each kind can wait. How many are built at once is unchanged. Measured on a copy with the arrival times of the worst 45 seconds: 32 to 52 of 714 pages refused before (47 on the live server) and none now, the slowest page took 1.2 s, and the other pages were as fast as before.
- Up to 128 requests are answered at once (before: 96), so the health check and other cheap answers have room even when every waiting place is taken.

## [0.5.46] — 2027-01-02

**Function pages are no longer refused while the server starts.** Upgrade the server. The command line is unchanged.

### Server
- **Function pages wait for a server that starts instead of being refused.** A server that has just started reads its symbol files beside the requests. Function pages wait for that, and as only ten may be in or waiting, the others got a 503: 76 in the first seven seconds after the last update of the live server. For the first 15 seconds up to 64 may now be in or waiting, each for up to 20 seconds; the other 32 of the 96 requests that are answered at once stay free for the rest of the site. How many pages are built at once is unchanged. Measured on a copy, with a reading of about the same length and today's 13 requests a second: 34 function pages refused before and none now. At 30 a second the 64 places fill up and it helps little (105 before, 99 now).

## [0.5.45] — 2027-01-01

**Function pages no longer stall once a minute.** Upgrade the server. The command line has one clearer message and is otherwise unchanged.

### Server
- **The ranking of rules on a function page is kept until the library changes, and built once.** It was thrown away every 60 seconds although nothing had changed, and every request that arrived at that moment built it again, all at the same time: about once a minute a group of function pages took 1.0 to 1.6 s on the live server. What a brief asks depends on the tables that the mark of 0.5.44 watches and on nothing else, neither the clock nor a file, so the answer is now kept for as long as the mark stays the same. When it has to be built, one request builds it and the others that want the same answer wait for that one. Measured in the live container: six requests at once with nothing kept took 0.49 s and one build (about 14 s each when every one built its own), and 57 questions got the same answers as a fresh ranking. A database without the mark, and questions that read more than those tables (`instruction_words`, a compiler ODL does not know), keep the limit of 60 seconds.
- Two questions whose values only look alike as text (`None` and `"None"`) no longer share a kept ranking. No page or tool could ask one.

### Library
- **An option refused for a compiler ODL does not know says that.** A test for MASM with `/c` was refused as a "non-allowlisted GCC/Clang flag". The message now says that ODL does not know the compiler, names the families it knows, and says that an assembler is not supported. What is accepted is unchanged: a local compiler may still have a name of one's own.
- The sections `x86/msvc-6.0-sp5`, `x86/msvc-5.0-sp3` and `x86/borland-4.52` have titles. A section that a rule made before the profile listed it takes the profile's title at the next start; a title that somebody chose stays.

## [0.5.44] — 2027-01-01

**Every page is cheaper again, and the symbol pages have a limit of their own.** Upgrade the server. The first start adds one small table and 27 triggers to the library database; the command line is unchanged.

### Server
- **The counts in every page's footer are counted once per change.** Each page counted the live and the verified rules again, and each function page also read whole tables to see whether its kept ranking still held. The library database now keeps one small mark (table `rank_mark`) that gets a new random value with every write to the tables those numbers come from, set by triggers, so a write by any process counts. A page reads the mark and counts only when it has changed. The numbers are never late. The first start adds the table and 27 triggers to an existing database; an older version of `odl` can still use that database.
- A function page opens the library database once, not twice.
- **Unit pages (`/facts?unit=`) no longer walk a whole symbol database.** The unit's name is compared without case and the index is not, so a small or missing unit read every function of the file. The unit names of each file are now read once. Measured on the live library's symbol databases with 230 questions: the slow tenth went from 0.45 s to 0.005 s. Same answers.
- **Type pages and headers (`/facts?type=`, `facts_type`, `facts_header`, `odl header`)** use the type names that 0.5.43 keeps: on the same data, a type found by the last part of its name took up to 0.25 s and now takes 0.003 s. A name that no project has still costs a search for names like it.
- **The server reads what it keeps right after it starts**, in the background, so the first visitor does not wait for it (about 3 s on the live server). The kept names are sorted in parts: the read no longer stops the other requests for up to 0.7 s.
- **Questions to the symbol databases have a limit of their own**, like function pages: `/facts?...`, `/facts/twins?...`, `/facts/types/diff?...` and the same under `/api/v1/facts/` are built two at a time (`ODL_SYMBOL_PAGES_AT_ONCE`). A crawler that follows the links of function pages can no longer take the places the rest of the site shares. The plain `/facts` pages are as before.
- `robots.txt` also asks crawlers to leave those question pages alone.

## [0.5.43] — 2027-01-01

**Function pages are cheap, and a project name is no longer read as a file path.** Upgrade the server. The command line is unchanged.

### Server
- **A function page no longer reads whole symbol databases.** Two lookups did. Finding the function that contains an address walked a project's whole address index when the address was longer or shorter than that project's addresses (a 32-bit address asked of a 64-bit game), and without a project every project was asked. And a function whose class has no layout in its own project searched every project's type table several times over for names like it, then showed only the sizes. Each symbol file's address lengths and type names are now read once and kept until the file changes. Measured on the live library's 27 symbol databases with 119 real functions: with a project, a lookup took up to 0.8 s and now takes under 0.01 s; without one, the median went from 0.35 s to 0.02 s. The pages are the same, byte for byte. The first request after a start reads the names once (about 3 s on that server) and keeps about 11 MB.
- The struct diff (`/facts/types/diff`, `facts_type_diff`) uses the kept type names too: about four times cheaper on the same data, same answers.
- **A project name in an address is never opened as a file.** `/fn/<address>?project=<text>`, the `brief` tools and `/shelf/<name>` handed the visitor's text to the profile loader, which also accepts a file path: the server read that file whole for each request, and used it as a project profile if it was shaped like one. A name is now looked up among the profiles only. On the command line, `--profile <file>` still takes a path.

## [0.5.42] — 2027-01-01

**A busy server answers again.** Steady page traffic made the live site slow for everybody: the export for mirrors took a minute, and `odl sync` gave up after 30 seconds. **Upgrade the server; upgrade `odl` on a mirror as well.**

### Server
- **Every page is much cheaper.** The frame around each page asked for the whole compiler list to print one number, which read every measured rule: about 2,360 database statements a page on the live library, for a rule page and for a "not found" page alike. It now reads the workers' last reports only. The list of symbol databases, which every page opened one by one, is kept until a file changes. On the test machine the server answers about ten times as many pages a second. No page says anything different.
- **The export for mirrors (`/export/bundle.json`) is built once per change.** It is kept until something in it changes (five minutes at most), built by one request at a time and read in 35 statements instead of about 26,600. It no longer waits for a place among the pages. It answers with an `ETag` and `304 Not Modified`, and gzipped when the client accepts that. The content is the same, byte for byte.
- A change made while the export was being built could put one rule both among the claims and among the withdrawn rules. The export now reads one moment of the library.
- `store.pending_checks` (the compiler farm's to-do list) no longer reads the rules that are already checked.
- **Optional request log** (`ODL_REQUEST_LOG=1`): one line per request with the method, the kind of page, the status, the time, the size, the kind of client and a six-digit mark that is the same for one client until the next restart. No address, path, search text, key or cookie is written. It is off unless switched on.
- `ODL_PAGES_AT_ONCE` and `ODL_FN_PAGES_AT_ONCE` set how many pages are built at the same time (defaults 4 and 2, as before).
- Addresses such as `/loginx` or `/auth/anything` no longer skip the limit on pages built at once.

### Command line
- **`odl sync` waits two minutes, tries a second time, and says what happened.** A server that is busy (502, 503, 504, 524), slow or cuts the connection gets one more try, after the time it asks for (a minute at most). A failed download ends with a plain message and exit code 2, and changes nothing. Before, it was a traceback after 30 seconds.
- `odl sync` downloads before it locks the mirror's database, so a mirror that is being served can keep writing during a slow download. Do not run two syncs of one mirror at the same time: the one that finishes last wins, even if its download is the older one.
- `odl sync` and `odl cross-check` accept a gzipped export.

## [0.5.41] — 2026-12-30

### Command line
- **`odl diff --query`, `odl watch` and `odl decompme` show what the compiler check said**, in the words of the website: verified, check failed, not measured or not verified yet. `odl diff --query` printed `[proposed]` for a rule that had passed its check. `odl watch` and `odl decompme` printed `[CERT]` for a rule that had ever passed one, also when the latest check failed. The JSON output is unchanged.

## [0.5.40] — 2026-12-30

### Website
- **The numbers on the home page agree.** Its project list, compiler groups and symptom chips also counted retired claims (2,400 against 2,397). They now count what the catalog and the footer count; a retired claim keeps its square on the wall.
- The claim wall's number of compilers is labelled "compilers with rules". It is not the number of compilers online, which the menu shows.
- **A rule that passed its compiler check no longer also reads "proposed".** That status only says that no other member has confirmed the rule yet. Pages now show what the compiler check said: verified, check failed, not measured or not verified yet. The API keeps the status.

## [0.5.39] — 2026-12-30

### Search
- The diff page loads the instruction table under an address of its own for each version. A browser that had the page open shortly before 0.5.38 kept the old table for up to an hour, and found no rules by instruction.

### Documentation
- The README is about a third of its old length, with screenshots of the current site. The details are in `docs/cli.md`, `docs/compilers.md` and `docs/self-hosting.md`.

## [0.5.38] — 2026-12-30

### Search
- **The website's diff page also finds rules by the instructions that differ**, as `odl diff --query` does since 0.5.37. The browser compares the diff with a table of the library; the names of the instructions are not sent, only the ids of the rules that name them. The page shows exactly what it sends. On the diffs of 1,888 rules the page and `odl diff` pick the same rules in the same order.
- The diff page reads rows as `odl diff` does: `fadd`, `adde` and `abcd` are instructions, not addresses, `28h` is `0x28`, and `.text:00401000` and code bytes written as words are taken off. It dropped every `fadd` row before.
- A slow answer to an earlier question no longer replaces the results of a newer one on the diff page.

## [0.5.37] — 2026-12-30

### Search
- **`odl diff --query`, `odl watch` and `odl decompme` also find rules by the instructions that differ.** About 500 tested rules are about a difference no symptom word fits, such as `movsx` against `movzx`, and their own diff did not lead to them. The names of the instructions are compared on your machine with a table of the library (`instruction_words`); sent are the ids of the rules that name them (`near`). With the diffs of 1,689 rules the rule itself is now among the first ten answers for 62%, before for 45%; for rules without a symptom for 61%, before for 22%. Needs this version on both sides; with an older library nothing changes.
- **`test al, al` against `test eax, eax` is no register swap.** The same register at another width is now reported as `width-extend`. And a `-2` counts as exception state only where it is stored in the frame, not in `test rdx, -2`.

## [0.5.36] — 2026-12-29

Server and client fixes from an audit of the whole project. Update both. Rules and stored results stay as they are; 188 rules get the null-result mark.

### Rights
- **Only an admin can uphold a challenge.** Any member could challenge a rule and then uphold the challenge, which retired the rule.
- **Only its owner or an admin can change a roadmap's progress.** Any key could before.

### Search
- **`find_fix` and the search find more.** A rare word such as `bswap` now counts for more than a common one, and words of the telling ("mine", "the original") count for nothing. On 293 questions in plain words the right rule is among the first five for 84%, up from 68%.
- More names of compilers are understood: `17.00.61030`, `cl.exe 19.29`, `vc7.1`, `v142`, `msvc 9.0`, `GC/2.0`, `ido5.3`, `gcc2.8.1`, `C++Builder`.
- Rules that measured "both give the same code" are all marked as null results: 188 lacked the mark, so searches did not say that they tell what does not help.
- A rule measured on another version says so. It was called "same compiler family" before. Visual C++ 6 and 2003 no longer get x64 rules.

### Server
- A request with a wrong type or an unknown name gets a 400 with the reason. Some got no answer, and some messages named a folder of the server.
- Retired and superseded rules are left out of the counts, the lists and the levels. A member's confirmations of one rule count once, with the last word.
- An MCP batch holds 20 calls at most.

### Client
- **`odl diff`, `bisect` and `fingerprint` no longer drop instructions spelled in hex letters** (`fadd`, `adde`, `addc`, `dcbf`). `addc` for `adde` was called an exact match.
- **`odl bisect` can score a disassembly.** `llvm-objdump` of our own object got 47 to 69% with the right flags, and now gets 80 to 100%. The report names what was not compared: names of called functions, and for a disassembly also jump targets, places on the stack and names of data.
- `odl diff` reads UTF-16 and files with a byte order mark, IDA's `.text:` rows and numbers like `28h`. Input without instructions ends with exit code 1.
- `--flags "-O2"` works, as `--flags=-O2` did. A missing source file is an error, and is no longer compiled as code. Wrong names of files, packs and profiles give a message.

### Comparing compiled code
- **The function you named is the one compared.** Where the file had another function with a similar name (`half` for `f`, `Box::get` for `get`, an overload), that one could be taken. An exact name now comes first, and several equal fits are an error that lists them. `Box::get` works as a symbol.
- **Where a function stands in the file no longer counts.** Branch targets in a disassembly are counted from its start, so code added in front of it is no difference.
- Calls to another static function are a difference on Clang and GCC too; a static function that was only renamed is not, where there is a disassembler for the target.
- A changed constant table is seen on CodeWarrior for the GameCube. It puts constants among the variables, so a changed first value of a variable is no longer called the same code there.
- 16-bit constants: `-1` and `65535` are the same for `mov` and `test`. Lambdas and the parameters of Xbox 360 `/Od` code are read correctly.

### PDB files
- Arrays, function pointers and member pointers are written as in C++ (`int[2][3]`, `int(*)(int, float)`), and `odl header` declares them. `node` and `Node` are two types, and types with a one-letter name are kept.

### Rules
- Two bundled rules about switches name the right compares: `test`/`dec` for 3 dense cases on Visual C++ 2012, `cmplwi` on the Xbox 360.

## [0.5.35] — 2026-12-28

For anyone who keeps a mirror: update `odl` there and sync once. Rules and stored results stay as they are.

### Mirrors
- **`odl sync` brings the cross-check results along**: which rules hold on a compiler they were not written for. A mirror had none before, so its searches could not show those rules. Both sides need this version. Results posted on the mirror itself stay, and the newer of two results for a rule and a compiler is shown. The export (`/export/bundle.json`) lists the newest result for each rule and compiler, without who posted it.

### Server
- **The "busy" answer no longer gets lost.** With 96 requests open at once the server answers the next one with 503 and closed the connection at once, which sometimes reset it before the client had read the answer. It now stays open until the client is done, for two seconds at most.

## [0.5.34] — 2026-12-28

The bundled packs and profiles are found in every kind of install. Update if you installed with `pip install --user`; for everyone else nothing changes on the client. Rules and stored results stay as they are.

### Installing
- **ISA packs and project profiles are found after `pip install --user`** (issue 7, mauselol). On Windows `odl isa list` and `odl profile list` came back empty, and `odl diff` stopped with an error: the data was looked for in the environment's folder only. The record of the installed distribution is asked now, so `pip install --target` works too.

### Compilers and rules
- Visual C++ 2010 is on the public Playground: `x86/msvc-16.00` and `x64/msvc-16.00`.
- Four rules for Visual C++ 2017 and 2019 by fo4sf (pull request 6): `/fp:fast` and one divisor for several divisions, `__declspec(safebuffers)`, the order of loads in a 4x4 transpose, nested scope guards with FH4.

### Repository
- The check that previews changed probes no longer fails for pull requests from forks. The preview is in the summary of the run; as a comment only where GitHub allows it.

## [0.5.33] — 2026-12-28

Constant tables count for Visual C++ too. Update clients and compiler workers: the comparison changed. Rules and stored results stay as they are; of the published Visual C++ rules, none changes its answer.

### Comparing code
- **Constant tables with a name are compared for Visual C++ too**, also for the Xbox 360, and in the `-S` listing of GCC and Clang where there is no disassembler. Two functions that read a `static const` table with other numbers in it counted as the same code. Compared are the contents, zeros at the end, padding, and what the table points to: strings, other tables, virtual function tables.
- The first value of a variable is not compared. A null result says so now, in place of the sentence about named data.
- Borland C++ puts constants and variables into one section and does not say which is which. There named data is not compared, and a null result still says that.
- The Playground compiles again what it had stored: those answers were made by the old comparison.

## [0.5.32] — 2026-12-28

Clang for 64-bit Windows as a compiler of its own, and the faults found on the way there. Update clients and compiler workers: the comparison and the checks of probes changed. Rules and stored results stay as they are.

### Compilers
- **`x64/clang-msvc-<version>`** — Clang with the Microsoft x64 ABI (`--target=x86_64-pc-windows-msvc`). Found wherever `clang` and `llvm-objdump` are, also where LLVM's Windows installer leaves it off `PATH`. The id says the version that was found, so `x64/clang-msvc-19.1.7` is only ever 19.1.7. Every machine gives it the same options and no headers of its own; `intrin.h` needs those of Visual C++, so it is refused with a reason. Also understood: `x64/clang-19.1.7-msvc`, `x64/clang-19.1.7-win64`, `clang-cl 19.1.7`. It is related neither to `x64/clang` (Linux) nor to Visual C++.
- Ten probes in `probes/x64-clang-msvc-19.1.7/`, measured with LLVM 19.1.7. Sections `x64/clang-msvc`, `x64/clang-msvc-19.1.7` and `mw/rage9`.
- New flags for GCC and Clang: `-ffunction-sections`, `-fno-math-errno`, `-fno-trapping-math`, `-funsafe-math-optimizations`, `-fapprox-func`, `-fms-extensions`, `-fms-compatibility`, `-fno-jump-tables`, `-fmerge-all-constants`, `-mno-omit-leaf-frame-pointer`.
- New flags for Visual C++: `/std:c++14`, `/std:c++17` and `/utf-8`. A compiler that is too old for one says so, and the result names the flag that was ignored.
- Clang under the name of `gcc` (macOS) is no longer listed as GCC.
- `x64/clang` and `aarch64/clang` now make Linux code on Windows and macOS too. Without a target, Clang makes code for the system it runs on.

### Safety
- `__asm` blocks are refused with `-fms-extensions` and for Clang for Windows too.
- The word `import` is refused with C++20 or newer: `import "x.h";` told whether there is such a file.

### Projects
- **Drug Dealer Simulator** (`dds1`, PC Win64) has a page, and Visual C++ 2022 (cl 19.38, toolset 14.38) a section: `x64/msvc-19.38`. By mauselol, pull request 5. The checker farm has no compiler of that version yet.

### Comparing code
- **Constants in Windows objects were not compared.** With `x86/mingw-gcc`, `x * 1.5f` and `x * 2.5f` counted as the same code. Constants, tables, strings, exception tables, catch blocks, filters and `__finally` blocks of Windows objects are compared now. No published rule depended on it.
- **Constant tables with a name are compared for GCC, Clang, CodeWarrior and IDO.** Two functions that read a `static const` table with other numbers in it counted as the same code. They still do for Visual C++ and Borland C++, whose listings are read and not the object file; a null result says that such data was not compared. The first value of a variable is not part of the code that uses it.
- A function is found by its exact name first, so `f` is no longer taken for `_Z4halff`, and an exception filter is no longer taken for its function.
- A label in inline assembly no longer ends the function it stands in: what followed it was not compared.
- A listing read without a disassembler compares data under names in quotes too, and understands the listings of LLVM 21.
- An object file of an unknown kind is reported as not compared, and not as the same.

## [0.5.31] — 2026-12-28

Security fix for everyone who runs other people's probes with Clang: `odl verify`, `odl cross-check`, the Playground on your own server, and compiler workers. Update those. Rules and stored results stay as they are.

### Safety
- **Clang read files that inline assembly named.** It runs its built-in assembler over inline assembly even when it only writes a listing, so an `.include` or `.incbin` put together from two strings was carried out before the listing was checked, and the text of the file could show in the result. Clang now copies inline assembly as it is, and the check comes first.
- **`__asm` blocks are refused for Clang.** On Windows, Clang carries out the directives in them while it reads the source. The check looks at the source after Clang has replaced its macros. `__asm__("...")` works as before.

## [0.5.30] — 2026-12-27

Clearer results for rules that say an edit changes nothing. Changes web pages and tool replies; clients, compiler workers and stored results stay as they are.

### Cross-checks
- **"No effect here either"** — For a rule whose probe says that A and B compile to the same code (`expect.asm_same`), the outcome `no_difference` on another compiler means that the rule's statement is true there too, only with other instructions than the rule names. Pages showed it as "No difference", as if the rule had failed. It now has its own label, its own column on `/cross-checks` and its own filter (`outcome=no_effect` in the page address). When the edit does change the code there, the label is "Has an effect here" instead of "Differs in another way".
- `list_cross_checks` and the `cross_checks` of `get_claim` say `null_result` for each result. `list_cross_checks` can filter by it and adds `null_result_counts`. `outcome` and `counts` are unchanged.

## [0.5.29] — 2026-12-27

Rebuilds the `Ctrl+K` Quick-Jump command palette and adds hover/focus dropdown menus to the top navigation bar so tools previously buried in the footer are one hover away. Web UI changes only; CLI tools and compiler workers require no changes.

### Web UI
- **Rebuilt `Ctrl+K` Quick-Jump palette** — Widens the command palette to `680px` with a `>_` TUI prompt header, `Esc` hint, stacked two-line title + mono subtitle rows (fixing narrow vertical title wrapping caused by long `nowrap` route pills), compact colour-coded category badges (`TOOL`, `PROJECT`, `CLAIM`, `COMPILER`, `SDK`, `PASS`, `C2 PASS`, `ROADMAP`), and a keyboard navigation footer. Also adds `Multi-Compiler Matrix` to `/jump.json`.
- **Hover & focus top-nav dropdown menus** — Adds TUI-framed hover/focus dropdowns under `PROJECTS` (All Projects, Roadmaps, Sections, Rubric), `CATALOG` (All Claims, Impact sort, Sections, Submit New Claim), `PLAYGROUND` (A/B Playground, Compiler Matrix, Flag Bisector), `SYMBOLS` (Symbol Atlas, Struct Diff, Twin Matcher), `COMPILERS` (Live Farm, Multi-Compiler Pass Atlas, MSVC `c2.dll` Passes), and right-aligned `DOCS & API` (`start.md`, `skill.md`, REST/OpenAPI `/docs`, Atom feed, Export Bundle), keeping the single-row top nav uncluttered while clicking any top tab still navigates directly.

## [0.5.28] — 2026-12-27

Re-introduces tactile terminal character via a **TUI / OLED Hybrid** layout and upgrades the default **Glacier** colourway from gold/yellow verification accents to a cohesive **Cobalt & Frost** palette. Changes web templates and stylesheet only; CLI tools and compiler workers need no behaviour changes.

### Web UI
- **TUI / OLED Hybrid chrome** — Rebuilds the Home workspace panels (`> DECOMPILATION PROJECTS`, `> CLAIM WALL`, `> BROWSE BY STACK`) with `btop`-style border-embedded titles and counts, adds refined `1px` stepped folder tabs and uppercase monospace branding with restrained active phosphor glow, introduces a dashed `>_` command prompt bar and monospace project/compiler lists, and adds a `tmux`-style bottom statusline (`ODL v0.5.28` badge + keyboard hints). Subtle OLED scanline texture is scoped strictly to the header, footer, and outer page backdrop so Claim Wall squares, code blocks, and diffs stay razor-sharp.
- **Glacier default palette: Graphite, Arctic Cobalt & Frost** — Replaces the warm gold/yellow verified & Claim Wall colour on the default `glacier` theme with crisp **Arctic Cobalt** UI chrome (`#6aa4fc`), luminous **Frost** verified/coverage accents (`#7aece5`), and a multi-hue **Cobalt → Polar Blue → Cerulean → Frost** (`#182b52 → #244d8f → #3087bf → #72ece6`) Claim Wall gradient with a snow-white active tile cursor (`#f0f8ff`). **Steel & Brass** and **Obsidian & Copper** also inherit the TUI/OLED chrome cleanly.

## [0.5.27] — 2026-12-27

Calibrates the desktop page container width to `1620px` (midpoint between `1360px` and `1920px`) for comfortable wide-monitor framing while keeping all Claim Wall filter chips on a single row. Stylesheet change only.

## [0.5.26] — 2026-12-27

Wide-screen layout and chip alignment polish following `0.5.25`. Changes stylesheet only; clients and compiler workers need no behaviour changes.

### Web UI
- **Fluid wide-monitor width (`max-width: 1920px`)** — Expands the header, main workspace, and footer to match the Pi Hub's full-width canvas on wide desktops (with 4-column **Browse by stack** above `1560px`).
- **Balanced Decompilation Projects split (`~45% / 55%`)** — Widens the left project list from fixed `23.5rem` to proportional `minmax(24rem, 0.9fr) minmax(0, 1.1fr)` so long project names never truncate awkwardly while the dossier stays balanced.
- **Centered filter chips** — Fixes vertical alignment and spacing inside Claim Wall symptom chips (`.wchip`) and project platform filter buttons (`align-items: center` + `line-height: 1` instead of `baseline` inside a fixed height).

## [0.5.25] — 2026-12-27

UI polish following `0.5.24`. Changes web pages, styles and browser script only; clients and compiler workers need no behaviour changes.

### Web UI
- **Horizontal width-filling Claim Wall** — Squares now flow horizontally inside a responsive multi-column grid (with large compiler groups spanning full width) so small compilers sit as compact horizontal strips rather than skinny vertical sticks and big MSVC groups use the full desktop width cleanly.
- **Account menu closes on outside click or `Escape`** — Clicking anywhere outside the signed-in username dropdown or pressing `Escape` dismisses it immediately, with clean popover elevation.
- **Compilers nav badge** — The `Compilers` tab now displays the online compiler count (`37`) rather than the worker container count (`2`).

## [0.5.24] — 2026-12-27

A calmer, de-cluttered web UI redesign with three new original dark colour palettes and a GitHub-style contribution-graph Claim Wall. This changes web pages, stylesheets and browser scripts only; CLI tools and compiler workers need no behaviour changes.

### Web UI
- **Three new colour palettes (`Glacier` default → `Steel` → `Copper`)** replace the former Fallout `Blue / Amber / Green` terminal themes: **Graphite & Glacier** (neutral dark graphite, glacier teal accent, warm tungsten verification), **Steel & Brass** (cool gunmetal slate, steel blue accent, satin brass), and **Obsidian & Copper** (warm charcoal, burnished copper accent, oxidized verdigris). Legacy `odl_theme` cookies fall back cleanly to `glacier`.
- **Calmer precision-instrument layout** — Removes the CRT scanline overlay, phosphor glow shadows, `//` prefixes, thick 4px left-stripe alert bars, and solid-accent row inversions in favour of flat hairline surfaces (`6px`/`4px` radii), focal accent top hairlines strictly on hero workspaces, and Pi Hub-style flat underline navigation with a native `<details>` account menu.
- **Contribution-graph Claim Wall** — Rebuilds the home Claim Wall as a borderless recessed canvas with 7-row vertical column flow (10-row for mega-groups), crisp `10×10px` rounded squares, a `Less … More` scale, and 4-step intensity shading powered strictly by ODL's own verification & field-proof depth (pending → compiler-verified → cross-checked / 2+ checks → confirmed / field-tried / 3+ compilers → real-world `MATCH` / 5+ compilers).
- **De-busied Home, Catalog & Claim Detail** — Adds clickable middleware chips and project quick-links to the split-pane Project Dossier, consolidates the bottom directory into one compact tabbed **Browse by stack** card (`Compilers` / `Middleware`), replaces Catalog's 61-chip wall with compact Section/ISA dropdowns and single status-dot verification indicators, promotes the claim headline to `<h1>` on Claim Detail with inline code formatting in `Fix:`, and streamlines the footer while keeping strict CSP (zero inline styles or scripts).

## [0.5.23] — 2026-12-27

Rules for older and 32-bit versions of Visual C++ name more functions of their own compiler. This changes pages and answers of the server only; clients and compiler workers need no update.

### Compiler steps
- **Rules for older and 32-bit versions of Visual C++ now also name the functions that do the same job there under another name.** 0.5.22 left out a listed function that does not exist in the rule's compiler. For 17 of the 50 listed functions something takes its place in some or all x86 versions: the same function under another name, a larger function that includes it, or another way to do the job. Rule pages, the playground, the API and the MCP tools name it with its own address and say which of these it is. Found by comparing code, callers and callees, not by similar names. Where nothing takes a function's place, nothing is shown.
- `/c2-passes` and `/passes` list these functions with the versions they belong to.
- `MTDependencyGraph::Schedule` is no longer listed under instruction scheduling. It decides which very large functions the compiler's threads may start early, and has no part in the order of instructions.
- API: a function of an MSVC step has the new field `relation`, empty for a listed function. The steps in the index have the new list `stand_ins`; in MCP it is `in_other_versions`.

## [0.5.22] — 2026-12-27

Rules for Visual C++ no longer name functions of another version of the compiler. This changes pages and answers of the server only; clients and compiler workers need no update.

### Compiler steps
- **A Visual C++ rule now shows only functions that exist in its own compiler.** The functions listed for each compiler step came from the 2012 x64 back end and were shown for every version. That was wrong for about a third of the linked rules, among them nearly all for 2005 and 2008. Rule pages, the playground, the API and the MCP tools now give the names, addresses and object files of the rule's compiler, and say which one that is.
- `/c2-passes` and `/passes` keep the 2012 x64 list and say which versions have each function and object file. Read so far: 2005 and 2008 SP1 (x86), and 2012, 2015, 2017 and 2019 (x86 and x64), all from Microsoft's public symbol files. For Visual C++ 6.0 and 2003 there is no such file, so rules for them show no function names.
- The descriptions of the steps no longer name functions. Two of them now say from which version a feature is there: merging of adjacent stores and auto-vectorization, both in 2012 and later (tested: not in 2005 or 2008; 2010 was not tested).
- API: a matched MSVC step has the new fields `functions_from`, `functions_known` and `functions_note`. `href` is empty for a function that has no page. For one rule, `target` is the build of its own compiler (empty for a rule about another compiler family), and the new field `compiler` names it.
- `python -m odl.c2_functions FOLDER` rebuilds the list from `c2.dll` and `c2.pdb` files.

### Rules
- Three rule files in `probes/` have the corrected text of the live rules, for anyone who starts a new library from this repository: `movaps` against `movups` (L0027: Visual C++ 2012 and 2015 only), copying a struct of floats (L0048: the user-written `operator=` makes the difference), and `a + b` against `b + a` (L0258: operands read from memory make no difference either).

## [0.5.21] — 2026-12-26

**For anyone who runs a server that others can reach.** On 26 December the public site stopped answering for about half an hour and did not recover by itself. A server could be stopped by asking for many pages at once: each request got its own thread and its own open database, without a limit, until the process could not open any more files. Clients and compiler workers need no update.

### Server
- **At most 2 function pages (`/fn/...`) and 4 other pages are built at the same time.** A few more wait for some seconds; the rest get a 503 with `Retry-After`. Health checks, sign-in and the calls that wait for a compiler are not held up by this.
- At most 96 requests are answered at once, all kinds together. One more gets a short 503 instead of a thread.
- A client that sends or reads nothing for 60 seconds is dropped. More connections may wait to be accepted (128 instead of 5).
- **Function pages and `brief` take about half the time.** The rules they list depend on the compiler only, so the list is kept for up to a minute, and only while no rule, check, tag or record has changed.
- `robots.txt` asks crawlers to stay off function pages, of which there is one for every address, and to wait 5 seconds between pages.

## [0.5.20] — 2026-12-25

**This version closes a hole in the check of probe sources; please upgrade** (see Security). Visual C++ 6.0 joins as a compiler, in three editions. A flag that a compiler ignores no longer counts as tested. **Upgrade the server, the relay and the checker workers together:** an older server or relay shows "not measured" as a failed check, and an older worker does not notice ignored flags.

Borland C++ 5.02 can be used on your own machine. **No farm runs it, so rules for it are only checked on somebody's own PC.**

### Security
- **A probe's source could name a file on the machine that compiles it.** The check that allows only a short list of headers could be got around, in 0.5.19 and earlier, on every compiler. Parts of a text file that the compiler was allowed to read could then show up in the result. This concerns the machine of anyone who runs `odl checker`, `odl cross-check`, `odl probe verify` or a compiler worker on rules or Playground requests from other people. The workers in ODL's compose file run in a container without network, keys or the library's database.
- The check no longer tries to tell where a comment or a string starts, because the compilers do not agree on that. A `#` counts as the start of a directive whenever only blanks stand between it and the last line end or end of a comment. Refused as well: control characters, the trigraphs for `#` and the backslash, `__pragma` and `_Pragma` (write `#pragma`), `__has_include`, line markers (`# 1 "file"`, also with a macro), pragmas outside a list, and `##` where the source has the parts of one of these words. Every rule of the library passes as it is.
- Where a compiler's output goes through an assembler, that output is searched for directives that read a file, repeat text or define a macro, and exactly the text that was searched is assembled.
- **A slow pattern in `expect` is stopped after 10 seconds everywhere.** Until now this worked on Linux and Mac only, and not in `odl cross-check`, which uses threads.
- **A rule that takes too long to compile no longer holds up the rules behind it** in `odl checker`. It is "not measured". A problem of the machine, such as a full disk, is reported and says nothing about the rule.
- GCC and Clang may use 2 GB of memory at most (Linux and Mac).

### Compilers
- **Visual C++ 6.0** can check rules, in cross-checks, in the Playground, and with `odl prove`. Three editions are offered: the first release (`x86/msvc-6.0-rtm`), SP5 (`x86/msvc-6.0-sp5`) and SP5 with the Processor Pack (`x86/msvc-6.0-sp5pp`), which has another code generator.
- Plain `x86/msvc-6.0` and `x86/vc6` mean SP5. SP3 made the same code as the first release for all 983 rules for 32-bit Visual C++ in the library, and SP4 and SP6 the same as SP5, so each of the two stands for the others when they are not installed.
- **Each edition keeps its own results.** `cl` prints one version for several editions, so `odl` reads the build of the code generator (`C2`) and refuses a result under the wrong edition. An entry of `toolchains.json` that gives an edition the name of another is left out, with a message. `x86/vc6pp5` now means SP5 with the Processor Pack. Results stored as `x86/msvc-12.00` stay readable as "Visual C++ 6.0, edition not known".
- A question about plain Visual C++ 6.0 goes by the result on SP5 where there is one.
- Discovery finds `CL.EXE` in capitals on Linux, the `VC98` folder, and folders such as `vc6sp5` and `vc6sp5pp`.
- Of the 983 rules, 312 hold on the first release, 312 on SP5 and 358 on SP5 with the Processor Pack.
- New flags are accepted for MSVC: `/Ow`, `/Gd`, `/Ge`, `/Gf`, `/Gh`, `/Gz`, `/GZ`, `/Gs<n>`, `/Zp<n>` and `/QIfdiv`.

### Checker
- **A flag the compiler ignores is reported.** `cl` only warns about a flag it does not know, and compiles without it. The probe then passed or failed as if the flag had been tested. Now the result is "not measured" and names the flag, in checks, cross-checks, `odl probe verify`, the Playground, `odl fingerprint` and `odl bisect`; `odl prove` refuses such a rule. Flags that change nothing when they are ignored are let through: `/GS-`, `/Zc:threadSafeInit-` (Visual C++ 6.0 refuses that one), `/fp:precise`, `/arch:IA32` on x86, `/arch:SSE2` on x64, and those that are only about messages.
- Visual C++ 2003 reads `/GS-` as `/GS` and adds buffer checks. A probe whose code gets such a check is "not measured" there.
- No rule of the library changes its result on its own compiler. Cross-checks that change to "not measured": 29 of 983 on Visual C++ 2003 (mostly `/fp:fast`), one on 2005 and later (`/Op`), and on x64 24 on 2005 and 2008, 50 on 2012, 43 on 2015 and 43 on 2017 (mostly `/Ob3`, which came with 2019).
- **A cross-check whose source needs something the compiler does not have** (`long long`, a `__declspec` word, `__m128`) is "not measured", like a missing header. It used to be a compile error of the rule. The same goes for flags that the compiler refuses, and for a compiler that stops without a message.
- The last line of `odl checker` and `odl checker-relay` counts the checks that were not measured.
- **Old listings are read with today's names.** `__real@4@3fff8000000000000000` becomes `__real@3f800000`, `_?s@?1??f@@` becomes `?s@?1??f@@`, `fs:__except_list` becomes `fs:0`, `OFFSET FLAT:` becomes `OFFSET` in 32-bit code, and the numbers of `$L12` labels do not make a difference. On Visual C++ 2003 five more rules hold because of this.
- The compiler's temporary files go into the folder of the job, which is deleted.

### Web pages
- Rules, the catalog, the wall and the list of recent checks show "not measured" apart from "failed". Such a check certifies nothing, and the rule leaves the queue.
- The Playground has a starter example for each of the three editions and a matrix that compares them. The flag search offers only flags that Visual C++ 6.0 knows.
- decomp.me's names for Visual C++ 6.0 (`msvc6.0` to `msvc6.6`, `msvc6.5pp`) lead to the matching edition.
- The library has a section for Visual C++ 6.0.
- The Jedi Outcast page named the compiler "SP5"; it is SP5 with the Processor Pack.

### Borland C++ 5.02 (`x86/borland-5.02`)
- **`odl prove --local`, `odl probe verify` and `odl bisect --offline` can use `bcc32`.** Set `BORLAND_ROOT` to the folder that holds `BIN` and `INCLUDE`, put that folder at `toolchains/borland-5.02`, or name it in `toolchains.json` with the driver `borland`. ODL does not come with the compiler and does not download it.
- `x86/bcc32` and `x86/borland` mean the same compiler, and so does `x86/borland-5.2`: the compiler calls itself 5.2.
- ODL reads the listing that `bcc32 -S` writes. It was compared with the object file for 165 functions under 18 sets of flags: the same instructions, jump targets, tables and constants each time. Two things are not in the listing: which of two encodings an instruction has, and, with `-O1` and `-Od`, how many bytes of padding come before the constants of a function.
- "Same code" also compares what a function uses and nobody else sees: its constants, jump tables, strings, static variables and exception tables. Names that the compiler makes up do not count.
- Flags are checked against a list, as for the other compilers. Flags that name a file or a folder, define a macro or start another program are refused, and so are pragmas that set flags.
- It has its own ISA pack, `x86-borland`, a section, a starter template on the page for a new rule, and a flag set for `odl bisect`.

### Compilers that stay with their owner
- **The licence of Borland C++ lets one person use a copy, so ODL does not share it.** The Playground refuses it, on the server too, and says what to do instead. A compiler worker does not offer it, the relay ignores it if an older worker does, and the server does not list it as part of a farm.
- `pending_checks` leaves out rules for such a compiler unless you ask for that compiler, and `odl checker` runs them only with `--toolchain`.
- `"private": true` in `toolchains.json` keeps any other compiler to yourself in the same way.
- If your licence does allow sharing, name the compiler in `ODL_SHARED_COMPILERS` on the server, the relay and the worker.

### Known limits
- Results of cross-checks that were stored before stay as they are, also where the new version would say "not measured".
- Six of the 983 rules (seven with the Processor Pack) name label numbers (`$LN5@f`), which Visual C++ 6.0 writes in another way. They do not hold there for that reason alone.
- Editions SP1 and SP2, and SP6 with the Processor Pack, were not tried.
- Of Borland C++, only version 5.02 was tested.
- `odl cross-check` cannot run rules of another compiler on Borland C++, because the flags have other names.

## [0.5.19] — 2026-12-25

Mirrors drop the rules that the library has dropped. **Both sides need this version:** the library that is copied has to send the new list, and the mirror has to read it. With an older one on either side everything works as in 0.5.18.

### Mirrors (`odl sync`)
- **The export lists the rules that were retired or folded.** `/export/bundle.json` has a new list, `withdrawn`: the number of each such rule, the rule it was folded onto (if any), the reason, and a fingerprint of each text it had. The rules themselves are still left out.
- **A mirror retires or folds them as well,** and records the reason. Until now they stayed active there for good, also when the library had found them wrong. On one real mirror that was the case for 47 rules; the next sync settles all of them. What was recorded on such a rule stays with it, and the page of the rule can still be read. An open challenge to a rule that is retired in this way is closed as upheld, and is open again if the rule comes back.
- A row is taken for the withdrawn rule only if it says something that rule once said, under the rule's number. **A rule that was edited on the mirror stays active,** and so does one that would take another rule with it: one that the library folded onto a rule the mirror's owner has put away, or one to which a fold on the mirror leads, from a rule that is still active in the library or was made or changed on the mirror. If that becomes so only after it was retired, it comes back. The result lists all of these (`withdrawn_upstream_kept`).
- Copies that an earlier sync had set aside under a local id go with their rule.
- If a later export has such a rule as an active one after all, the mirror makes it active again (`active_upstream_again`). What was retired or folded on the mirror itself is never touched.
- The result has a count, `claims_withdrawn`, and the list `withdrawn_upstream`. `claims_not_in_export` now holds only rules for which the export gives no such reason, or which stayed; rules folded on the mirror are no longer in it.
- An export that holds no active rule, only withdrawn ones, is followed only if it names the library that the mirror follows.
- A mirror passes the list on as it got it. A rule that only its owner has put away is not on it.

### Known limits
- A mirror that 0.5.17 or older made from a copy of the library's own database file takes the library's edits for its own, so rules that were edited there before stay active; the result lists them. Where this version makes a mirror from such a copy, what was edited in it before its first sync counts as the library's own edit, and such a rule can be retired or folded; the result names it. A rule that was already retired in the copy stays retired on the mirror, also if the library posts it again.
- A mirror of a mirror keeps a rule that it copied in words the first mirror's owner had given it, and lists it.
- Roadmaps that the upstream archives stay on a mirror, and `--import` does not follow retired or folded rules.

## [0.5.18] — 2026-12-25

`odl sync` follows a rule however much of it was rewritten. **Both sides need this version:** the library that is copied has to send the new field, and the mirror has to read it. With an older one on either side everything works as in 0.5.17.

### Mirrors (`odl sync`)
- **The export says what each rule said before.** `/export/bundle.json` has a new field per rule, `earlier`: a fingerprint of the title and body of each earlier revision. A mirror whose row says exactly what the rule under that number once said knows that its row is an older copy, and brings it up to date in place.
- Until now a rule rewritten in title and body at once could not be told from another rule that had taken its number. The old text stayed on the mirror as an active rule under a local id, beside the new one. After the corrections of 25 December that was the case for 116 rules on one real mirror; the same sync now leaves none.
- **Copies that an earlier version set aside are folded onto their rule** at the next sync, and the result lists them (`older_copies_folded`). This is done only if the text of the copy belongs to exactly one rule, sync or seeding wrote the row, and nobody has edited it on the mirror. A folded copy can still be read under its local id, with what points at it.
- A mirror made by odl 0.5.12 or older keeps the rules that were reworded since when it is converted; they used to be set aside.
- Two rules that swapped their texts upstream keep their numbers on a mirror, with what points at them.
- A rule that was changed on the mirror itself, be it only its fix, is still not written over in such a case: it is set aside, and the upstream's text is copied in.
- A mirror passes the earlier texts on, so a mirror of a mirror follows too.

### Known limits
- A rule that the upstream retires or folds still stays active on a mirror; the result lists it (`claims_not_in_export`).
- A mirror that 0.5.17 or older made from a copy of the library's own database file cannot tell the library's edits from those made on the mirror. Rules rewritten in title and body at once are still set aside there; a copy converted by this version follows them. What was edited in such a copy before its first sync counts as the library's own edit: the sync names the rule if it changes it, and the edit stays in the rule's revisions.
- `--import` still copies a rule that was rewritten in title and body at once as a new claim, and lists it.

## [0.5.17] — 2026-12-25

Tests that prove what a rule says. **Upgrade the server and its checker workers together:** a worker of 0.5.16 passes a rule without looking at its length conditions.

### Checker
- **Length conditions are evaluated.** `a_insns_lt_b`, `a_insns_gt_b`, `b_insns_lt_a` and the new `b_insns_gt_a` were written by `odl prove` and by hand, but only cross-checks looked at them. 443 public rules have one; the 438 that could be run here hold.
- **`expect` is checked in full** when a probe is validated and when a rule is posted or amended: an unknown condition, a value of the wrong type (`"a_contains": "^mov"` was searched for letter by letter), and a pattern that is not valid are refused with the reason. A misspelled condition used to pass without a word.
- **A passed check records whether the test tells A from B:** it is run once more with the sides swapped. A test that passes both ways, such as "A has a `test`" when B has one too, only shows that A and B differ.
- A rule that cannot be evaluated is reported as failed. Before, one such rule could stop `odl checker` and the relay from reaching the rules behind it.
- The conditions of one probe have 10 seconds on Linux and macOS, so a pattern such as `(a+)+$` cannot hold a worker.

### Store & API
- **Half of a surrogate pair (`"\ud800"` in JSON) is refused in every field of a request,** with the name of the field. Inside a probe it was stored, and from then on the server could not send any reply that listed the rule: not the queue of the checkers, not the export that mirrors read. A reply no longer fails on such a character either.
- A rule whose two sides have the same source and flags, whose source is too long, or whose `expect.summary` holds a listing or raw bytes is refused when it is posted. It used to be stored and then fail its check.

### CLI
- **`odl prove --expect`** takes the conditions of the test, as a JSON object or a file: `--expect '{"a_contains": ["^cmov"], "b_contains": ["^j[a-z]+ "]}'`. They are checked against the compiled code before anything is written, and refused when they also hold with A and B swapped. With `--remote`, conditions on the whole listing (`a_file_contains`) and listings that arrive cut are refused, with `--local` named.
- `odl prove` says so when the test it wrote only shows that A and B differ. Such a test passes for any difference, also when the title is wrong about it.

### Web pages
- **The patterns of the "new rule" form are used.** The form saved them under names that no checker read, so they never counted. This holds for the Playground's "promote" button too.
- Three starter templates of that form are corrected: MSVC 2005 (its two sides compiled to the same code), MSVC 2008 SP1 (looked for the same instruction on both sides) and GameCube 1.2.5n (looked for `rlwinm` where the listing has `srwi`).
- The banner of a passed check says when the test does not check how A and B differ.

### Rules
- 263 rules of the public library had a test that only showed that A and B differ. All were read against the compiler's output. 204 titles are true; 59 claimed more than was measured or were wrong in part, mostly by leaving out when the effect goes away. The rules of this project (239) have tests for what they say now, and corrected texts where needed; seven of them are shipped with `odl`.
- Three more shipped rules had a test that also passed with the sides swapped, and a title that was wrong in part: an explicit null check around `delete` (x64), chained float assignment (x86), and a volatile load in a loop (Xbox 360). The library's own tests now fail for such a rule.
- `/fp:fast` on MSVC 2012 x64: the title named `x / 4.0f`, which is a multiply under `/fp:precise` too, and reassociation in general, which was not measured. The rule now says what `/fp:fast` does to a division by a constant such as `3.0f`.
- The two rules on `(x * 2.0f) * 3.0f` say that the parentheses matter: without them, MSVC 2003, 2005 and 2008 fold the two constants.
- Two shipped rules are removed. Both were retired on the public site after a challenge: `-mregparm=3` on x86 GCC, and `-O2` against `-O1` on IDO 7.1.

## [0.5.16] — 2026-12-25

Visual Studio 2017 joins as a compiler of its own and 2019 is supported throughout (pull request #3 by fo4sf), and corrections from an audit of the x86 rules by kylechoidev (issue #4) and from the challenges filed with it.

### MSVC 2017 (19.16) and 2019 (19.29), by fo4sf
- **50 new rules for x64:** 25 for cl 19.16 and 25 for cl 19.29, each with its A/B test, all checked on the real compilers.
- `x64/msvc-19.16` has a section of its own. Names such as `vs2017`, `vc15` and `15.9` are read as 19.16.
- **Compiler discovery finds modern Visual Studio folders** (`VC/Tools/MSVC/<version>/bin/Host.../cl.exe`, all editions of 2017, 2019 and 2022), the folder of a developer prompt, and folders named in `MSVC_*_ROOT`. The headers of the Windows 10 SDK come from `WINSDK_ROOT`, an SDK beside the compiler, `WindowsSdkDir`, or the installed SDK, in this order. Where two compilers share a name such as `msvc-2019`, the newest one is taken; an exact id always wins.
- **Diff analyser, x64:** AVX, VEX and FMA code against SSE (`/arch:AVX2`), `minss`/`maxss` against a compare and branch, direct, register and memory calls told apart, and `sub 1` against `dec`. The Python and the browser version agree.
- A constant such as `-2147483648` no longer counts as an exception-handling state (`, -2` was looked for without a word end).
- Playground presets, a fingerprint suite, flag bisection and starter templates for both compilers.
- `win64` targets of decomp.me are no longer sent to MIPS GCC (`"n64"` is part of `"win64"`), and their compiler names are read whole.

### Checker
- **The sign of a one-byte constant is no difference.** MSVC prints `cmp byte ptr [x], -1` for one source and `cmp byte ptr [x], 255` for another; the byte is the same. Such a pair passed as "A and B differ". `asm_same`, `asm_differs`, `odl prove`, and cross-checks now see the same code. Of the 1,799 rules that could be run, one changes its verdict (L1594, retired since).
- `asm_differs` also fails when the listings differ only in label numbers or names of locals, as cross-checks already had it.
- `odl prove` refuses such a pair and names `--no-effect`. Before, it wrote a probe that claims a difference.
- `/QIfist` is an accepted MSVC flag.

### Store & API
- **`resolve_challenge` takes `amended`:** the challenge was right and the claim has been corrected since. The claim stays and is no longer disputed. It needs an amendment made after the challenge. Until now a right challenge could only retire the claim or be dismissed.
- **`amend_claim` takes `sections`**, so an author or admin can correct wrong tags. Every section must exist. `odl sync` does not carry such a change to a mirror that already holds the claim.

### Web pages
- A closed challenge shows its resolution. Before, the page gave the challenge alone.

### Rules & profiles
- `/fp:fast` does not fold `(x * 2.0f) * 3.0f` into one multiply on MSVC 2005 SP1, 2008 SP1, or 2012, as two packaged rules said. Their texts now give what differs (the width of the constant and a rounding store), and their tests check it; the old tests looked for the same instruction on both sides.
- The rule on `/arch:IA32` and `/arch:SSE2` names MSVC 2012: older compilers keep x87 code in many functions with `/arch:SSE2`.
- The six MinGW rules are no longer tagged `x86/msvc`.
- Neverwinter Nights 2: `/GS` is on by default, with the flag sets of the float code, Miles, Granny, Bink and the voice codec; Granny and the codec are built with Visual C++ 6. Neverwinter Nights 1: `/GS-` removed, which Visual C++ 6 does not have.

## [0.5.15] — 2026-12-25

Rules measured on more than one compiler, records that can be taken back, probes for "this changes nothing", and symbol names of Cyberpunk 2077.

### Symbol names: Cyberpunk 2077 and a real MSVC name decoder

Cyberpunk 2077 (2.51, MSVC 2019 x64) joins the symbol atlas, and MSVC names are now parsed properly.

#### Symbol facts
- **`import-facts --format names-csv`** builds a facts database from a clone of `cp2077-symbols`: 268,973 functions, 137,296 globals, 8,576 types and a source file for 31,945 addresses (825 files). The source files are that project's own reconstruction from the image layout, not debug information, so only what can be a file is kept as a unit: its 964 `_unassigned` namespace groups and the three "files" of more than 2,000 names (`vehicle/BaseObject.cpp`, `ISerializable.cpp`, `red/FixedSizeFunction.cpp`) are not; the names in them stay, without a unit (`max_unit_names`, `unassigned_units` change this). A name that shares its address with others (folded code) keeps the file only if the file is named after its class. Of the class layouts it keeps only the sizes and field offsets the project grades `exact`. The generated definitions, the vendor folders and the string lists are left out. The clone is only read; nothing in it is run. Credit: cp2077-symbols contributors (MIT), https://codeberg.org/bartmoss/cp2077-symbols
- **`odl/msvcname.py`** decodes MSVC-mangled names in pure Python. It parses the whole symbol (templates, back-references, local scopes, operators, tables, thunks, initializers) and gives `None` when it meets something it does not know. On the 497,707 names of that project that `dbghelp.dll` can read, it prints the same name for 99.97%.
- The PDB, linker-map, F4, c2 and portboard importers and the twin matcher use it, with the old rules as a fallback. Names from newly built databases keep their template arguments (`Box<int>::get`, not `Box::get`).
- **`names-csv` takes prepared CSVs from other projects:** optional `class`, `kind`, `size`, `tier`, `toolchain` and `source` columns per name, and a `<csv name>.meta.json` beside the file for the licence, credit and notes. Without `--toolchain` the profile's own is used.
- **`names-csv` never guesses where names come from**, whatever the profile. Source, licence and credit are read from the clone itself (its address, the game version in its layouts, and a `LICENSE` that is the MIT text and nothing more), or must be stated in the side file or with `--source`, `--licence` and `--credit`; otherwise the import stops and says which one is missing. The full text of the licence is stored in the database as `licence_text`. A CSV given alone is taken alone: nothing is read from a checkout it happens to lie in.
- **`names-csv` refuses what it would otherwise publish or lose without a word:** an unknown or repeated column (one whose name starts with `x_` is ignored), an unknown key in the side file, a `source_repo` that holds a user name or token or is not a plain address, a drive path or home folder in any of the texts, a layout type of an unknown kind, and an `--out` that is one of the input files or a file inside the clone. The database that was there stays. Rows with a bad cell and duplicate rows are left out and counted.

#### Twins and address lookups
- **Twins:** a symbol has the same key whether a database stores it mangled or decoded (checked on 556,769 names). Members of an unnamed namespace are named by the scope around it: 2,502 get a key for the first time and 1,577 a corrected one.
- **Twins:** a class's own `operator new` / `operator delete` (and the array forms) keep their class in the twin key, and `operator<<`, `operator->` and the other operators are read whole, also inside template arguments; before, unrelated classes shared the keys `new`, `delete` and `operator<`. 1,324 operators of a class in the seven local databases have a key for the first time, and 177 have a corrected one.
- **Twins:** names with function types in their template arguments get the key of the method instead of the class alone (`red::Map<...>::Remove` was `red::map`), and keys that had taken a template argument for a scope are corrected; with similar cases 1,864 keys.
- **Twins:** some names no longer have a key, because they mean nothing in another program or cannot be compared safely: dynamic initializers and atexit destructors (35,726 in the seven local databases), deleting destructors (21,013), stored names that an older importer damaged (12,613), names that involve a type local to a function (576), compiler labels such as `$E12` (434), lambdas and unnamed types (137), conversion operators and free operators other than new and delete (55), and other compiler-made or unreadable names (257).
- **Twins:** a lambda, a local class or an unnamed type has no key, in full declarations (`void __cdecl <lambda_1>::operator()(int)`), in GCC/Clang text (`go()::{lambda()#1}::operator()() const`, older GCC's `__lambda0`) and as IDA writes it (`_lambda_1_`). Names cut off inside their parameter list, declarations of functions that return a function or member pointer, declarations that begin with `decltype(...)` or an attribute, what GCC makes for a name (`vtable for Crow`, `guard variable for x`), and raw `_Z` names whose template arguments cannot be skipped safely (vector types among them) have none either.
- **Twins:** against v0.5.13 78,256 of 701,176 keys change on the seven local databases, 56,739 of them initializers, atexit destructors and deleting destructors. Twin pairs go from 2,095 to 2,016: 10 gained and 89 lost, 77 of the lost ones involving a damaged stored name.
- **Decoder:** symbols and decoded text are limited to 16,384 characters and the total work per symbol is bounded; repeated constructor and destructor codes in an Itanium name no longer grow. A twin query may have at most 8,192 characters; a longer one is refused.
- **Address lookups** without `project` say when other projects match too (`other_projects`, `note`), whether the address starts a function there or lies inside one. `brief`, `brief_many` (`note` only), the `/facts` page and the `/fn` page show it as well. The function chosen as the answer is unchanged.
- **Address lookups** and `brief` give the number of names at a folded address (`names_at_address`) and up to ten of the others (`other_names`). For an address inside a function, `brief` names that function (`inside`) and the `/fn` page links to it. Long names in these notes are cut.
- The size of a type is escaped on the `/facts` page like its other fields.
- An address that is data and not a function (a class's vftable, say) is named: `facts_function` and `brief` still answer 404 for it, but say which global it is.

#### Profiles
- **Cyberpunk 2077** (`cyberpunk2077`), with sections for REDengine 4 and the larger libraries linked into the game. The game's compiler flags are not established, so the profile lists none.
- **Skyrim Special Edition** (`skyrim-se`, 1.7.104), for `Mudcrab-Team/skyrim_decomp`. That project reproduces its matches with cl 19.16.27054 and, for some units, 19.00.23918; it infers the game's compiler and does not claim the flags, so the profile lists none.

### Cross-checks

Cross-checks: how a rule behaves on compilers other than its own.

#### Server
- **New append-only table `cross_checks`.** One row says how a claim's probe behaved on another compiler: `holds` (every expectation passes), `differs_otherwise` (the code still differs, but not as the probe expects), `no_difference`, or `compile_error`. It also keeps the claim revision, the compiler version, instruction and check counts, and who posted it. The newest row per claim and compiler is shown and the older ones are kept. A result from an older revision of the claim is marked `stale`. An existing database gets the table when it is opened.
- A cross-check never changes a claim's status, confidence, or confirmation counts, and is left out of the Atom feeds.
- **`post_cross_check`** (HTTP API) takes a checker key or an admin, like `post_check`. It refuses the claim's own compiler, also under another name, and a result older than the one shown.
- **One compiler has one stored name.** `x64/msvc-2019`, `x64/msvc-14.29`, `x64/vs2019`, and `x64/msvc-19.29.30159` are all recorded as `x64/msvc-19.29`, and the other names that `odl toolchains` gives a compiler (`arm64/gcc`, `ppc/mwcc`) and usual spellings such as `n64/ido-5.3`, `gc/mwcc-2.4.7`, and `wii/mwcc-1.7` as its id. A question under any of these names finds the results, and so does free text such as `VC++ 2019 x64` or `mwcc wii`. `gcc-12` and `gcc-13` are kept apart.
- **For Visual C++ and the Xbox 360 compiler the reported `compiler_version` decides the name.** A result posted as `x64/msvc-2022` from cl 19.44 is stored as `x64/msvc-19.44`, and one posted as `ppc/msvc-x360` from 14.00.2110 as `ppc/msvc-x360-14.00`. Visual C++ 2003, 2005, 2008, and 2010 are split into SP1 and the original release by the build number. A name that contradicts the version is refused with the name to use. A name that covers several versions (`x64/msvc-2022`) is refused when the version is not one that cl prints.
- **`list_cross_checks`** (HTTP API and MCP) lists results for a claim or for a compiler, with an outcome filter and paging. `get_claim` has a short `cross_checks` list.
- **`find_fix`, `search_library`, and `brief`** also return rules of other compilers that hold on the asked one, in a separate field: `cross_checked` (`cross_checked_claims` in `brief`). Each names the compiler it was written for, the compiler it was run on, and the date. The existing results, their order, and their fields are the same as before, and the field is absent when there is nothing to put in it.
- The claim page has an "Other compilers" block. A toolchain's catalog page says how many rules of other toolchains hold there and links to the new `/cross-checks` page.

#### CLI
- **`odl cross-check --from <toolchain> --to <toolchain>`** runs the probes of one compiler on another local compiler. Claims come from `--url` or from an export file (`--claims`). Results are printed, written to `--out`, and posted only with `--submit`. Rules already recorded at their current revision are skipped unless `--force`, so a stopped run can be started again.
- `--from-file` posts results measured earlier. Every row is checked before the first one is posted, except for what only the server knows (the claim and its revision). The format (`odl.cross_checks.v1`) is described at the top of `odl/crosscheck.py`.
- The runner also checks the `a_insns_lt_b`, `b_insns_lt_a`, and `a_insns_gt_b` expectations, which `odl probe verify` and the machine checks do not evaluate. It does not count two listings that differ only in label numbers as different code, but a branch to another place or other padding is a difference. It uses the rule of `asm_same`: a changed switch table, catch block, catch type or exception filter is a difference too. A pair that looks the same but cannot be compared in full gets no result, with the reason.
- `odl diff --query` prints the cross-checked rules under the normal results.

#### Known limits
- Cross-checks are not part of `/export/bundle.json`, so `odl sync` mirrors do not get them. A mirror counts the revisions of a claim itself, so a results file posted to a mirror needs `probe_sha256` (files that `odl cross-check` writes have it): a `revision` alone may name another probe there.
- `brief_many` does not list cross-checked rules.
- An id without a version, such as `x64/gcc`, keeps one shown result per rule whatever version was run, so put the version in the id (`x64/gcc-13`) when you post results of more than one version.
- Builds of one Visual C++ version (19.29.30133 and 19.29.30159) share an entry; `compiler_version` says which build was run.
- Service packs of Visual C++ 6.0 are told apart only when the id names them, because 5 and 6 report the same version.
- For compilers other than Visual C++ and the Xbox 360 one, the reported version is not compared with the id, and ids of different precision (`x64/gcc-12` and `x64/gcc-12.3.0`) are separate entries, so use one of them throughout.

#### Tests
- `tests/test_cross_checks.py`: invented claims, a stand-in compiler, and a server on 127.0.0.1.

### Withdrawing a record

A member can take back a result or match record posted by mistake.

#### Store & API
- **`withdraw_applied`** (by claim `id` and `target`, or by `record_id`) and **`withdraw_match`** (by `record_id`) withdraw a record. The member who posted it may do this, and an admin may do it for anyone. A second withdrawal is refused, and so is a `record_id` given with a claim `id` or `target` that does not fit it. Each one writes an event and an audit line, and takes an optional short `reason`.
- A withdrawn record stays in the database but no longer counts: result counts and ranking, `brief`, search, the Atom feeds, and `distill-board` skip it.
- Posting `applied` again for the same claim and target brings the result back; the feeds list the new post, and the withdrawn one stays hidden. A withdrawn match record is final; post a new one instead.
- When the last live match record of a roadmap target is withdrawn, the target returns to the state it had before the record marked it. A target that a sync or the roadmap itself marked as matched stays matched. So does one marked by a record from before this release, because the earlier state was not stored; the reply lists it under `roadmaps_left_matched`.
- **`my_records`** (API and MCP, needs a key) lists the caller's own applied and match records, with withdrawn ones marked. `applied` now returns its `record_id`.
- `get_roadmap` marks a target with `from_record` when only a match record marked it as matched, not a sync or the roadmap itself.
- A `limit` or `min_projects` that is not a number now gets a 400 answer. Before, the API dropped the connection.
- The Atom feeds leave out control characters that XML does not allow, so one in a member's text no longer breaks the feed.
- Text with half of a surrogate pair (`"\ud800"` in JSON) in a checked text field (a reason, note, title, technique, probe source and so on) now gets a 400 answer that names the field. Before, it was a 500.
- `sync_roadmap` without a `roadmap_id` answers with the active roadmaps and their counts, no longer with every target of each. With a `roadmap_id` the answer still has that roadmap's targets.
- The two withdraw tools are write tools, so they are in the HTTP API (and named in its OpenAPI text) but not in the read-only MCP server.

#### Database
- `applied_records` and `match_records` gain `withdrawn_at`, `withdrawn_by`, and `withdraw_reason`; `roadmap_targets` gains `pre_match_state`. Existing databases are upgraded when opened, and two processes may open an old one at the same moment.
- Use one version of `odl` per database file. A command of v0.5.14 or older run on an upgraded file puts its old guard on `match_records` back; `withdraw_match` and the next start of this version remove it.
- Going back to v0.5.14 on an upgraded file works, with two limits: withdrawn records count again there, and posting `applied` again for a withdrawn record fails with a 500. Both end when this version opens the file again; the withdrawals are kept. Do not run `odl sync` of an older version on an upgraded file: where it has to rename ids it stops with an error, or leaves cross-checks under the old ids.
- An `odl sync` that renames ids carries cross-checks and withdrawn records along; a withdrawn record stays withdrawn and out of the search index.
- The guard on `match_records` now allows one change: a live record becoming withdrawn, with every other column the same. `applied_records` had no update guard and now has one: the claim, member, target, project, kit version, and creation time of a record are fixed, and a withdrawal cannot change anything else. The guard cannot tell a new post from a direct SQL update of the columns a new post replaces.
- `store.lift_update_guards` and `store.restore_update_guards` drop and recreate the update guards of the named tables inside one transaction, for maintenance code that must rewrite guarded rows.

#### CLI & Web
- `odl my-records`, `odl withdraw-applied`, and `odl withdraw-match`.
- `odl sync-roadmaps` now also sends the targets that only a match record marked as matched and the source confirms, so withdrawing the record later does not reopen them. The report lists them under `to_confirm`, next to the changes under `to_update`. A run that has neither sends no write.
- With `--url`, `odl sync-roadmaps` sends one list for all roadmaps instead of one request per roadmap, and waits when the server's rate limit is reached. If it still has to stop, the message says to run it again, which sends only the rest. With `--db` it upgrades an older database before it writes; `--dry-run` still writes nothing.
- The claim page has a "Withdraw your record" form, shown only to a member with live records on that claim. Admins see everyone's.

#### Tests
- `tests/test_withdraw.py`: permissions, guards, lifting and restoring them, upgrade of a v0.5.13 database, every reader, roadmap states, HTTP, MCP, CLI, and the web form.

### Null results

`odl prove` can record that a change has no effect.

#### CLI
- **`odl prove --no-effect`** writes a null-result probe (`"asm_differs": false, "asm_same": true`, tagged `null-result`) when Side A and Side B compile to the same instructions. Label numbers and the names of locals are ignored, as in `odl probe verify` (but where a listing gives two locals one name, the two sides are not shown to be the same, and the probe is refused). Until now such a probe had to be written by hand.
- It refuses, with exit code 1, when the code differs or cannot be compared in full, when a side does not compile or gives no listing, and when a listing was cut short.
- With `--remote` it needs a farm worker that has the stricter check below. It refuses the result of an older one.
- The contents of data with a name of its own, such as a `static const` table, are not compared. The report and the document's summary, which is also in the posted text, say so.
- No symptoms, patterns or compiler passes are detected for a null result, because they describe a difference. `--add-tags` still adds the ones you name. The report states the instruction count and prints no diff table.
- `--submit` posts it like any other probe, and the farm checks it the same way.
- Without the flag, only the refusal of identical code changes. It now mentions `--no-effect` or, when the instructions read the same but the code is not shown to be the same, lists what can differ.

#### Checker
- **`asm_same` is stricter.** Stack offsets, jump targets, jump tables, padding inside the function and the case of names now count. Before, two functions that differed only in one of these passed as the same code, because the listing parsers leave them out of the instructions.
- **`asm_same` covers all of a function.** Catch blocks, exception filters, `__finally` blocks and cleanups, which x64 compilers list as separate functions, now count, and so do the exception tables (try blocks, catch types, filters), a GCC `.cold` part, and constants the compiler names itself. When the compiler's output does not show such a part, as with the jump tables of the Xbox 360 compilers at `/O1`, `asm_same` fails.
- String literals are compared to the letter. Before, two that differed only in spaces, such as `"%d,%d"` and `"%d, %d"`, passed as the same code when the compiler did not put a hash of the text in the name (MSVC at `/Od` and `/Ox`).
- For compilers read through a disassembler (CodeWarrior and others), a function with a jump table, an unnamed constant or exception tables is compared together with all data of its object file, so a change elsewhere in the file can make `asm_same` fail.
- On MSVC, renaming a local no longer counts as a difference for `asm_same`, and neither do the numbers the compiler gives to strings and to anonymous namespaces. The name of a lambda still does, because it depends on the file name.
- `odl.probe.same_code(a_asm, b_asm)` is the same comparison for other modules. Its docstring lists what is and is not compared.
- The compile result of `POST /api/v1/playground_compile` jobs has a new field `asm_same`. The instructions shown and `asm_differs` are unchanged.

#### Tests
- `tests/test_matching.py`: the `asm_same` comparison for the MSVC, GNU, CodeWarrior and objdump parsers, with handlers, exception tables, throw tables, jump tables and string literals.
- `tests/test_prove.py`: null results through a stand-in compiler, from `odl prove --no-effect` to `verify_probe` and a live local server, plus every refusal.

## [0.5.14] — 2026-12-25

A mirror made by `odl sync` carries the upstream library's ids, and the web pages count the whole library.

### Web pages
- Home: the tape rack, which held the newest 500 claims, is replaced by a claim wall: one square for every claim, grouped by compiler, with symptom chips and a readout. A square shows what the newest compiler check said, and disputed and retired claims have squares of their own. The squares are one stop for the keyboard; on a touch screen the first tap previews a claim and the second opens it. Project counts and the coverage bar are counted over every claim (they were counted over the newest 500).
- Catalog: pages of 500 with the true total. Project pages show the true number of claims that apply.
- Claim page: an open challenge is shown above the compiler check (each reason cut to 300 characters; a reason is stored up to 2,000 characters now). The pass card says that it is matched by tag, not measured.
- Compiler pass pages match against every claim, list the newest 12 for each pass and link to the full list of one pass (`?pass_id=`).
- Phones and tablets: tables no longer collapse to one letter a line, no page slides sideways at 375 px, and the catalog stacks.
- A skip link, labelled fields, a styled not-found page, and no wrong tab lit on three pages. The Workers tab counts the workers that are online. Ctrl K finds every claim.
- `GET /wall.json` gives the titles for the wall. `GET /api/v1/passes` and `/api/v1/c2_passes`, and the tools `list_compiler_passes` and `list_c2_passes`, cover every claim now, so their answers are larger. `list_claims` takes an `offset`.

### Fixed
- `/healthz` counted folded duplicates in `claims` and `machine_verified`. It counts as the footer does now and gives `duplicates` separately. The section list leaves folded claims out of its counts too, as the catalog does.
- `/catalog?sort=impact` ranked only the claims on the page, and `list_claims` with `sort: "results"` only the claims it returned. Both rank every claim that matches the filters now.
- A challenge could not be dismissed: `resolve_challenge` with the outcome `dismissed` always failed with a server error, because the table calls that status `rejected`. It is stored as `rejected` now.
- **`odl sync` numbered upstream rules itself.** Every claim of the export was posted as a new local claim, so it got the next free number, and the upstream's id survived only as the label `upstream:up-<id>`. The export leaves out retired, superseded and folded claims, so from the first gap on every id on the mirror was lower than the upstream's. An id read off a mirror and used against the server named another rule. Roadmaps had the same fault, and worse: they were created in the export's order, newest first.
- A mirror now holds each upstream claim and roadmap under the upstream's own id, gaps included. Claims and roadmaps made on the mirror itself are numbered from `L900000001` / `RM900000001` up, so a local id cannot be mistaken for an upstream one, however far the upstream goes on counting.
- A mirror now follows the upstream's claims: when the upstream changes a claim's title, body, fix, symptoms, patterns or probe, the next sync amends it (a new revision, as any amendment). It follows a claim only while the claim can still be recognised: the export's row under that id must share its title or its body with the row the mirror holds. A claim the upstream rewrote in title and body at once cannot be told from another rule that took the number, so it is not amended: the upstream's text is copied in under the id, and the mirror's row is set aside under a local id with what points at it, and named in the result (retire it there if it is only a stale copy). A number alone is never taken as proof, whatever the upstream says about itself. An update the store refuses (the claim was retired on the mirror, or names a symptom this odl does not know yet) is named in the result and tried again at every sync. A new upstream claim the store refuses for that reason stops the sync, as before, and the message now names the claim; nothing is changed until odl is upgraded. A held claim the upstream has rewritten past recognition counts as a new one in both respects: one that names an unknown symptom stops the sync, and one that was retired on the mirror is set aside while the upstream's claim comes in active (the result says that it had been retired here). A change made on a mirror to an upstream claim lasts until the upstream next changes that claim; it also outlasts an export that leaves the claim out for a while. (If the mirror changed one half, title or body, and the upstream then changes the other, the two share nothing any more: the mirror's version is set aside and the upstream's copied in.) The first sync of a database as a mirror has no record of what the upstream said before, and nothing in it says whose numbers its rows carry. A claim whose title or body differs from the export's row under its number is therefore set aside as above, whether the upstream changed it or the database's owner did, and one that differs only in its fix or its probe is set to the upstream's (the result names it; the earlier text stays in its revisions, and a probe that a sync replaces is kept in the revision that replaces it, where the revision's page shows it). A mirror stores a claim's diff tags as the upstream gives them, also when there are none: nothing is guessed from the words. Not followed: a claim's sections, tags, kind, status, ISA and size band, labels the upstream took away or moved to another claim, a probe the upstream removed, and roadmaps (copied once). The result names roadmaps whose title differs, and claims and roadmaps the export no longer holds.
- Labels other teams gave a claim upstream (seed labels among them) are copied to the mirror, so seeding a mirror after a sync no longer adds a second copy of a rule it already holds. When a row that sync or seeding wrote is set aside, a label the export gives the upstream's claim goes from that row to the upstream's row, and the result names the move. A label on a rule the owner made stays on it. A label that cannot be copied (not valid, or held by another claim here) is named in the result.

### Mirrors that already exist
- The next `odl sync` converts them in place, in the same transaction as the sync: upstream rows are renumbered to the upstream's ids everywhere the database names them (sections, tags, labels, revisions, confirmations, challenges, duplicates, supersedes links, applied and match records, roadmap targets, rubric reviews, events, search index). The old-to-new table is printed in the result and kept in `meta` under `sync_renumbered`. The audit log is left as written and gets one line for the renumbering; the audit page no longer links the ids of older lines. The conversion happens once and is slow only on a very large mirror: about 1 second for 1,000 rules of the live library's usual length, 4 for 2,000 and 15 for 4,000 on a desktop PC.
- At the conversion only exact words count. An old mirror kept no record of where its numbers came from (the library, or another mirror that numbered the rules itself), so a row moves to the upstream's id only if it says exactly what the export says there, title and body. A rule the upstream reworded since the old mirror first copied it (a sync before this release never updated a rule it already held), and a rule reworded on the old mirror, keep their old words under a local id with everything that points at them; the upstream's text is copied in under the id, and the result lists them. From the next sync on the mirror follows amendments in place.
- The same happens to a mirror whose upstream has renumbered since the last sync (a mirror of a mirror, after the one in the middle was converted): rows are found again by their exact title and body and moved to the id the upstream now gives them, with everything that points at them, and the result says so. A rule the upstream retired and posted again word for word moves to its new id the same way; the rows around it keep theirs.
- **No row is written over with another rule.** What a row says decides whether it is the upstream's. A row that says exactly what the export says under the row's own number keeps it, and any other row with exactly the title and body of one row of the export goes under that row's id, whoever held the number before. Otherwise a row keeps the id it stands for (its own id on a mirror, its `upstream:up-<id>` label where an older sync wrote it) only if (a) the export has nothing under that id, or, on a database that already is a mirror, (b) the export's row under that id shares the row's title or its body, a half that no other row has on either side (the upstream amended the rest), or (c) for a claim, the export says under that id exactly what it said at the last sync (the difference was made on the mirror). Several things narrow (b). The mirror must have had that id from the upstream at its last sync: a row left under a number the last export did not have is no longer known to be the upstream's. In a sync that has just shown a renumbering the body alone counts, since a title may then belong to the rule that took the number. It does not apply at all after `--force` has overruled a refusal, or in a sync from an upstream whose numbering has changed (see Guards). And it never applies in a database that is only now becoming a mirror: an old mirror being converted, a seeded library, a database kept with `--import`, a copy of a library's file. There a row keeps a number the export uses only by saying exactly what the export says under it. In every other case the export's row is another rule, or cannot be told from one: the mirror's row gets a local id, keeps its text and everything that points at it, the export's rule is copied in under the number, and the result lists it. A row that was set aside is never given an upstream number again by a label, a row retired here, or folded onto another rule here, that stands for no upstream number (a rule the owner made, or one seeded here) is never moved to an upstream number, on a mirror or on a database becoming one, and no claim is placed under a number because its title appears there: an upstream may give an old title to a new rule. The one proof besides the words is a seed label: a rule seeded on this database that shares its seed label with a row of the export is that packaged rule, and takes the row's id and its text. A rule seeded and then retired here, or folded onto another rule here, does not, also when it says word for word what the export says: the upstream's rule is copied in beside it, active, and the result says so. The same goes for a rule the owner made here and retired or folded: the row keeps a local id, the upstream's rule is copied in, active, and the result names the pair at that sync (when the database becomes a mirror and holds a live copy with the same words as well, and the export holds them once, that live copy takes the id instead). A row an older sync wrote that was retired here stands for its upstream number: at the conversion it moves to that number and stays retired while the export still says exactly the same there (otherwise it is set aside as any reworded rule is, the upstream's rule comes in active, and the result says that it had been retired here). Roadmaps are copied once and never amended, so a roadmap that sync or seeding wrote, in a database only now becoming a mirror (not one kept with `--import`), is still matched by its title, or by its targets, to take the upstream's id. An archived roadmap and a seed the upstream does not have get local ids. A local id is never given out twice.
- A database that holds claims or roadmaps made on it is not renumbered until told how (a rule seeded here and then retired, or folded onto another rule, does not count as one): `--mirror` renumbers (a row of the owner's that is word for word an upstream rule takes that rule's id; the rest move to the local range), `--import` keeps the database's own numbering (its ids are then not the upstream's, and every result says so; the upstream id of a claim is its label, a roadmap's is not kept). The choice is remembered. A mirror does not go back to `--import`. A database set to `--import` can still be made a mirror; since it may hold rows of several libraries, a label alone proves nothing there, and a row whose number the export does not have gets a local id. A library that was seeded but never synced is asked the same when it holds seeded rules the upstream does not have (neither word for word nor under their seed label). A refused sync changes no claim, roadmap or record. Two things happen on opening the file, before the sync decides, as with every odl command: a database made by an older odl gets its `library_id`, and a database made with another profile than the `--profile` given (default `commons`) takes that profile's name and sections.
- Run the converting sync with no server or checker working on the same file: a checker that fetched a pending check before the conversion would report it under the old id.
- Ids written down from an old mirror (in notes, scripts, typed text inside the database, or records already sent to the upstream) stay wrong; the printed table says what each one was.

### Guards
- Exports carry a `library_id`, made once per database. A mirror passes on its upstream's, or none while its upstream sends none; never its own. A database an older `odl sync` filled sends none until it has been converted (a library that only took in a distilled board keeps sending its own). A mirror refuses a bundle whose `library_id` differs from the one it follows. A library refuses a bundle that carries its own `library_id`, which is its own export or the export of a mirror of it: a rule made on a mirror is posted to the library itself, not synced back. A copy of a library's database file carries that library's `library_id`: `--mirror --force` makes the copy a mirror of it (its ids are the upstream's already), and it then stops being a library of its own.
- A mirror's own export holds, under upstream ids, only the claims and roadmaps its upstream's last export had, plus the rows made on the mirror (local ids). A row left under an upstream number from an earlier numbering, or from a time before the database was a mirror, is kept but not passed on as the library's rule of that number; claims and roadmaps a sync set aside are not passed on either.
- Exports carry a `numbering_epoch`: empty for a library, which never renumbers. A database an older `odl sync` numbered itself, not yet converted, sends `unconverted/` and its own library id: its numbers are not the library's, and they change when it is converted or made afresh. A mirror passes on its upstream's value followed by a random part of its own, which it replaces whenever one of its syncs changed a row's id (it was converted from the old numbering, it followed an upstream that renumbered, or it set a row aside). A mirror that sees another value than at its last sync knows that a number may name another rule now, and for that one sync keeps a row under its number only if it says exactly what the export says there. The value is remembered for claims and for roadmaps separately, and for a kind only once rows of that kind were compared under it, so a bundle with roadmaps alone does not hide a new numbering of the claims. The value is only ever a reason for more caution, never for less.
- Where the two sides cannot be compared by `library_id` (either has none yet, which is every upstream still on 0.5.12), the sync is refused when at least 2 of the ids both sides hold, and more than 1 in 20 of them, carry a different title and a different body in the bundle (claims changed on the mirror itself are not counted, and neither are rules seeded here that the bundle holds under their seed label), when the bundle has only some of the upstream claims the database holds and says something else under every one of them, or when the database holds upstream claims and the bundle has none of them. Fewer than that is not refused: those rows are set aside as described above. Roadmaps are not part of this comparison.
- `odl sync --mirror --force` overrules these refusals, for an upstream that has moved, renumbered or rewritten much of its text. A row then keeps its number only if it says exactly what the bundle says under it, title and body; every other row under a number the bundle uses gets a local id with its text and confirmations, and the bundle's rule is copied in under the number.
- A bundle in which only some rows have usable ids is mirrored without those rows, and the result says how many were left out (no id, an id from a mirror's local range, a repeated id). A bundle with no ODL ids at all, or one written by `odl distill-board` (it now says its ids are the board's, and its rows are labelled `upstream:src-<number>`, a form never read as an upstream id), is copied under this library's own numbering into a database that is not a mirror. Run against a mirror, such a bundle, or an export with no claims and no roadmaps, changes nothing at all and the result says so. A bundle with usable roadmaps and no usable claim (or the other way round) leaves the kind it lacks as it was: the mirror goes on following and exporting those rows, and the result says so.
- Labels of the form `upstream:up-l<number>` can be written by sync alone, labels of the team `seed` by seeding alone (a mirror relies on a seed label to recognise a rule it seeded itself; `store.post_claim` takes a keyword-only `from_seed` for it), and the server refuses the harness names `odl sync`, `odl init`, `odl serve` and `seed` from a request: sync tells its own rows from the owner's by them. Labels a bundle carries are checked like any other label before they are copied; the result names those left out.
- In a database kept with `--import`, a claim of the bundle counts as held already when its `upstream:up-<id>` label is here on a claim that still shares its title or its body with it, when its seed label is here, or when a claim here has its title. A label on a claim that shares neither proves nothing (a rule of another library with the same number, or a number that meant another rule when it was imported): the bundle's claim is imported without that label, and the result names it. A claim whose id is from a mirror's local range gets no upstream label: every mirror's first own rule has that id.
- `odl sync` prints a refusal as one message and exits with code 2. A claim, a section or a roadmap of the export that this odl cannot store (a symptom, an ISA pack, a section kind or a roadmap status it does not know) stops the sync the same way, with `--mirror` and with `--import`: the message names it, and nothing is changed.

### Added
- The result of a sync has a `lists` key with the full lists behind its warnings, which name the first 20 ids only. For a mirror: `set_aside`, `updated`, `retitled`, `retagged`, `claims_not_in_export`, `roadmaps_not_in_export`, `labels_not_copied`, `labels_moved`, `labels_removed`, `placed_by_seed_label`, `same_text_under_local_id`, `retired_here_same_text_copied_in`, `seeded_and_retired_here`, `retired_here_active_upstream` and `roadmaps_retitled`. For an `--import` database: `imported_without_label`, when there are any.
- New notices in the result of a mirror sync: rules under local ids that say exactly what the export holds under an upstream id (a rule made here that the upstream took in word for word; both rows are kept and exported until the local one is retired or marked a duplicate of the other; a local row that is retired or folded is not named, and where the export holds the words under two ids the one that is live here is named); rules seeded here that the export now holds and whose text was set to the upstream's; rules seeded and retired here that the export holds; rules retired here, or folded onto another rule here, under a local id whose exact words the export holds (named once, at the sync that copies the upstream's rule in, active); and roadmaps of any status but archived that the export no longer holds (before, only active ones were named). An export with no claim and no roadmap now says so, instead of ending without a word, in every kind of database.

### Known limits
- The other-library check is certain only when both sides carry a `library_id`. Until then it compares texts under shared ids, and a bundle of another library that happens to pass that comparison is accepted.
- Two copies of one library's file that both go on as libraries share a `library_id`, so a mirror of one accepts the other's export. Rules that differ between the two are set aside as described above, not written over.
- A library that holds only seeded rules and syncs an export without a `library_id` (its own from 0.5.12, for example) becomes a mirror without being asked: nothing tells it apart from a new mirror being started.
- In a database an older sync filled from more than one library, a row from another library keeps the number in its label when the upstream does not use that number. The result lists such rows as not in the export.
- Where a renumbered upstream holds two claims with the same title and body, the mirror cannot tell which of its copies is which: every id of the export ends up with the right text, but a copy may be left under a local id with the confirmations it had.
- A mirror of another mirror, at the sync where the one in the middle corrects its numbering: a rule whose text also changed upstream in that interval cannot be found again by what it says. It is not written over: a database being converted goes by exact words alone, and a mirror does so for that sync as long as the middle mirror runs this release (its export then says that its numbering changed). It keeps its text and confirmations under a local id, or, where the export has no rule under its old number, under that number (listed as not in the export; it gives the number up if the export uses it later). The export's rule is copied in beside it. Making such a mirror afresh after the middle one has converted avoids the leftovers.
- Stale copies. A rule the upstream rewrites in title and body at once is not followed in place: the old text stays on every mirror under a local id, with whatever pointed at it, and the new text is copied in. The same happens to every rule whose body the upstream amends in an interval in which it also retires a rule and posts it again word for word (title-only amendments are still followed then); to a rule whose body is amended while another rule shares its title, or whose title is amended while another shares its body, at each such amendment; to a rule amended while the export left it out; to a rule amended at the sync after a mirror in between changed its numbering, or after the mirror was pointed at another source for the same library (the library itself in place of a mirror of it, or the other way round); and, at the conversion of an old mirror, to every rule the upstream reworded since the old mirror first copied it and every rule reworded on it. The result lists them at the sync that makes them; nothing removes them later, so retire them on the mirror when they are not wanted (a retired or folded copy stays where it is, also if the upstream returns to that text; a copy that was neither takes the id back in that case, and the row that held the id is then set aside with what points at it). Following such changes in place needs a lasting identity for each rule in the export, which this release does not add.
- A mirror takes the export's row under a number for the rule it already holds there when the two share the exact title or the exact body (see above). If an upstream ever puts a different rule with that same title, or that same body, under the same number, the mirror's row is amended to it. One library cannot do this by ordinary use (it never reuses a number); a library restored from a backup can, and so can a mirror in between that runs a release before this one and is made afresh or renumbered. No row was written over in 13,340 random runs of seven fuzzers written by the reviewers (direct mirrors, mirrors filled by release 0.5.12's own sync and then converted, chains of two and three mirrors, one and two old mirrors in a row, mirrors made afresh or pointed at another source, copies of a library file, forced syncs, seeds and labels, bundles of one kind, bundles that cannot be stored and syncs that fail half way), each run a series of syncs between amendments, rewrites, retirements and reposts upstream and edits, retirements and folds on the mirror. In 5 of those runs a confirmation, a record or a label ended up under a rule it was not made for; each was the case of the next limit. In 1 the same bundle synced a second time moved a roadmap (the limit on two roadmaps with one title, below).
- What a rule says is all a mirror knows it by. When the upstream gives one claim the exact title and body of another (after folding the second into it, or by retiring a rule and posting a different one with its words), the mirror's row with that text takes the id, with the confirmations and records made for it, and follows that claim from then on; the row that held the id before goes to a local id with its own. The result reports this like a renumbering.
- A copy of a library's file that went on as a library before it was made a mirror keeps the claims and roadmaps made on it under their numbers until the upstream uses those numbers; then they are set aside unless they say exactly what the upstream's row says. Until then they are listed as not in the export and are not part of the mirror's own export.
- A claim changed on a mirror is part of that mirror's own export with the changed text, under the upstream's id. A mirror of that mirror sets its copy of the rule aside and shows the changed text under the id.
- The seed label of a rule seeded on a mirror and then retired or folded there stays on that row, so every sync names the label as not copied.
- A seed label is taken as proof that two rows are the same packaged rule. A library on a release before this one lets any member post a claim under the team name `seed`; a mirror of such a library would take that claim for the rule it seeded itself. A correction made here to a rule seeded here is replaced by the upstream's text when the upstream comes to export that seed; the result names the rule, and the correction stays in its revisions.
- With library names missing on both sides, a small foreign bundle can still pass the comparison above. It can no longer replace a row that shares neither title nor body with it.
- A rule made on a mirror that the upstream then takes in word for word is held twice, under its local id and under the upstream's, and both are part of the mirror's export. The result names the local one at every sync until it is retired there or marked a duplicate of the other.
- Where the row under an upstream's id is retired here, or folded onto another rule here, that rule is not part of the mirror's own export, also when another copy of it is held under a local id.
- In a database kept with `--import`, the label `upstream:up-<id>` records the number a rule had when it was imported; it is not corrected when the upstream is renumbered later. A rule the upstream has since rewritten in title and body at once is imported again as a new claim, and so is a rule that was imported without its label (see Guards) once the upstream changes its title: nothing else says that it is held already.
- A roadmap is copied once and not updated, so a roadmap that took the upstream's id by its title when the database became a mirror keeps the targets it had.
- Where the export holds two roadmaps with one title, and a roadmap of that title seeded here from another file has the targets of neither, that roadmap takes one of their ids when the database becomes a mirror and is set aside under a local id at the next sync.

### Internals
- `store.post_claim` and `store.create_roadmap` take a keyword-only `forced_id`, used by sync alone; no API or web write can set it. Both now insert their sequence number explicitly.
- `store.amend_claim` takes a keyword-only `keep_replaced_probe`, used by sync alone: the revision it writes then holds the probe it replaced, as `replaced_probe` in the snapshot (a snapshot holds no probe otherwise).
- `store.renumber_ids`, `store.reset_upstream_labels` and `store.move_label` lift the append-only triggers of the tables they must rewrite and put them back; a rollback restores them too.
- `meta` gains `library_id`, `sync_mode`, `sync_upstream`, `sync_library_id`, `sync_seen` (what each upstream claim looked like when last brought in line), `sync_inline_claims` and `sync_inline_roadmaps` (the ids the last synced export had), `sync_set_aside` and `sync_set_aside_roadmaps` (rows a sync moved to local ids), `sync_upstream_epoch`, `sync_seen_epoch_claims`, `sync_seen_epoch_roadmaps` and `sync_numbering_token` (see `numbering_epoch`), `local_high_claims` and `local_high_roadmaps` (the highest local number given out), `sync_renumbered` and `sync_renumber_audit_id`.

### Tests
- `tests/test_sync_mirror_ids.py` (220 tests). New mirrors: an export with gaps, a later sync that fills one, rows made on the mirror. Conversion of an old mirror with one row of every kind that names an id, and a check that fails if a column is missing from the rename list. Renumbered and reposted rules, mirrors of mirrors up to three levels, the numbering epoch, copies of a library's file, seeded libraries, `--import` databases and distilled boards. What is followed, what is set aside and what is never moved; labels, forged labels and borrowed harness names; bundles a mirror can store only part of, or nothing of; every refusal and all three flags; the result's warnings and lists; the audit page; the command line. Each case in which one of the eight review rounds made a sync write one rule over another is a test. Of 320 single-line faults planted in the changed code, the tests catch 303; the other 17 were read as changing nothing a caller can see (conditions that are always true where they stand, and safeguards no input reaches).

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
