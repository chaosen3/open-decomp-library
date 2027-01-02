# Run your own copy

ODL needs Python 3.10 or newer and nothing else: the database is SQLite, and the website loads nothing from other sites.

## With Python

In a clone of this repository:

```bash
odl serve --profile commons --db odl.sqlite3 \
    --seed-probes probes/ --seed-roadmaps seeds/roadmaps.json \
    --backup-hours 24 --port 8080
```

## With Docker

Also in a clone:

```bash
docker compose up -d --build
```

Each release also has ready images for `linux/amd64` and `linux/arm64`:

| Image | What is in it |
| --- | --- |
| `ghcr.io/chaosen3/open-decomp-library` | website, API, MCP server and relay |
| `ghcr.io/chaosen3/open-decomp-library-checker` | the open-source compilers |
| `ghcr.io/chaosen3/open-decomp-library-checker-win` | runs Windows and console compilers that you supply in `/toolchains` (read-only) |

The compilers run people's snippets, so they are kept apart from everything else:

| Container | Can reach | Cannot reach |
| --- | --- | --- |
| `odl` | the database, the internal network, its published port | the compilers and their job folder |
| `odl-relay` | `odl` on an internal network, the job folder | the internet, the database |
| `odl-compiler`, `odl-compiler-win` | the job folder | any network, the database, keys |

No commercial compiler is stored in this repository or in the images.

## Mirror the public library

```bash
odl sync --db odl.sqlite3 --upstream https://odl.hashemlabs.com
```

This copies sections, rules, roadmaps and the results on other compilers. It leaves your keys, tried notes and symbol databases alone.

- **Ids stay the same.** L0496 on the mirror is L0496 on the public library. What you post on the mirror gets numbers from L900000001 up.
- **Changes are followed.** A rule that was changed, retired or folded onto another upstream changes on the mirror too, unless you edited it there.
- **Your own rows are kept.** A different rule under the same number is moved to a local id and listed. Of two results for the same rule and compiler, the newer one is shown.
- **Another library is refused.** A mirror takes updates only from the library it was made from.
- **One sync at a time.** Let one sync of a mirror end before you start the next. If two overlap, the older download can be applied last; the next sync puts that right.

Update both sides to the newest version for all of this to work. A mirror made with 0.5.12 or older is renumbered at the next sync, which prints the old and new ids; stop the server that uses the file first. If the database also holds rules or roadmaps of its own, `sync` asks you to choose `--mirror` (move those to local ids) or `--import` (keep this database's own numbers).

## Back up

```bash
odl backup --db odl.sqlite3 --keep 14
```

This is safe while the server runs, and checks the copy.

## See and limit the traffic

Environment variables of `odl serve`, read once at the start:

| Variable | Default | What it does |
| --- | --- | --- |
| `ODL_REQUEST_LOG` | off | `1` writes one line to standard output for each finished request |
| `ODL_PAGES_AT_ONCE` | 4 | how many pages are built at the same time, 1 to 16 |
| `ODL_FN_PAGES_AT_ONCE` | 2 | the same for function pages (`/fn/...`), which have a limit of their own |
| `ODL_SYMBOL_PAGES_AT_ONCE` | 2 | the same for questions to the symbol databases (`/facts?...`, `/facts/twins?...`, `/facts/types/diff?...` and the same under `/api/v1/facts/`) |

Any other value of the last three means the default. More pages at once are not faster: they share one processor.

Of each kind some 30 more may wait for their turn; pages that find no place are refused with a 503. In the first 15 seconds after the start up to 64 of each kind may wait for their turn.

A line of the log:

```
req GET page:/claim 200 412ms 18460B ua=browser c=3f9a1c
```

It holds the method, the kind of page, the status, the time from the request being read to the answer being handed over (waiting for a place included), the size of the body, the kind of client, and a short code for the client. All the words come from fixed lists, so no address, path, search text, key or cookie is ever written. The code lets you count the requests of one client together; it changes with every start and cannot be turned back into an address. `0B` on a page with status 200 means the client left early. `req - - 503 ...` is a connection turned away because too many were open.

## Symbol databases

Names, source files and class layouts live in separate read-only files. Keep names that are not public in a private one: never publish a PDB that is not public.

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
# A PDB file, for a private database on your own machine:
odl import-facts --format pdb            --input path/to/local.pdb             --out local_private.sqlite3 --profile local-pdb --image-base 0x82000000
```
