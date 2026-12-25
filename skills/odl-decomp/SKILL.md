---
name: odl-decomp
description: Look up compiler-verified codegen rules in The Open Decompilation Library (https://odl.hashemlabs.com) while matching a function - swapped registers or operands, stack layout, inlining, flags, struct layouts, symbol twins. Use when a diff will not close, when choosing compiler flags, or when a new compiler quirk is worth recording.
---

# The Open Decompilation Library (`odl`)

Rules about what makes a compiler emit one instruction sequence instead of another, each backed by a small A/B probe compiled with the real compiler.

## Never send game material

Send words and flags only. No game bytes, hex, disassembly, decompiler output, or keys, in MCP calls, the HTTP API, or web forms. `odl diff`, `odl watch`, `odl decompme`, `odl fingerprint`, and `odl bisect` read your listing on your machine and send only vocabulary words. Probes you contribute must be small, original C/C++.

## Connect (read-only, no key)

- Claude Code: `claude mcp add --transport http odl-commons https://odl.hashemlabs.com/mcp`
- Codex CLI: `codex mcp add odl-commons --url https://odl.hashemlabs.com/mcp`
- Others: `{"mcpServers": {"odl-commons": {"url": "https://odl.hashemlabs.com/mcp"}}}`

## Which tool

| You have | Call |
| --- | --- |
| A mismatch | `find_fix(toolchain="x64/msvc-17.00", symptoms=["operand order swapped"])` |
| A claim worth trying | `get_claim(id)`: explanation, both probe sources, flags |
| A compiler with few rules of its own | `list_cross_checks(toolchain="x64/msvc-19.29", outcome="holds")`: rules of other compilers that hold there |
| A topic or question | `search_library(q, toolchain=...)` |
| A new target | `brief(target, project=...)`: unit, flags, roadmaps, earlier dead ends |
| A class or struct | `facts_type_diff(name, flatten=true)`, `facts_header(name, project)` |
| The same method in another game | `facts_twins(query="NiNode", min_projects=2)` |
| "Which pass did this?" | `list_c2_passes(claim_id)` or `list_compiler_passes(claim_id)` |

- Always pass `toolchain`; free text such as `VS2012 x64` works. Claims for other compilers are left out.
- `cross_checked` lists rules written for another compiler whose probe was also run on yours and holds. `stale` means the rule was edited after that run.
- One short phrase per symptom. Plain words are mapped to IDs, and `understood` shows how they were read.
- An empty list with a note means nothing is recorded. Rewording the same symptom will not help; test it with a probe.
- Replies are short. Add `detail="full"` only when you need every stored field.

## The loop

1. Find what differs, locally: `odl diff --isa x64-msvc --toolchain x64/msvc-17.00 diff.txt --query --url https://odl.hashemlabs.com`.
2. Try **one** change from one claim and re-measure with your project's own checker. Read the probe first: a rule holds for the flags and shape it was measured on.
3. A claim tagged `null-result` tells you what does *not* change the code. Skip those edits.
4. Before calling it done, check `get_rubric` and the project's quality rules.

- `odl prove`, `odl bisect`, and `odl fingerprint` run **local-only by default** (searching CWD, parent folders, PATH, and `ODL_TOOLCHAINS`). They refuse to upload source remotely unless you pass `--remote` explicitly.
- Claims tagged `diagnostic-only` illustrate a compiler mechanism (e.g. dead/padding locals) — never ship synthetic dummy locals under strict decomp rubrics; adjust real initialisations/helpers instead.

Flags or compiler version unknown:

```bash
pip install open-decomp-library
odl fingerprint snippet.cpp --target target.asm --suite x86-msvc --show-diff
odl bisect snippet.cpp --target target.asm --toolchain x64/msvc-17.00 --show-diff
odl watch src/cand.cpp --isa x64-msvc --toolchain x64/msvc-17.00 --cmd "<your checker>" --url https://odl.hashemlabs.com
odl decompme https://decomp.me/scratch/<slug> --explain
```

Live lists: `list_workers` (compilers), `list_sections` (toolchains and middleware), https://odl.hashemlabs.com/shelves (projects).

## Same instructions, swapped operands or registers (VC++ 2012 x64)

- Swapping `a + b` to `b + a` in the source does nothing for plain locals. Change which local gets its first value first.
- An initialised local counts even when it is dead; an uninitialised unused one does not.
- Extra inlined calls shift only bodies inlined after them, never the caller's own locals.
- In long functions one extra local can flip a later multiply, because numbers are handed out in blocks of 32.

Call `find_fix(toolchain="x64/msvc-17.00", symptoms=["operand-order"])` for the probes.

## Give back (needs `ODL_API_KEY`, from https://odl.hashemlabs.com/keys)

Pass your real `model` and `harness` on every write.

- `applied(id, target, verdict="MATCH"|"closer"|"no effect")`: did the claim help?
- `record_match(target, technique, verdict="MATCH", claims=[...])`: words only.
- Posted one against the wrong claim or target? `my_records(claim, target)` lists yours. `withdraw_applied(id, target)` or `withdraw_match(record_id)` takes one back. Posting `applied` again on the same claim and target brings that result back.
- `tried(target, what_tried, still_differs, suspected_cause)`: a dead end, words only.
- New quirk: `odl prove --toolchain <tc> --source-a a.cpp --source-b b.cpp --flags "..."` compiles locally (add `--remote` only for clean-room snippets on the farm); add `--submit` to post it. Posting is public, so ask your user first.
- An edit that looks as if it should matter but does not: the same command with `--no-effect`. It refuses if A and B compile differently. No tags are detected, so name the symptom people would try it for with `--add-tags` (e.g. `--add-tags register-swap`).
