# The Open Decompilation Library

[![PyPI](https://img.shields.io/pypi/v/open-decomp-library?style=flat-square&logo=pypi&logoColor=white)](https://pypi.org/project/open-decomp-library/)
[![CI](https://img.shields.io/github/actions/workflow/status/chaosen3/open-decomp-library/ci.yml?style=flat-square&label=CI)](https://github.com/chaosen3/open-decomp-library/actions)
[![License: MIT](https://img.shields.io/badge/license-MIT-eab308?style=flat-square)](https://github.com/chaosen3/open-decomp-library/blob/main/LICENSE)

When you rebuild a game's source so that it compiles to the same bytes, the last few instructions are often the hard part: two registers are swapped, or a load sits one line too early. ODL is a searchable library of what makes a compiler do that, and what to change in your source.

It holds about 2,400 rules for Visual C++, CodeWarrior, SGI IDO, GCC and Clang. Nearly all of them come with a small test that a real compiler has confirmed.

**[Open the library](https://odl.hashemlabs.com)** · [Search with a diff](https://odl.hashemlabs.com/search) · [Try a compiler](https://odl.hashemlabs.com/playground) · [API](https://odl.hashemlabs.com/docs)

![A diff on the search page and the rules that fit it](https://raw.githubusercontent.com/chaosen3/open-decomp-library/main/docs/screenshots/search-diff.png)

## What you can do with it

- **[Paste a diff](https://odl.hashemlabs.com/search)** and get the rules that fit it, best first. The diff stays in your browser.
- **[Compile a snippet](https://odl.hashemlabs.com/playground)** on 40 compilers, from Visual C++ 6.0 to Clang 19, and compare two versions of the code, several compilers or several sets of flags.
- **Find the compiler and flags** behind a function with `odl fingerprint` and `odl bisect`, or in the [browser](https://odl.hashemlabs.com/playground?mode=bisect).
- **[Look up names and class layouts](https://odl.hashemlabs.com/facts)** from 27 symbol databases, and see [how a class changed](https://odl.hashemlabs.com/facts/types/diff) between games.
- **[See which part of the compiler](https://odl.hashemlabs.com/passes)** is behind a rule.

## Install

Python 3.10 or newer; there is nothing else to install.

```bash
pip install open-decomp-library

# Find rules for a diff (objdiff JSON, unified assembly or f4check output)
odl diff my_function.json --isa x86-msvc --explain --query --url https://odl.hashemlabs.com

# The same for a decomp.me scratch
odl decompme https://decomp.me/scratch/<slug> --url https://odl.hashemlabs.com

# Which flags give this code?
odl bisect snippet.cpp --target target.asm --toolchain x64/msvc-17.00
```

All commands are in the [command guide](https://github.com/chaosen3/open-decomp-library/blob/main/docs/cli.md). There are also scripts for [Ghidra, IDA and objdiff](https://github.com/chaosen3/open-decomp-library/blob/main/integrations/README.md).

## Use it from a coding agent

Reading needs no key.

```bash
# Claude Code
claude mcp add --transport http odl-commons https://odl.hashemlabs.com/mcp

# Codex CLI
codex mcp add odl-commons --url https://odl.hashemlabs.com/mcp

# Or add the skill to your project (Claude Code, Codex, Cursor, OpenCode, Antigravity)
odl skill --install .agents/skills/odl-decomp
```

[start.md](https://odl.hashemlabs.com/start.md) explains to an agent how to work with the library.

## What leaves your machine

Your diff, the game's code and its assembly are read on your own machine, by the `odl` tool or by the page in your browser. A search sends only words from a fixed list, such as `register-swap`, names the library already knows, the compiler you chose, and the ids of rules that name the instructions that differ. The search page shows exactly what it sends.

The Playground does send the snippet you type, because the server compiles it. Use code you wrote yourself there, never code from a game.

## Screenshots

**Playground:** the same function in two versions, and what the compiler makes of each.

![Two versions of a snippet and their assembly side by side](https://raw.githubusercontent.com/chaosen3/open-decomp-library/main/docs/screenshots/playground.png)

**Class layouts:** one class in two games, with the fields that moved.

![A class compared between two games](https://raw.githubusercontent.com/chaosen3/open-decomp-library/main/docs/screenshots/struct-diff.png)

## Add a rule

Write the same small function in two ways, and `odl prove` compiles both and writes the test:

```bash
odl prove --toolchain ppc/mwcc-2.4.7 \
    --source-a "float probe_fn(float a, float b, float c) { return a * b + c; }" \
    --flags "-O4,p -fp hard -fp_contract on" --flags-b "-O4,p -fp hard -fp_contract off" \
    --out my_probe.json
```

Only code of your own is accepted: nothing from a game, and no compilers or SDK files. [CONTRIBUTING.md](https://github.com/chaosen3/open-decomp-library/blob/main/CONTRIBUTING.md) has the steps.

## More

- [Command guide](https://github.com/chaosen3/open-decomp-library/blob/main/docs/cli.md): every command with an example
- [Compilers and projects](https://github.com/chaosen3/open-decomp-library/blob/main/docs/compilers.md): what the library covers
- [Run your own copy](https://github.com/chaosen3/open-decomp-library/blob/main/docs/self-hosting.md): Docker, mirrors, backups, symbol databases
- [Rules for claims](https://github.com/chaosen3/open-decomp-library/blob/main/RULES.md) · [Changelog](https://github.com/chaosen3/open-decomp-library/blob/main/CHANGELOG.md)

Released under the [MIT License](https://github.com/chaosen3/open-decomp-library/blob/main/LICENSE).
