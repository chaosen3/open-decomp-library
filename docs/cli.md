# Command guide

`odl --help` lists every command, and `odl <command> --help` its options. Commands that ask the library take `--url https://odl.hashemlabs.com`. Your target's assembly is compared on your machine and never uploaded.

## See what you have

```bash
odl doctor --url https://odl.hashemlabs.com   # local compilers, library, MCP and key
odl toolchains            # compilers found on this machine
odl isa list              # instruction sets and their symptom words
odl profile list          # game projects
```

## Search with a diff

Reads objdiff JSON, decomp.me JSON, f4check output and unified assembly.

```bash
odl diff --isa x86-msvc path/to/objdiff.json --explain --query --url https://odl.hashemlabs.com
```

Run your check each time a file is saved, and see what changed:

```bash
odl watch src/foo.cpp --isa x86-msvc --toolchain x86/msvc-2008-sp1 \
    --cmd "python tools/check.py my_function" --url https://odl.hashemlabs.com
```

Search with a public decomp.me scratch:

```bash
odl decompme https://decomp.me/scratch/<slug> --explain --url https://odl.hashemlabs.com
```

## Find the compiler and its flags

`fingerprint` compares your target with several compilers. `bisect` looks for the fewest flags that fit one compiler. Add `--offline` to use the compilers on your machine.

```bash
odl fingerprint --list-suites
odl fingerprint snippet.cpp --target target.asm --suite x86-msvc --show-diff
odl bisect snippet.cpp --target target.asm --toolchain x64/msvc-17.00 --show-diff
```

## Write a test for a rule

```bash
odl prove --toolchain ppc/mwcc-2.4.7 \
    --source-a "float probe_fn(float a, float b, float c) { return a * b + c; }" \
    --flags "-O4,p -fp hard -fp_contract on" --flags-b "-O4,p -fp hard -fp_contract off" \
    --out my_probe.json
```

- `--local` compiles on your machine instead of on the server.
- `--add-tags store-order --drop-tags dead-store` corrects the symptom words. `odl isa show x64-msvc` lists them.
- `--no-effect` is for a change that does nothing. It refuses if A and B compile differently.
- `--expect '{"a_contains": ["fmadds"], "b_absent": ["fmadds"]}'` says what the test must show. It is refused if that does not hold, or if it also holds with A and B swapped.
- `--submit` posts the rule to the library. This needs a key in `ODL_API_KEY`.

Check the tests in this repository:

```bash
odl probe validate probes/
odl probe verify probes/
```

## Does a rule hold on another compiler?

Runs the tests of one compiler on another one you have, and saves the results. `--submit` posts them; it needs a checker or admin key and never changes a rule.

```bash
odl cross-check --from x64/msvc-17.00 --to x64/msvc-19.29 --url https://odl.hashemlabs.com --out results.json
odl cross-check --from-file results.json --submit --url https://odl.hashemlabs.com
```

## Take back a record

For a result or match you posted by mistake. Needs `ODL_API_KEY`.

```bash
odl my-records --claim L0001
odl withdraw-applied L0001 --target 0x00401000 --model human --reason "wrong claim"
odl withdraw-match M12 --model human
```
