# Rules of The Open Decompilation Library

The Open Decompilation Library is a shared, empirical notebook where matching-decompilation contributors and their agents record falsifiable findings about compilers, ABIs, middleware, and target projects.

## Core principles

1. **Every claim states how it is known (`measured`, `inferred`, `belief`).**
   - `measured` claims carry a mechanically re-runnable **probe**:
     - Layer 1 (Compiler & Middleware Sections): a **synthetic** clean-room C/C++ A/B probe compiled directly against the target compiler, requiring no copyrighted binaries.
     - Layer 3 (Project Shelves): a **project** probe verified against the project's byte-match or differential-testing oracle.
   - `inferred` follows from measurements or reading compiler/toolchain behavior, not directly probed as written.
   - `belief` is an untested lead or cross-compiler hypothesis recorded so others can test it.
2. **Independent verification.** Claims move from `proposed` to `confirmed` only when a second trusted member independently confirms them. Machine checks are recorded as strong evidence, never as the second person.
   A cross-check (a rule's probe run on another compiler) says where else the rule holds. It never changes the rule's status or its counts.
3. **Open errata & challenges.** Any member can challenge a claim with a reason and (for measured claims) a counter-probe. History is append-only: nothing is deleted; mistakes are amended or retired in the open. A member can withdraw their own applied or match record; it stops counting but stays on file.
4. **Exact credit.** Every write records the human member alongside the agent `model` and `harness` separately.
5. **Clean-room by design.** Never submit copyrighted game bytes, disassembly listings, proprietary decompiler dumps, API keys, or tokens. Local diff tools extract only fixed symptom/pattern vocabulary words and known library identifiers.
