# Disassembler & `objdiff` Zero-Leak Companion Bridges

Drop-in, zero-dependency companion scripts that connect **Ghidra**, **IDA Pro**, and **`objdiff`** directly to **The Open Decompilation Library** (`https://odl.hashemlabs.com` or your self-hosted instance).

## Zero-Leak Privacy Guarantee

Every integration enforces the same strict clean-room invariant as `odl diff`:
- Instruction inspection and symptom extraction run **100% locally** inside your disassembler or terminal.
- **Zero disassembly lines, zero binary bytes, zero decompiler C code, and zero raw addresses** ever leave your machine.
- Only abstract ISA symptom/pattern vocabulary words (e.g. `x87-fpu-stack`, `ebp-frame`, `delay-slot`, `sdata2-reloc`) and optional normalized middleware class names (`NiNode`, `hkReferencedObject`, `Scaleform::String`) are sent to the library, and with `--query` up to 60 ids of rules that name the instructions in which your diff differs. That comparison runs on your machine; the ids give a rough idea of which instructions differ, the instructions themselves are not sent.

---

## 1. Ghidra (`integrations/ghidra/odl_query_function.py`)
1. Copy `integrations/ghidra/odl_query_function.py` into your Ghidra Scripts directory (e.g. `~/ghidra_scripts/`).
2. In Ghidra's **Script Manager**, enable it under category `ODL` (default keybinding: `Ctrl+Shift+O`).
3. Place the cursor inside any function and press `Ctrl+Shift+O`:
   - Detects architecture (`x64-msvc`, `x86-msvc`, `ppc-mwcc`, `mips-ido`, `arm-gcc`, `aarch64-gcc`, `sh4-gcc`, `m68k-gcc`).
   - Extracts abstract instruction-level symptoms locally from the function's mnemonics.
   - Queries `POST /api/v1/query` for ranked compiler-verified ODL claims + `GET /api/v1/facts/twins` for known middleware classes.
   - Override the server URL with environment variable `ODL_URL` (defaults to `https://odl.hashemlabs.com`).

## 2. IDA Pro (`integrations/ida/odl_query_ida.py`)
1. Copy `integrations/ida/odl_query_ida.py` into your IDA `plugins/` directory (or run directly via `File -> Script file...`).
2. Place the cursor inside any function and press `Ctrl+Shift+O`.
3. Prints detected ISA symptoms, matching verified ODL claims (with direct claim URLs), and cross-project middleware twins in IDA's Output window.

## 3. `objdiff` Bridge (`integrations/objdiff/odl_objdiff.py`)
Feed `objdiff-cli diff --format json` or an `objdiff` report JSON directly into ODL's local zero-leak analyzer:

```bash
# Pipe directly from objdiff-cli
objdiff-cli diff --format json target.o base.o MySymbol | python integrations/objdiff/odl_objdiff.py --isa ppc-mwcc --toolchain ppc/mwcc-2.4.7

# Or analyze a saved objdiff JSON file (works offline with --no-query)
python integrations/objdiff/odl_objdiff.py diff.json --isa x86-msvc --toolchain x86/msvc-2008-sp1 --explain

# Or via PyPI / uvx once published:
uvx open-decomp-library diff diff.json --isa ppc-mwcc --query --url https://odl.hashemlabs.com
```
