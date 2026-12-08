# Control flow test fixtures

`demo.c` and `switch.c` are small programs written for these tests (no
third-party code). The JSON files are their radare2 / rizin exports
(radare2 5.9.6, rizin 0.9.1, macOS):

    cc -O0 -o demo demo.c                      # arm64
    cc -arch x86_64 -O2 -o switch switch.c     # a jump table

    # radare2 agfj, one command per file
    r2 -q -c 'aaa; agfj @ sym._handle' demo > demo_r2_handle.json
    r2 -q -c 'aaa; agfj @ main' demo > demo_r2_main.json
    r2 -q -c 'aaa; aflj' demo > demo_r2_functions.json
    r2 -q -c 'aaa; agfj @ sym._dispatch' switch > switch_r2_agfj.json

    # the documented recipe: several JSON documents in one file
    r2 -q -c 'aaa; aflj; afbj @@F; pdfj @@F; agCj' demo > demo_r2_export.json
    rizin -q -c 'aaa; aflj; afbj @@F; pdfj @@F; agC json' demo > demo_rz_export.json
    r2 -q -c 'aaa; aflj; afbj @@F; pdfj @@F' switch > switch_r2_export.json
    rizin -q -c 'aaa; aflj; afbj @@F; pdfj @@F' switch > switch_rz_export.json

    # refused by the importer (a text graph without branch types)
    rizin -q -c 'aaa; agf json @ sym._dispatch' switch > switch_rz_agf.json

The compiler turned `memcpy` into the fortified `__memcpy_chk`, which the
tests use to check that fortified calls are not reported as sinks. radare2
writes switch tables as `switchop` / `defval` in `agfj` and as `switch_op` /
`def_val` in `afbj`; rizin names `main` `entry0`.

`demo_ghidra.json` and `switch_elf_ghidra.json` are outputs of
`scripts/ghidra/ExportControlFlow.py` (Ghidra 11.4.2, headless, in a Linux
x86_64 container with the official release, which has the native decompiler):
`demo_ghidra.json` on the same arm64 `demo` binary, `switch_elf_ghidra.json`
on `switch.c` built by gcc 15.2 (`gcc -O2 -o switch switch.c`, Ubuntu). The
`cfg` name and binary were set to the program name.

    analyzeHeadless /tmp/proj demo -import demo -deleteProject \
        -scriptPath scripts/ghidra -postScript ExportControlFlow.py demo_ghidra.json
