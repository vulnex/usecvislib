# Ghidra exporter

`ExportControlFlow.py` exports a program (or some functions) as a USecVisLib
Control Flow Graph config (JSON) for `usecvis -m 14`. It runs under Jython or
PyGhidra; tested with Ghidra 11.4.2. See the
[Control Flow guide](../../docs/CONTROL_FLOW_GUIDE.md#ghidra) for the mapping.

    analyzeHeadless /tmp/proj demo -import ./binary -deleteProject \
        -scriptPath scripts/ghidra -postScript ExportControlFlow.py out.json [function ...]

Switch tables need Ghidra's native decompiler. Some packaged builds lack it
(the Homebrew cask on Apple silicon has no `os/mac_arm_64/decompile`); the
official release has it for Linux x86_64. The `Dockerfile` here builds that
release, which is also how the test fixtures are recorded:

    docker build --platform linux/amd64 -t usecvislib-ghidra:11.4.2 scripts/ghidra
    docker run --rm --platform linux/amd64 -v "$PWD":/repo -w /repo usecvislib-ghidra:11.4.2 bash -c '
        mkdir -p /tmp/proj /tmp/bin
        gcc -O2 -o /tmp/bin/switch tests/fixtures/controlflow/switch.c
        /opt/ghidra/support/analyzeHeadless /tmp/proj p -import /tmp/bin/switch -deleteProject \
            -scriptPath scripts/ghidra -postScript ExportControlFlow.py /tmp/bin/switch_ghidra.json'

On Apple silicon the container runs under emulation (slower, same output).
