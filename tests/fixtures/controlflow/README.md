# Control flow test fixtures

`demo.c` is a small program written for these tests. The JSON files are its
radare2 exports (radare2 5.9.6, arm64 macOS build of `demo.c` at `-O0`):

    cc -O0 -o demo demo.c
    r2 -q -c 'aaa; agfj @ sym._handle' demo > demo_r2_handle.json
    r2 -q -c 'aaa; agfj @ main' demo > demo_r2_main.json
    r2 -q -c 'aaa; aflj' demo > demo_r2_functions.json

The compiler turned `memcpy` into the fortified `__memcpy_chk`, which the
tests use to check that fortified calls are not reported as sinks.
