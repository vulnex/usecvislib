/*
 * VULNEX -Universal Security Visualization Library-
 *
 * Test fixture for the radare2 / rizin importer (tests/test_controlflow.py):
 * a dense switch that compiles to a jump table on x86_64, exported into
 * switch_*.json (see the README in this folder).
 */
#include <stdio.h>
int dispatch(int op, int v) {
  switch (op) {
  case 0: return v + 1;
  case 1: return v * 3;
  case 2: return v - 7;
  case 3: return v ^ 5;
  case 4: return v << 2;
  case 5: puts("five"); return 5;
  default: return -1;
  }
}
int main(int c, char **a) { return dispatch(c, 3); }
