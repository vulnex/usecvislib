/*
 * VULNEX -Universal Security Visualization Library-
 *
 * Test fixture for the radare2 importer (tests/test_controlflow.py): a small
 * program with a loop, a switch, an input call and a copy, compiled and
 * exported with radare2 into demo_r2_*.json (see the README in this folder).
 */
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

int handle(int fd, char *out, int kind) {
    char buf[64];
    ssize_t n = recv(fd, buf, sizeof(buf), 0);
    if (n <= 0)
        return -1;
    int sum = 0;
    for (int i = 0; i < n; i++)
        sum += buf[i];
    switch (kind) {
    case 0:
        memcpy(out, buf, (size_t)n);
        break;
    case 1:
        out[0] = (char)sum;
        break;
    case 2:
        out[0] = 0;
        break;
    case 3:
        out[0] = 1;
        break;
    default:
        return -2;
    }
    return sum;
}

int main(int argc, char **argv) {
    char out[64];
    return handle(argc, out, argc > 1 ? argv[1][0] - '0' : 0);
}
