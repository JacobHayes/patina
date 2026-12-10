/*
 * protocol_gate.c: Multi-stage protocol guest for demonstrating Ephyra + Patina
 * guided joint search (workload + deterministic fault environment).
 *
 * Stage 1 (static .rodata literal -> Patina static auto-dictionary):
 *   Requires argv[1] to start with "HELLO/".
 *
 * Stage 2 (runtime-decoded token -> Patina runtime CmpLog):
 *   XOR-decodes "SYNC42" on the stack so it never appears in .rodata, and
 *   compares the second segment with strncmp(). Patina's --cmplog hook captures
 *   "SYNC42" at runtime and feeds it back into Ephyra's dynamic dictionary.
 *
 * Stage 3 (Patina fault injection -> PatinaEnv joint search):
 *   Persists a commit record to /work/commit.log and calls fsync(). An
 *   unhandled disk/fsync error calls abort(), simulating a durability bug that
 *   triggers only when BOTH protocol gates are passed AND Patina injects an
 *   I/O fault.
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void decode_stage2(char out[7]) {
    /* "SYNC42" XOR 0x5A: absent from .rodata, discovered via runtime CmpLog. */
    static const uint16_t enc[6] = {
        'S' ^ 0x5A, 'Y' ^ 0x5A, 'N' ^ 0x5A, 'C' ^ 0x5A, '4' ^ 0x5A, '2' ^ 0x5A,
    };
    for (int i = 0; i < 6; i++) {
        out[i] = (char)(enc[i] ^ 0x5A);
    }
    out[6] = '\0';
}

static int stage3_commit(const char *payload) {
    int fd = open("/work/commit.log", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) {
        abort();
    }
    size_t len = strlen(payload);
    if (len == 0) {
        payload = "ok";
        len = 2;
    }
    ssize_t written = write(fd, payload, len);
    if (written != (ssize_t)len) {
        close(fd);
        abort();
    }
    if (fsync(fd) != 0) {
        close(fd);
        abort();
    }
    if (close(fd) != 0) {
        abort();
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        return 0;
    }
    const char *frame = argv[1];

    /* Stage 1: static literal in .rodata (extracted by Patina auto-dict). */
    if (strncmp(frame, "HELLO", 5) != 0 || frame[5] != '/') {
        return 0;
    }

    /* Stage 2: runtime-decoded secret (captured by Patina --cmplog). */
    const char *rest = frame + 6;
    char secret[7];
    decode_stage2(secret);
    if (strncmp(rest, secret, 6) != 0 || (rest[6] != '\0' && rest[6] != '/')) {
        return 0;
    }

    /* Stage 3: disk persistence with an unhandled error path. */
    const char *payload = (rest[6] == '/') ? (rest + 7) : "commit";
    return stage3_commit(payload);
}
