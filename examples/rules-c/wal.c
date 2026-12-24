/* A minimal write-ahead log (WAL) transaction state machine demonstrating
 * Patina's structured event SDK (`patina_event` / `PATINA_EVENTF`) and inline
 * rule registration (`patina_register`) checked by temporal & safety rules in
 * `rules.yaml`.
 *
 * Build:
 *   cc -O2 -I../../sdk/c -o wal wal.c
 *
 * Modes (argv[1]):
 *   ok          (default) Clean transactions: begin -> write -> fsync -> commit
 *   skip-fsync  Commits tx 2 without fsyncing it (violates commit-requires-fsync)
 *   slow-tx     Delays tx 2 past the 50ms deadline (violates tx-completes-within-deadline)
 *   bad-inline  Violates the inline `wal.tx_monotonic` always rule registered via C SDK
 */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "patina.h"

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "ok";
    int skip_fsync = strcmp(mode, "skip-fsync") == 0;
    int slow_tx = strcmp(mode, "slow-tx") == 0;
    int bad_inline = strcmp(mode, "bad-inline") == 0;

    /* Register an inline `always` invariant directly from C (NULL attrs:
     * `patina_register` automatically populates `"kind":"always"`). */
    patina_register(PATINA_KIND_ALWAYS, "wal.tx_monotonic", NULL);

    int last_tx = 0;
    for (int tx = 1; tx <= 3; tx++) {
        PATINA_EVENTF("wal.begin", "{\"tx\":%d}", tx);

        int monotonic = (!bad_inline) || (tx != 2);
        PATINA_EVENTF(
            "wal.tx_monotonic",
            "{\"patina.cond\":%s,\"tx\":%d,\"prev\":%d}",
            monotonic ? "true" : "false",
            tx,
            last_tx
        );
        last_tx = tx;

        PATINA_EVENTF("wal.write", "{\"tx\":%d,\"page\":%d}", tx, tx * 4);

        if (!(skip_fsync && tx == 2)) {
            PATINA_EVENTF("wal.fsync", "{\"tx\":%d}", tx);
        }

        /* Under Patina's deterministic virtual clock, nanosleep advances
         * virtual time cleanly without burning host wall-clock time. */
        if (slow_tx && tx == 2) {
            sleep_ms(80);
        } else {
            sleep_ms(10);
        }

        PATINA_EVENTF("wal.commit", "{\"tx\":%d}", tx);
    }

    printf("wal finished mode=%s txs=3\n", mode);
    return 0;
}
