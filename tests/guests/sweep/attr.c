/* Attribution test guest:
 *   sweep-attr [race] [buggify] [point]
 *     race     two threads race on a counter -> scheduling-only violation (no-lost-update)
 *     buggify  evaluates benign-site then trigger-site -> buggify!-triggered violation
 *     point    evaluates tried-point (does not fail) */
#include "patina.h"
#include <pthread.h>
#include <string.h>
#include <unistd.h>

static int race, buggify_bug, point;
static volatile long counter;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;

static void *bump(void *arg) {
    (void)arg;
    for (int i = 0; i < 10; i++) {
        if (race) {
            long v = counter;
            getppid();
            counter = v + 1;
        } else {
            pthread_mutex_lock(&mu);
            counter++;
            pthread_mutex_unlock(&mu);
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        race |= !strcmp(argv[i], "race");
        buggify_bug |= !strcmp(argv[i], "buggify");
        point |= !strcmp(argv[i], "point");
    }
    pthread_t t[2];
    for (int i = 0; i < 2; i++) pthread_create(&t[i], 0, bump, 0);
    for (int i = 0; i < 2; i++) pthread_join(t[i], 0);
    PATINA_ALWAYS(counter == 20, "no-lost-update", "an increment was lost");
    for (int i = 0; point && i < 50; i++) (void)PATINA_BUGGIFY("tried-point");
    if (buggify_bug) {
        for (int i = 0; i < 20; i++) (void)PATINA_BUGGIFY("benign-site");
        for (int i = 0; i < 50; i++) {
            if (PATINA_BUGGIFY("trigger-site")) {
                PATINA_ALWAYS(0, "buggify-triggered", "triggered by buggify site");
            }
        }
    }
    return 0;
}
