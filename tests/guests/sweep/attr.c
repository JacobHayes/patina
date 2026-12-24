/* Attribution test guest:
 *   sweep-attr [race] [rare-race] [buggify] [point] [det-fail] [disk]
 *     race       two threads race on a counter -> not-fault-dependent violation (no-lost-update)
 *     rare-race  rare 1-step race with a harmless buggify site inside each thread
 *     buggify    evaluates benign-site then trigger-site -> buggify violation
 *     point      evaluates tried-point (does not fail)
 *     det-fail   deterministic violation independent of faults or scheduling
 *     disk       ignores short/failed write to /work/data.bin -> disk-fault violation */
#include "patina.h"
#include <fcntl.h>
#include <pthread.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int race, rare_race, rare_many, buggify_bug, point, det_fail, disk_bug;
static volatile long counter;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;

static void *bump(void *arg) {
    (void)arg;
    if (rare_many) {
        long v = counter;
        getppid();
        counter = v + 1;
        return 0;
    }
    if (rare_race) {
        for (int i = 0; i < 3; i++) {
            (void)PATINA_BUGGIFY("harmless");
            long v = counter;
            getppid();
            counter = v + 1;
        }
        return 0;
    }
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
        rare_race |= !strcmp(argv[i], "rare-race");
        rare_many |= !strcmp(argv[i], "rare-many");
        buggify_bug |= !strcmp(argv[i], "buggify");
        point |= !strcmp(argv[i], "point");
        det_fail |= !strcmp(argv[i], "det-fail");
        disk_bug |= !strcmp(argv[i], "disk");
    }
    if (det_fail) {
        PATINA_ALWAYS(0, "det-bug", "always fails");
        return 0;
    }
    if (disk_bug) {
        int fd = open("/work/data.bin", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            char buf[128];
            memset(buf, 'A', sizeof(buf));
            for (int i = 0; i < 32; i++) {
                ssize_t n = write(fd, buf, sizeof(buf));
                (void)n;
            }
            close(fd);
        }
        struct stat st;
        int ok = (stat("/work/data.bin", &st) == 0 && st.st_size == 4096);
        PATINA_ALWAYS(ok, "disk-intact", "short or failed write");
        return 0;
    }
    if (rare_many) {
#define HARMLESS(L) for (int _j = 0; _j < 40; _j++) (void)PATINA_BUGGIFY(L)
        HARMLESS("h0"); HARMLESS("h1"); HARMLESS("h2"); HARMLESS("h3");
        HARMLESS("h4"); HARMLESS("h5"); HARMLESS("h6"); HARMLESS("h7");
        HARMLESS("h8"); HARMLESS("h9"); HARMLESS("h10"); HARMLESS("h11");
        HARMLESS("h12"); HARMLESS("h13"); HARMLESS("h14"); HARMLESS("h15");
        HARMLESS("h16"); HARMLESS("h17"); HARMLESS("h18"); HARMLESS("h19");
        HARMLESS("h20"); HARMLESS("h21"); HARMLESS("h22"); HARMLESS("h23");
        HARMLESS("h24"); HARMLESS("h25"); HARMLESS("h26"); HARMLESS("h27");
        HARMLESS("h28"); HARMLESS("h29"); HARMLESS("h30"); HARMLESS("h31");
        HARMLESS("h32"); HARMLESS("h33"); HARMLESS("h34"); HARMLESS("h35");
        HARMLESS("h36"); HARMLESS("h37"); HARMLESS("h38"); HARMLESS("h39");
#undef HARMLESS
    }
    pthread_t t[2];
    for (int i = 0; i < 2; i++) pthread_create(&t[i], 0, bump, 0);
    for (int i = 0; i < 2; i++) pthread_join(t[i], 0);
    long want = rare_many ? 2 : (rare_race ? 6 : 20);
    PATINA_ALWAYS(counter == want, "no-lost-update", "an increment was lost");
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
