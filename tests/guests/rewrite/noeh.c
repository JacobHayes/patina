/* Non-PIE C guest built without unwind tables (-fno-asynchronous-unwind-tables
 * -fno-unwind-tables) and stripped: exercises Option A function-start recovery
 * through __libc_start_main(&main) and pthread_create(..., &worker, ...). */
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>

__attribute__((noinline)) static uint64_t spin_mix(uint64_t n) {
    uint64_t acc = 0x9e3779b97f4a7c15ULL;
    for (uint64_t i = 0; i < n; i++) {
        acc ^= (i * 0xbf58476d1ce4e5b9ULL) ^ (acc >> 13);
    }
    return acc;
}

static void *worker(void *arg) {
    uint64_t n = (uint64_t)(uintptr_t)arg;
    return (void *)(uintptr_t)spin_mix(n);
}

int main(void) {
    pthread_t t;
    void *res = NULL;
    if (pthread_create(&t, NULL, worker, (void *)(uintptr_t)5000) != 0) {
        return 1;
    }
    if (pthread_join(t, &res) != 0) {
        return 2;
    }
    uint64_t total = (uint64_t)(uintptr_t)res ^ spin_mix(2000);
    printf("noeh %016llx\n", (unsigned long long)total);
    return 0;
}
