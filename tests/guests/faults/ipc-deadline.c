/* Cross-process IPC deadline race reproducer (AF_UNIX sendmsg/recvmsg and pipe write/read).
 * Usage: ipc-deadline <unix|pipe> <rounds> <deadline_ms> [gap_ms]
 * Parent forks a child and exchanges <rounds> request/reply messages. Each reply must arrive
 * within <deadline_ms> of virtual time (via poll). Exits 1 on a missed deadline, 0 otherwise.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        perror("clock_gettime");
        _exit(2);
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void sleep_ms(int ms) {
    if (ms <= 0) return;
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
}

static int send_unix(int fd, uint64_t val) {
    struct iovec iov = { &val, sizeof(val) };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    ssize_t n;
    do {
        n = sendmsg(fd, &msg, 0);
    } while (n < 0 && errno == EINTR);
    return n == (ssize_t)sizeof(val) ? 0 : -1;
}

static int recv_unix(int fd, uint64_t *val) {
    struct iovec iov = { val, sizeof(*val) };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    ssize_t n;
    do {
        n = recvmsg(fd, &msg, 0);
    } while (n < 0 && errno == EINTR);
    return n == (ssize_t)sizeof(*val) ? 0 : -1;
}

static int write_full(int fd, uint64_t val) {
    const unsigned char *p = (const unsigned char *)&val;
    size_t left = sizeof(val);
    while (left > 0) {
        ssize_t n = write(fd, p, left);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += n;
        left -= (size_t)n;
    }
    return 0;
}

static int read_full(int fd, uint64_t *val) {
    unsigned char *p = (unsigned char *)val;
    size_t left = sizeof(*val);
    while (left > 0) {
        ssize_t n = read(fd, p, left);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        p += n;
        left -= (size_t)n;
    }
    return 0;
}

static uint64_t now_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        perror("clock_gettime");
        _exit(2);
    }
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

static int run_tee(int rounds) {
    int p1[2], p2[2];
    if (pipe(p1) != 0 || pipe(p2) != 0) {
        perror("pipe");
        return 2;
    }
    static char buf[4096];
    memset(buf, 'x', sizeof(buf));
    uint64_t start = now_ms();
    for (int r = 0; r < rounds; r++) {
        if (write(p1[1], buf, sizeof(buf)) != (ssize_t)sizeof(buf)) {
            perror("write");
            return 2;
        }
        ssize_t t = tee(p1[0], p2[1], sizeof(buf), 0);
        if (t != (ssize_t)sizeof(buf)) {
            perror("tee");
            return 2;
        }
        if (read(p1[0], buf, sizeof(buf)) != (ssize_t)sizeof(buf) ||
            read(p2[0], buf, sizeof(buf)) != (ssize_t)sizeof(buf)) {
            perror("read");
            return 2;
        }
    }
    uint64_t total = now_ms() - start;
    printf("TEE rounds=%d total_ms=%llu\n", rounds, (unsigned long long)total);
    return 0;
}

static void *tick_worker(void *arg) {
    (void)arg;
    pid_t pid = getpid();
    for (int i = 0; i < 4; i++) {
        char line[64];
        int n = snprintf(line, sizeof(line), "TICK %d %llu\n", (int)pid, (unsigned long long)now_us());
        if (n > 0) {
            ssize_t w = write(1, line, (size_t)n);
            (void)w;
        }
        sleep_ms(1);
    }
    return NULL;
}

static int run_threads(int iters) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 2;
    }
    for (int it = 0; it < iters; it++) {
        pthread_t th[4];
        for (int i = 0; i < 4; i++) {
            if (pthread_create(&th[i], NULL, tick_worker, NULL) != 0) {
                perror("pthread_create");
                _exit(2);
            }
        }
        for (int i = 0; i < 4; i++) {
            pthread_join(th[i], NULL);
        }
    }
    if (pid == 0) {
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "tee") == 0) {
        return run_tee(atoi(argv[2]));
    }
    if (argc >= 3 && strcmp(argv[1], "threads") == 0) {
        return run_threads(atoi(argv[2]));
    }
    if (argc < 4) {
        fprintf(stderr, "usage: %s <unix|pipe> <rounds> <deadline_ms> [gap_ms]\n", argv[0]);
        return 2;
    }
    int is_unix = strcmp(argv[1], "unix") == 0;
    if (!is_unix && strcmp(argv[1], "pipe") != 0) {
        fprintf(stderr, "mode must be unix or pipe\n");
        return 2;
    }
    int rounds = atoi(argv[2]);
    int deadline_ms = atoi(argv[3]);
    int gap_ms = argc >= 5 ? atoi(argv[4]) : 0;

    int p_tx = -1, p_rx = -1, c_tx = -1, c_rx = -1;
    if (is_unix) {
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
            perror("socketpair");
            return 2;
        }
        p_tx = p_rx = sv[0];
        c_tx = c_rx = sv[1];
    } else {
        int p2c[2], c2p[2];
        if (pipe(p2c) != 0 || pipe(c2p) != 0) {
            perror("pipe");
            return 2;
        }
        p_tx = p2c[1];
        c_rx = p2c[0];
        c_tx = c2p[1];
        p_rx = c2p[0];
    }

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 2;
    }
    if (pid == 0) {
        if (is_unix) {
            close(p_tx);
        } else {
            close(p_tx);
            close(p_rx);
        }
        uint64_t req = 0;
        for (;;) {
            int rc = is_unix ? recv_unix(c_rx, &req) : read_full(c_rx, &req);
            if (rc != 0) break;
            uint64_t rep = req + 1;
            rc = is_unix ? send_unix(c_tx, rep) : write_full(c_tx, rep);
            if (rc != 0) break;
        }
        _exit(0);
    }

    if (is_unix) {
        close(c_tx);
    } else {
        close(c_tx);
        close(c_rx);
    }

    uint64_t start = now_ms();
    for (int r = 0; r < rounds; r++) {
        if (gap_ms > 0) sleep_ms(gap_ms);
        uint64_t t0 = now_ms();
        int rc = is_unix ? send_unix(p_tx, (uint64_t)r) : write_full(p_tx, (uint64_t)r);
        if (rc != 0) {
            fprintf(stderr, "send failed at round %d\n", r);
            kill(pid, SIGKILL);
            waitpid(pid, NULL, 0);
            return 2;
        }
        struct pollfd pfd = { p_rx, POLLIN, 0 };
        int pr;
        do {
            pr = poll(&pfd, 1, deadline_ms);
        } while (pr < 0 && errno == EINTR);
        if (pr == 0) {
            uint64_t elapsed = now_ms() - t0;
            printf("DEADLINE round=%d elapsed_ms=%llu\n", r, (unsigned long long)elapsed);
            fflush(stdout);
            kill(pid, SIGKILL);
            waitpid(pid, NULL, 0);
            return 1;
        }
        if (pr < 0) {
            perror("poll");
            kill(pid, SIGKILL);
            waitpid(pid, NULL, 0);
            return 2;
        }
        uint64_t rep = 0;
        rc = is_unix ? recv_unix(p_rx, &rep) : read_full(p_rx, &rep);
        if (rc != 0 || rep != (uint64_t)r + 1) {
            fprintf(stderr, "bad reply at round %d\n", r);
            kill(pid, SIGKILL);
            waitpid(pid, NULL, 0);
            return 2;
        }
    }

    if (is_unix) {
        close(p_tx);
    } else {
        close(p_tx);
        close(p_rx);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    uint64_t total = now_ms() - start;
    printf("OK rounds=%d total_ms=%llu\n", rounds, (unsigned long long)total);
    return 0;
}
