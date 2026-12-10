/* patina.h: Patina's SDK for C and C++, and the reference for the wire every other SDK speaks.
 *
 * One reserved system call carries everything:  syscall(PATINA_SYSCALL, op, ptr, len).
 * Outside Patina the kernel answers ENOSYS (a container may answer EPERM); the first call
 * learns that, and from then on every macro is a load and a branch. No build flag, no link.
 *
 *   PATINA_ALWAYS(cond, "label", detail)   invariant; a failure ends the run as `violation`
 *   PATINA_SOMETIMES(cond, "label")        should hold on some runs
 *   PATINA_REACHABLE("label")              should be reached on some runs
 *   PATINA_UNREACHABLE("label", detail)    must not be reached: reaching it is a violation
 *   PATINA_BUGGIFY("label")                fault point: 1 on seed-chosen evaluations (--faults buggify)
 *   PATINA_KNOB("label", def, lo, hi)      def, or a seed-chosen value in [lo, hi] (--faults buggify)
 *   PATINA_DELAY("label", max_ns)          maybe sleep a seeded virtual time (0: default range)
 *   patina_mark(label), patina_is_simulated()
 *   patina_control("partition a b")        a control call: 0, or -errno (below)
 *
 * Labels of the macros are string literals: each expansion declares its site in the ELF section
 * `patina_sites` (so a site never reached is still reported) and keeps one static byte, so a
 * passing assertion traps only the first time it is evaluated (a `sometimes` also the first
 * time it holds). `detail` is a `const char *` (or NULL), evaluated only when the call traps.
 * Needs GCC or Clang (statement expressions); C++ can include it. Not thread-safe beyond what Patina serialises;
 * natively, a race only repeats a no-op.
 *
 * Wire (proto::sdk in the Patina repository): payload = 32-byte header, label, text.
 *   0 u8 kind | 1 u8 cond | 2 u16 label_len | 4 u32 text_len | 8 i64 a | 16 i64 b | 24 i64 c
 * Ops 8 and 9 take no payload: compute points, made only by patina_compute.c (the hooks of a
 * program rebuilt with coverage flags):
 *   8 COMPUTE_HELLO  arg = version 1 | kinds << 8 (1 edge, 2 access, 4 compare) -> cell address
 *   9 COMPUTE_POINT  arg = 0: the cell reached 0 -> 0, the cell refilled
 * Op 10 CONTROL takes no header: the payload is the words, separated by blanks:
 *   partition A B                both directions between the machine sets A and B are cut
 *   partition --from A --to B    one direction: what A sends to B is held
 *   heal [A B | --from A --to B] heal those links; no sets: every scripted cut
 *   crash NAME                   crash machine NAME: what it had not synced may be lost,
 *                                its peers are not told (-EALREADY: it is down)
 *   kill NAME                    kill every process of machine NAME (-EALREADY: it is down)
 *   start NAME                   start machine NAME's command again (-EALREADY: it is up or
 *                                starting; -EAGAIN: past 64 boots)
 *   pause NAME                   freeze machine NAME (-EALREADY: paused; -EAGAIN: down
 *                                or starting)
 *   resume NAME                  let it run again (-EALREADY: not paused)
 *   clock NAME +90s              move machine NAME's realtime clock (+Ns, -Ns, +Nms, -Nms)
 *   settle [SECONDS]             end the seed's faults; return once every machine is ready
 *                                (past SECONDS, default 60, the run ends liveness); a signal
 *                                that interrupts the wait is handled and the wait goes on
 * A set is machine names joined by commas ("main" is the command after --), or "rest": every
 * machine the other set does not name. Answers: 0; -EPERM when a process outside main
 * calls; -ENOENT for an unknown machine; -EINVAL for other words
 * or a run without machines (but settle); -ENOSYS outside Patina.
 */
#ifndef PATINA_H
#define PATINA_H

#include <stdint.h>
#include <string.h>

#define PATINA_SYSCALL 0x7061
#define PATINA_VERSION 1
#define PATINA_HELLO_BUGGIFY (1L << 16)

enum { PATINA_OP_HELLO = 1, PATINA_OP_ASSERT, PATINA_OP_BUGGIFY, PATINA_OP_KNOB,
       PATINA_OP_DELAY, PATINA_OP_MARK, PATINA_OP_DECLARE, PATINA_OP_CONTROL = 10,
       PATINA_OP_EVENT = 11, PATINA_OP_REGISTER = 12,
       PATINA_OP_QUIET_BEGIN = 13, PATINA_OP_QUIET_END = 14 };
enum { PATINA_KIND_ALWAYS = 1, PATINA_KIND_SOMETIMES, PATINA_KIND_REACHABLE,
       PATINA_KIND_BUGGIFY, PATINA_KIND_KNOB, PATINA_KIND_DELAY, PATINA_KIND_UNREACHABLE,
       PATINA_KIND_EVENT = 8, PATINA_KIND_DEADLINE = 9 };

#define PATINA_NEVER 2 /* a point's answer: no, and never in this run */
#define PATINA_LABEL_MAX 255
#define PATINA_TEXT_MAX 4096

/* Site byte bits: reported evaluated, reported held, point never fires. */
#define PATINA__EVAL 1
#define PATINA__HELD 2
#define PATINA__NEVER 4

/* Place SDK helpers in a dedicated non-inlined section that Patina's rewriter skips so
 * observation calls never perturb the deterministic compute-point schedule. */
#if defined(__linux__) && (defined(__GNUC__) || defined(__clang__))
#define PATINA__SDK_FN __attribute__((noinline, unused, section(".patina_sdk")))
#elif defined(__GNUC__) || defined(__clang__)
#define PATINA__SDK_FN __attribute__((unused))
#else
#define PATINA__SDK_FN
#endif

/* 0: not asked yet; 1: under Patina; 2: not. Shared by every translation unit. */
__attribute__((weak)) int patina__state;
__attribute__((weak)) int patina__buggify;

static PATINA__SDK_FN long patina__sys(long op, const void *p, unsigned long len) {
#if defined(__x86_64__) && defined(__linux__)
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"((long)PATINA_SYSCALL), "D"(op), "S"(p), "d"(len)
                     : "rcx", "r11", "memory");
    return r;
#elif defined(__aarch64__) && defined(__linux__)
    register long x8 __asm__("x8") = PATINA_SYSCALL;
    register long x0 __asm__("x0") = op;
    register const void *x1 __asm__("x1") = p;
    register unsigned long x2 __asm__("x2") = len;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
#else
    (void)op; (void)p; (void)len;
    return -38;
#endif
}

/* In-section byte loops (compiler barrier prevents lowering to libc strlen/memcpy calls). */
static PATINA__SDK_FN size_t patina__strlen(const char *s, size_t max) {
    size_t n = 0;
    while (n < max && s[n] != '\0') {
        n++;
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(n) :: "memory");
#endif
    }
    return n;
}

static PATINA__SDK_FN void patina__memcpy(void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    for (size_t i = 0; i < n; i++) {
        d[i] = s[i];
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(i) :: "memory");
#endif
    }
}

static PATINA__SDK_FN int patina__hello(void) {
    long r = patina__sys(PATINA_OP_HELLO, 0, 0);
    int ok = r >= 0 && (r & 0xffff) == PATINA_VERSION;
    if (r >= 0 && !ok) {
#if defined(__x86_64__) && defined(__linux__)
        static const char m[] = "patina: unknown SDK protocol version; the SDK is inert\n";
        long w;
        __asm__ volatile("syscall" : "=a"(w) : "a"(1L), "D"(2L), "S"(m), "d"(sizeof m - 1)
                         : "rcx", "r11", "memory");
        (void)w;
#elif defined(__aarch64__) && defined(__linux__)
        static const char m[] = "patina: unknown SDK protocol version; the SDK is inert\n";
        register long x8 __asm__("x8") = 64; /* write */
        register long x0 __asm__("x0") = 2;
        register const char *x1 __asm__("x1") = m;
        register unsigned long x2 __asm__("x2") = sizeof m - 1;
        __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
#endif
    }
    patina__buggify = ok && (r & PATINA_HELLO_BUGGIFY) != 0;
    patina__state = ok ? 1 : 2;
    return ok;
}

static inline int patina_is_simulated(void) {
    if (__builtin_expect(patina__state == 0, 0))
        return patina__hello();
    return patina__state == 1;
}

/* Suspend / resume Patina's compute-point cell while formatting observation payloads (e.g.
 * snprintf) so instrumentation never perturbs the deterministic schedule. Nestable. */
static PATINA__SDK_FN void patina_quiet_begin(void) {
    if (patina_is_simulated())
        patina__sys(PATINA_OP_QUIET_BEGIN, 0, 0);
}

static PATINA__SDK_FN void patina_quiet_end(void) {
    if (patina__state == 1)
        patina__sys(PATINA_OP_QUIET_END, 0, 0);
}

/* One call: header, label, text. Returns the answer, or -errno. `a` is read back (a knob). */
static PATINA__SDK_FN long patina__call(long op, int kind, int cond, const char *label,
                                        const char *text, int64_t *a, int64_t b, int64_t c) {
    unsigned char buf[32 + PATINA_LABEL_MAX + PATINA_TEXT_MAX];
    size_t ll = patina__strlen(label, PATINA_LABEL_MAX);
    size_t tl = text ? patina__strlen(text, PATINA_TEXT_MAX + 1) : 0;
    if (tl > PATINA_TEXT_MAX) { /* cut on a UTF-8 character boundary */
        tl = PATINA_TEXT_MAX;
        while (tl > 0 && ((unsigned char)text[tl] & 0xC0) == 0x80) tl--;
    }
    int64_t w[3] = {a ? *a : 0, b, c};
    uint16_t l16 = (uint16_t)ll;
    uint32_t t32 = (uint32_t)tl;
    buf[0] = (unsigned char)kind;
    buf[1] = (unsigned char)(cond != 0);
    patina__memcpy(buf + 2, &l16, 2);
    patina__memcpy(buf + 4, &t32, 4);
    patina__memcpy(buf + 8, w, 24);
    patina__memcpy(buf + 32, label, ll);
    if (tl) patina__memcpy(buf + 32 + ll, text, tl);
    long r = patina__sys(op, buf, 32 + ll + tl);
    if (a && r == 0) patina__memcpy(a, buf + 8, 8);
    return r;
}

static PATINA__SDK_FN void patina__assert(unsigned char *site, int kind, int cond,
                                          const char *label, const char *detail) {
    if (!patina_is_simulated()) return;
    *site |= PATINA__EVAL | (cond ? PATINA__HELD : 0);
    patina__call(PATINA_OP_ASSERT, kind, cond, label, cond ? 0 : detail, 0, 0, 0);
}

static PATINA__SDK_FN int patina__point(unsigned char *site, int op, int kind, const char *label,
                                        int64_t a) {
    if (!patina_is_simulated() || !patina__buggify || (*site & PATINA__NEVER)) return 0;
    long r = patina__call(op, kind, 0, label, 0, &a, 0, 0);
    if (r == PATINA_NEVER) *site |= PATINA__NEVER;
    return r == 1;
}

static PATINA__SDK_FN int64_t patina__knob(const char *label, int64_t def, int64_t lo, int64_t hi) {
    if (!patina_is_simulated() || !patina__buggify) return def;
    int64_t v = def;
    return patina__call(PATINA_OP_KNOB, PATINA_KIND_KNOB, 0, label, 0, &v, lo, hi) == 0 ? v : def;
}

/* A named point in the run's log. */
static PATINA__SDK_FN void patina_mark(const char *label) {
    if (patina_is_simulated())
        patina__call(PATINA_OP_MARK, PATINA_KIND_REACHABLE, 0, label, 0, 0, 0, 0);
}

/* Emit a structured observation event into boundary.log for host-side rule evaluation
 * (`--rules rules.yaml`). `event_type` is a dotted event name (e.g. "wal.commit");
 * `json_attrs` is a JSON object string (or NULL / "{}"). */
static PATINA__SDK_FN void patina_event(const char *event_type, const char *json_attrs) {
    if (patina_is_simulated())
        patina__call(PATINA_OP_EVENT, PATINA_KIND_EVENT, 0, event_type,
                     json_attrs ? json_attrs : "{}", 0, 0, 0);
}

static PATINA__SDK_FN const char *patina__kind_name(int kind) {
    switch (kind) {
    case PATINA_KIND_ALWAYS:      return "always";
    case PATINA_KIND_SOMETIMES:
    case PATINA_KIND_REACHABLE:   return "sometimes";
    case PATINA_KIND_UNREACHABLE: return "unreachable";
    case PATINA_KIND_DEADLINE:    return "deadline";
    default:                      return 0;
    }
}

/* Check whether `hay` (length `hlen`) contains the literal `"kind"` key. */
static PATINA__SDK_FN int patina__has_kind_key(const char *hay, size_t hlen) {
    static const char needle[] = "\"kind\"";
    const size_t nlen = 6;
    if (hlen < nlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        size_t j = 0;
        while (j < nlen && hay[i + j] == needle[j]) j++;
        if (j == nlen) return 1;
    }
    return 0;
}

/* Register an inline rule in boundary.log for host-side evaluation. Automatically backfills
 * `"kind":"<name>"` from `kind` when `json_attrs` is NULL, empty, or omits `"kind"`. */
static PATINA__SDK_FN void patina_register(int kind, const char *id, const char *json_attrs) {
    if (!patina_is_simulated()) return;
    const char *kname = patina__kind_name(kind);
    if (!kname) {
        patina__call(PATINA_OP_REGISTER, kind, 0, id, json_attrs ? json_attrs : "{}", 0, 0, 0);
        return;
    }
    size_t alen = json_attrs ? patina__strlen(json_attrs, PATINA_TEXT_MAX) : 0;
    if (alen > 0 && patina__has_kind_key(json_attrs, alen)) {
        patina__call(PATINA_OP_REGISTER, kind, 0, id, json_attrs, 0, 0, 0);
        return;
    }
    /* Build `{"kind":"<kname>"...}` on the stack without libc snprintf/strstr calls. */
    char buf[PATINA_TEXT_MAX + 1];
    size_t pos = 0;
    static const char pfx[] = "{\"kind\":\"";
    patina__memcpy(buf + pos, pfx, sizeof pfx - 1);
    pos += sizeof pfx - 1;
    size_t klen = patina__strlen(kname, 32);
    patina__memcpy(buf + pos, kname, klen);
    pos += klen;
    buf[pos++] = '"';
    if (alen > 0 && json_attrs[0] == '{') {
        size_t rest = 1;
        while (rest < alen && (json_attrs[rest] == ' ' || json_attrs[rest] == '\t' ||
                               json_attrs[rest] == '\r' || json_attrs[rest] == '\n'))
            rest++;
        if (rest < alen && json_attrs[rest] != '}') {
            buf[pos++] = ',';
            size_t tail = alen - rest;
            if (pos + tail > PATINA_TEXT_MAX) tail = PATINA_TEXT_MAX - pos;
            patina__memcpy(buf + pos, json_attrs + rest, tail);
            pos += tail;
        } else {
            buf[pos++] = '}';
        }
    } else {
        buf[pos++] = '}';
    }
    buf[pos] = '\0';
    patina__call(PATINA_OP_REGISTER, kind, 0, id, buf, 0, 0, 0);
}

/* A control call (the words above). Unlike the macros it is a call each time. */
static PATINA__SDK_FN long patina_control(const char *words) {
    if (!patina_is_simulated()) return -38;
    size_t n = patina__strlen(words, PATINA_TEXT_MAX + 1);
    if (n > PATINA_TEXT_MAX) return -22;
    long r;
    /* -EINTR: a signal ended settle's wait (its handler has run); ask again. */
    while ((r = patina__sys(PATINA_OP_CONTROL, words, n)) == -4) {}
    return r;
}

#define PATINA__STR2(x) #x
#define PATINA__STR(x) PATINA__STR2(x)
#define PATINA__LOC __FILE__ ":" PATINA__STR(__LINE__)

/* The site's record in `patina_sites`: 0xb7, kind, label length, location length, label,
 * location. No pointers, so it needs no relocation; the runtime reads it from the file. C only:
 * C++ cannot initialise an array with a string literal minus its NUL, so C++ sites are not
 * declared ahead. */
#if defined(__has_attribute)
#if __has_attribute(nonstring)
#define PATINA__NONSTRING __attribute__((nonstring))
#endif
#endif
#ifndef PATINA__NONSTRING
#define PATINA__NONSTRING
#endif
#ifdef __cplusplus
#define PATINA__SITE(kind, label)                                                              \
    static_assert(sizeof(label) > 1 && sizeof(label) - 1 <= PATINA_LABEL_MAX,                  \
                  "a Patina label is a string literal of 1 to 255 bytes")
#else
#define PATINA__SITE(kind, label)                                                              \
    _Static_assert(sizeof(label) > 1 && sizeof(label) - 1 <= PATINA_LABEL_MAX,                 \
                   "a Patina label is a string literal of 1 to 255 bytes");                    \
    _Static_assert(sizeof(PATINA__LOC) - 1 <= 255, "source path too long for a site record"); \
    __attribute__((used, section("patina_sites"))) static const struct {                      \
        unsigned char h[4];                                                                    \
        char l[sizeof(label) - 1] PATINA__NONSTRING;                                           \
        char s[sizeof(PATINA__LOC) - 1] PATINA__NONSTRING;                                     \
    } patina__rec = {{0xb7, kind, sizeof(label) - 1, sizeof(PATINA__LOC) - 1}, label, PATINA__LOC}
#endif

#define PATINA_ALWAYS(cond, label, detail)                                                     \
    do {                                                                                       \
        PATINA__SITE(PATINA_KIND_ALWAYS, label);                                               \
        static unsigned char patina__b;                                                        \
        int patina__c = !!(cond);                                                              \
        if (__builtin_expect(!patina__c || !(patina__b & PATINA__EVAL), 0) && patina__state != 2) \
            patina__assert(&patina__b, PATINA_KIND_ALWAYS, patina__c, label, (detail));        \
    } while (0)

#define PATINA_UNREACHABLE(label, detail)                                                      \
    do {                                                                                       \
        PATINA__SITE(PATINA_KIND_UNREACHABLE, label);                                          \
        static unsigned char patina__b;                                                        \
        if (patina__state != 2)                                                                \
            patina__assert(&patina__b, PATINA_KIND_UNREACHABLE, 0, label, (detail));           \
    } while (0)

#define PATINA_SOMETIMES(cond, label)                                                          \
    do {                                                                                       \
        PATINA__SITE(PATINA_KIND_SOMETIMES, label);                                            \
        static unsigned char patina__b;                                                        \
        int patina__c = !!(cond);                                                              \
        if (__builtin_expect(!(patina__b & (patina__c ? PATINA__HELD : PATINA__EVAL)), 0) &&   \
            patina__state != 2)                                                                \
            patina__assert(&patina__b, PATINA_KIND_SOMETIMES, patina__c, label, 0);            \
    } while (0)

#define PATINA_REACHABLE(label)                                                                \
    do {                                                                                       \
        PATINA__SITE(PATINA_KIND_REACHABLE, label);                                            \
        static unsigned char patina__b;                                                        \
        if (__builtin_expect(!(patina__b & PATINA__EVAL), 0) && patina__state != 2)            \
            patina__assert(&patina__b, PATINA_KIND_REACHABLE, 1, label, 0);                    \
    } while (0)

#define PATINA__POINT(op, kind, label, a)                                                      \
    __extension__({                                                                            \
        PATINA__SITE(kind, label);                                                             \
        static unsigned char patina__b;                                                        \
        patina__state == 2 ? 0 : patina__point(&patina__b, op, kind, label, (a));              \
    })

#define PATINA_BUGGIFY(label) PATINA__POINT(PATINA_OP_BUGGIFY, PATINA_KIND_BUGGIFY, label, -1)
#define PATINA_DELAY(label, max_ns)                                                            \
    PATINA__POINT(PATINA_OP_DELAY, PATINA_KIND_DELAY, label, (int64_t)(max_ns))

#define PATINA_KNOB(label, def, lo, hi)                                                        \
    __extension__({                                                                            \
        PATINA__SITE(PATINA_KIND_KNOB, label);                                                 \
        patina__state == 2 ? (int64_t)(def) : patina__knob(label, (def), (lo), (hi));          \
    })

#define PATINA_QUIET_BEGIN() patina_quiet_begin()
#define PATINA_QUIET_END() patina_quiet_end()

/* Format a JSON payload via snprintf inside a Patina quiet region and emit an observation
 * event without perturbing the deterministic schedule. Callers must include <stdio.h>. */
#define PATINA_EVENTF(label, ...)                                                              \
    do {                                                                                       \
        if (__builtin_expect(patina__state != 2, 0) && patina_is_simulated()) {                \
            char patina__ebuf[PATINA_TEXT_MAX + 1];                                            \
            patina_quiet_begin();                                                              \
            int patina__en = snprintf(patina__ebuf, sizeof patina__ebuf, __VA_ARGS__);         \
            if (patina__en < 0) patina__ebuf[0] = '\0';                                        \
            patina_event((label), patina__ebuf);                                               \
            patina_quiet_end();                                                                \
        }                                                                                      \
    } while (0)

#endif
