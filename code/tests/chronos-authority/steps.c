/* Preloaded into one `brokerd`: names the steps it takes on its audit log and its record files, writes them down, and
 * places the faults a scenario names there. It changes nothing else of what the process does. See README.md.
 *
 * `broker` starts brokerd with its own environment, so the library is loaded into both; it acts only in brokerd, and
 * takes itself out of the environment there, so that nothing brokerd starts has it.
 *
 * CHRONOS_DIR holds
 *   plan      what to do, read again at every step, one entry a line, times in ns of CLOCK_MONOTONIC:
 *               strike ID kill|slow before|after STEP FROM LENGTH     once, at the first such step since FROM
 *               log-down ID FROM UNTIL                                every row that comes then is refused: ENOSPC
 *               records-down ID FROM UNTIL                            every record file that is written then: ENOSPC
 *               outputs LENGTH                                        a MiB of a declared output takes that long to read
 *               server LENGTH                                         an MCP server's program takes that long to open, once
 *               lie WORD                                              for check_harness.py only: do not do what is said
 *             A STEP is one that a command of the scenario takes. The rows of MCP servers are none, and neither is what a
 *             daemon writes into its files while it starts.
 *   events    what happened, one line each: TIME PID WORD ...
 *   last-row  the number of the newest row that was let through
 *   struck-ID made when that strike happens, so that a second brokerd does not repeat it
 *
 * A row is known by its content: a page of the write-ahead log that holds a row of the `events` table with a number
 * higher than any before. A row that is refused never reaches the log, and SQLite takes its transaction back.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define PAGE 4096
#define MIB (1 << 20)
#define FDS 4096

enum kind { OTHER, WAL, OUTPUT };

static char dir[3800];
static int active;
static pid_t self;
static unsigned char kinds[FDS];
static long long bytes_read[FDS], read_since[FDS], pace[FDS];
static char output[FDS][32];
/* Whether this process has let the row of a revocation through: only then does it write the file for a command. */
static int revokes;

struct row {
    long long number;
    char kind[40], session[40], agent[64];
};
/* The rows this thread has written and not yet synced. */
static __thread struct row unsynced[64];
static __thread int unsynced_rows;

static int (*real_open)(const char *, int, ...);
static int (*real_openat)(int, const char *, int, ...);
static ssize_t (*real_pwrite)(int, const void *, size_t, off64_t);
static ssize_t (*real_read)(int, void *, size_t);
static int (*real_close)(int);
static int (*real_fsync)(int);
static int (*real_rename)(const char *, const char *);

#define REAL(f, name) \
    if (!f) *(void **)&f = dlsym(RTLD_NEXT, name)

static long long now(void) {
    struct timespec t;
    syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

static int in_dir(const char *name, int flags) {
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    return (int)syscall(SYS_openat, AT_FDCWD, path, flags | O_CLOEXEC, 0600);
}

/* One line in one write, so a kill never leaves half of it. */
__attribute__((format(printf, 1, 2))) static void event(const char *format, ...) {
    char line[512];
    int n = snprintf(line, sizeof line, "%lld %d ", now(), (int)self);
    va_list args;
    va_start(args, format);
    n += vsnprintf(line + n, sizeof line - n - 1, format, args);
    va_end(args);
    if (n > (int)sizeof line - 2) n = sizeof line - 2;
    line[n++] = '\n';
    int fd = in_dir("events", O_WRONLY | O_APPEND | O_CREAT);
    if (fd < 0 || syscall(SYS_write, fd, line, n) != n) abort();
    syscall(SYS_close, fd);
}

/* The plan as it is now; empty before the scenario begins. */
static char *plan(char *text, size_t size) {
    int fd = in_dir("plan", O_RDONLY);
    long n = fd < 0 ? 0 : syscall(SYS_read, fd, text, size - 1);
    if (fd >= 0) syscall(SYS_close, fd);
    text[n < 0 ? 0 : n] = 0;
    return text;
}

static int lies(const char *text, const char *word) {
    char line[64];
    snprintf(line, sizeof line, "lie %s\n", word);
    return strstr(text, line) != NULL;
}

static int ends(const char *path, const char *end) {
    size_t n = strlen(path), m = strlen(end);
    return n >= m && !strcmp(path + n - m, end);
}

static void wait_ns(long long length) {
    struct timespec t = {length / 1000000000LL, length % 1000000000LL};
    while (length > 0 && nanosleep(&t, &t) && errno == EINTR) {}
}

/* Whether this is the first time, for every brokerd of the run together. */
static int first(const char *id) {
    char mark[48];
    snprintf(mark, sizeof mark, "struck-%s", id);
    int fd = in_dir(mark, O_WRONLY | O_CREAT | O_EXCL);
    if (fd >= 0) syscall(SYS_close, fd);
    return fd >= 0;
}

/* A step is about to be taken, or was: strikes if a fault is due there. check_harness.py has it called elsewhere. For a
 * step on the log, `number` and `agent` say which row it is; for one on a file they are 0 and "-". */
static void strike(const char *side, const char *step, long long number, const char *agent) {
    char text[4096], *rest = text;
    plan(text, sizeof text);
    int shorter = lies(text, "short"), longer = lies(text, "long"), second = lies(text, "second");
    if (lies(text, "nothing")) return;
    /* An MCP server is started by the path of its program. */
    if (ends(agent, "/chronos-server") && !lies(text, "any-row")) return;
    if (!strcmp(step, "store-book") && !revokes && !lies(text, "any-store")) return;
    for (char *line; (line = strsep(&rest, "\n"));) {
        char id[32], what[8], when[8], name[32];
        long long from, length;
        if (sscanf(line, "strike %31s %7s %7s %31s %lld %lld", id, what, when, name, &from, &length) != 6) continue;
        if (strcmp(when, side) || strcmp(name, step) || now() < from) continue;
        static long long passed;
        if (second) {
            if (!passed) passed = number;
            if (passed == number) continue;
        }
        if (!first(id)) continue;
        event("struck %s %s %s %lld %s", id, side, step, number, agent);
        if (!strcmp(what, "kill")) {
            syscall(SYS_kill, self, SIGKILL);
            for (;;) pause();
        }
        wait_ns(shorter ? length / 10 : longer ? length * 3 : length);
        event("went-on %s", id);
    }
}

/* Whether writes of this sort are refused now. */
static int down(const char *sort) {
    char text[4096], *rest = text;
    plan(text, sizeof text);
    for (char *line; (line = strsep(&rest, "\n"));) {
        char word[16], id[32];
        long long from, until, t = now();
        if (sscanf(line, "%15s %31s %lld %lld", word, id, &from, &until) == 4 && !strcmp(word, sort) && from <= t && t < until)
            return 1;
    }
    return 0;
}

static long long length_of(const char *sort) {
    char text[4096], *rest = text;
    plan(text, sizeof text);
    for (char *line; (line = strsep(&rest, "\n"));) {
        char word[16], more;
        long long length;
        if (sscanf(line, "%15s %lld %c", word, &length, &more) == 2 && !strcmp(word, sort)) return length;
    }
    return 0;
}

/* Whether check_harness.py wants this lie. */
static int lying(const char *word) {
    char text[4096];
    return lies(plan(text, sizeof text), word);
}

/* ------------------------------------------------------------------------------------------------- the audit log */

static size_t varint(const unsigned char *p, const unsigned char *end, uint64_t *v) {
    *v = 0;
    for (size_t i = 0; i < 9 && p + i < end; i++) {
        if (i == 8) {
            *v = *v << 8 | p[i];
            return 9;
        }
        *v = *v << 7 | (p[i] & 127);
        if (!(p[i] & 128)) return i + 1;
    }
    return 0;
}

static long long last_row(long long set) {
    long long last = 0;
    int fd = in_dir("last-row", O_RDWR | O_CREAT);
    if (fd < 0) abort();
    if (syscall(SYS_pread64, fd, &last, sizeof last, 0L) != sizeof last) last = 0;
    if (set && syscall(SYS_pwrite64, fd, &set, sizeof set, 0L) != sizeof set) abort();
    syscall(SYS_close, fd);
    return last;
}

static void copy(char *to, size_t size, const unsigned char *from, size_t n) {
    if (n > size - 1) n = size - 1;
    for (size_t i = 0; i < n; i++) to[i] = from[i] > ' ' && from[i] < 127 ? (char)from[i] : '?';
    to[n] = 0;
}

/* The row in cell `i` of a leaf page, if the page is one of `events`. */
static int row_at(const unsigned char *page, int i, struct row *row) {
    const unsigned char *end = page + PAGE, *p = page + 8 + 2 * i;
    p = page + (p[0] << 8 | p[1]);
    uint64_t payload, number, header, types[8];
    size_t n;
    if (!(n = varint(p, end, &payload))) return 0;
    p += n;
    if (!(n = varint(p, end, &number))) return 0;
    p += n;
    if (!(n = varint(p, end, &header)) || p + header > end) return 0;
    const unsigned char *types_end = p + header, *value = types_end;
    p += n;
    int columns = 0;
    for (; columns < 8 && p < types_end; columns++) {
        if (!(n = varint(p, types_end, &types[columns]))) return 0;
        p += n;
    }
    /* seq is the row's number and NULL here; ts and kind are text; body, prev and hash are blobs. */
    int text[] = {1, 2};
    if (columns != 8 || p != types_end || types[0] != 0) return 0;
    for (int t = 0; t < 2; t++)
        if (types[text[t]] < 13 || !(types[text[t]] & 1)) return 0;
    for (int c = 5; c < 8; c++)
        if (types[c] < 12 || types[c] & 1) return 0;
    const unsigned char *column[8];
    for (int c = 0; c < 8; c++) {
        column[c] = value;
        value += types[c] >= 12 ? (types[c] - 12) / 2 : 0;
        if (c < 5 && value > end) return 0;
    }
    row->number = (long long)number;
    copy(row->kind, sizeof row->kind, column[2], (types[2] - 13) / 2);
    if (types[3] >= 13) copy(row->session, sizeof row->session, column[3], (types[3] - 13) / 2);
    else strcpy(row->session, "-");
    static const char agent[] = "{\"agent\":\"";
    strcpy(row->agent, "-");
    if (column[5] + sizeof agent + sizeof row->agent < end && !memcmp(column[5], agent, sizeof agent - 1)) {
        const unsigned char *from = column[5] + sizeof agent - 1, *quote = memchr(from, '"', sizeof row->agent);
        if (quote) copy(row->agent, sizeof row->agent, from, quote - from);
    }
    return 1;
}

static const char *step_of(const char *kind) {
    static const char *const steps[][2] = {
        {"session.start", "start-row"},      {"session.ready", "ready-row"},      {"session.stop", "stop-row"},
        {"launch_refused", "refuse-row"},    {"session.revoked", "revoke-row"},   {"capability.revoked", "revoke-row"},
        {"lease.renewed", "renew-row"},      {"approval.granted", "grant-row"},
    };
    for (size_t i = 0; i < sizeof steps / sizeof *steps; i++)
        if (!strcmp(steps[i][0], kind)) return steps[i][1];
    return "other-row";
}

/* A page goes to the write-ahead log. Returns 1 if it must be refused. */
static int rows(const unsigned char *page) {
    if (page[0] != 0x0d) return 0;
    int cells = page[3] << 8 | page[4], refuse = 0;
    if (cells > (PAGE - 8) / 2) return 0;
    long long last = last_row(0), newest = last;
    for (int i = 0; i < cells; i++) {
        struct row row;
        if (!row_at(page, i, &row) || row.number <= last) continue;
        const char *step = step_of(row.kind);
        if (lying("next-row")) {
            /* The fault named for a ready row strikes at the start row. */
            if (!strcmp(step, "start-row")) strike("before", "ready-row", row.number, row.agent);
        } else if (lying("late-row")) {
            /* Struck once the row is synced. */
        } else {
            strike("before", step, row.number, row.agent);
        }
        if (down("log-down")) {
            event("refused %s %lld %s %s %s", step, row.number, row.kind, row.session, row.agent);
            refuse = !lying("not-refused");
        } else {
            event("row %s %lld %s %s %s", step, row.number, row.kind, row.session, row.agent);
            if (!strcmp(step, "revoke-row")) revokes = 1;
            if (unsynced_rows == sizeof unsynced / sizeof *unsynced) event("too-many-rows");
            else unsynced[unsynced_rows++] = row;
        }
        newest = row.number > newest ? row.number : newest;
    }
    if (refuse) unsynced_rows = 0;
    else if (newest > last) last_row(newest);
    return refuse;
}

/* -------------------------------------------------------------------------------------------------- the files */

static const char *record_step(const char *path, const char *more) {
    static const char *const files[][2] = {
        {"/state/session-revocations.json", "store-book"},
        {"/state/capabilities.json", "store-book"},
        {"/state/fences.json", "claim-fence"},
    };
    for (size_t i = 0; i < sizeof files / sizeof *files; i++) {
        char name[64];
        snprintf(name, sizeof name, "%s%s", files[i][0], more);
        if (ends(path, name)) return files[i][1];
    }
    return NULL;
}

/* Before a file is opened. Returns 1 if that must fail. */
static int opening(const char *path, int flags) {
    const char *step = active && (flags & O_ACCMODE) != O_RDONLY ? record_step(path, ".tmp") : NULL;
    if (active && ends(path, "/chronos-server") && length_of("server") && first("server")) {
        event("server-opened");
        wait_ns(length_of("server"));
        event("server-went-on");
    }
    if (!step) return 0;
    if (!lying("late-file")) strike("before", step, 0, "-");
    if (down("records-down")) {
        event("refused %s", step);
        if (!lying("not-refused")) {
            errno = ENOSPC;
            return 1;
        }
    }
    return 0;
}

static int is_output(const char *path) {
    const char *name = strrchr(path, '/');
    return !strncmp(name ? name + 1 : path, "chronos-output-", 15);
}

static int opened(const char *path, int fd) {
    if (active && fd >= 0 && fd < FDS) {
        int kept = errno;
        kinds[fd] = ends(path, "/state/audit.db-wal") ? WAL : is_output(path) ? OUTPUT : OTHER;
        if (kinds[fd] == OUTPUT) {
            bytes_read[fd] = 0;
            read_since[fd] = now();
            pace[fd] = lying("unpaced") ? 0 : length_of("outputs");
            snprintf(output[fd], sizeof output[fd], "%s", strrchr(path, '/') ? strrchr(path, '/') + 1 : path);
            event("reading %s", output[fd]);
        }
        errno = kept;
    }
    return fd;
}

#define MODE \
    mode_t mode = 0; \
    if (flags & (O_CREAT | O_TMPFILE)) { \
        va_list args; \
        va_start(args, flags); \
        mode = va_arg(args, mode_t); \
        va_end(args); \
    }

int open64(const char *path, int flags, ...) {
    MODE
    REAL(real_open, "open64");
    return opening(path, flags) ? -1 : opened(path, real_open(path, flags, mode));
}

int open(const char *path, int flags, ...) {
    MODE
    REAL(real_open, "open64");
    return opening(path, flags) ? -1 : opened(path, real_open(path, flags, mode));
}

int openat64(int at, const char *path, int flags, ...) {
    MODE
    REAL(real_openat, "openat64");
    return opening(path, flags) ? -1 : opened(path, real_openat(at, path, flags, mode));
}

int openat(int at, const char *path, int flags, ...) {
    MODE
    REAL(real_openat, "openat64");
    return opening(path, flags) ? -1 : opened(path, real_openat(at, path, flags, mode));
}

int close(int fd) {
    REAL(real_close, "close");
    if (active && fd >= 0 && fd < FDS) {
        if (kinds[fd] == OUTPUT) event("read-until %s %lld closed", output[fd], bytes_read[fd]);
        kinds[fd] = OTHER;
    }
    return real_close(fd);
}

ssize_t pwrite64(int fd, const void *data, size_t n, off64_t at) {
    REAL(real_pwrite, "pwrite64");
    if (active && fd >= 0 && fd < FDS && kinds[fd] == WAL && n == PAGE && rows(data)) {
        errno = ENOSPC;
        return -1;
    }
    return real_pwrite(fd, data, n, at);
}

int fsync(int fd) {
    REAL(real_fsync, "fsync");
    int result = real_fsync(fd), kept = errno;
    if (active && fd >= 0 && fd < FDS && kinds[fd] == WAL && unsynced_rows) {
        int n = unsynced_rows;
        unsynced_rows = 0;
        for (int i = 0; i < n; i++) {
            const char *step = step_of(unsynced[i].kind);
            strike("after", step, unsynced[i].number, unsynced[i].agent);
            if (lying("late-row")) strike("before", step, unsynced[i].number, unsynced[i].agent);
        }
    }
    errno = kept;
    return result;
}

int rename(const char *from, const char *to) {
    REAL(real_rename, "rename");
    int result = real_rename(from, to), kept = errno;
    const char *step = active ? record_step(to, "") : NULL;
    if (step && !result) {
        event("stored %s", step);
        if (lying("late-file")) strike("before", step, 0, "-");
        strike("after", step, 0, "-");
    }
    errno = kept;
    return result;
}

/* A declared output is read no faster than its pace, and what was read is written down for every MiB. */
ssize_t read(int fd, void *data, size_t n) {
    REAL(real_read, "read");
    ssize_t got = real_read(fd, data, n);
    if (active && fd >= 0 && fd < FDS && kinds[fd] == OUTPUT && got > 0) {
        int kept = errno;
        long long before = bytes_read[fd] / MIB;
        bytes_read[fd] += got;
        if (bytes_read[fd] / MIB != before) {
            wait_ns(read_since[fd] + bytes_read[fd] / MIB * pace[fd] - now());
            event("read-until %s %lld", output[fd], bytes_read[fd]);
        }
        errno = kept;
    }
    return got;
}

__attribute__((constructor)) static void begin(void) {
    char exe[4096];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    const char *where = getenv("CHRONOS_DIR");
    if (n < 0 || !where) return;
    exe[n] = 0;
    if (!ends(exe, "/brokerd")) return;
    snprintf(dir, sizeof dir, "%s", where);
    self = getpid();
    unsetenv("LD_PRELOAD");
    unsetenv("CHRONOS_DIR");
    event("daemon");
    active = 1;
}
