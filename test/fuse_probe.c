/* Synthetic, read-only mount. A test pipe supplies decisions, never passwords. */
#define FUSE_USE_VERSION 31
#include <fuse.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/timerfd.h>
#include <sys/eventfd.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "../src/read_gate.h"

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static struct read_gate gate = {.window_ms = 2000};
static int expiry, done;
static pthread_t worker;

static uint64_t now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_BOOTTIME, &t)) _exit(2);
    return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* splice can use cached pages even for a direct_io handle on WSL2.
 * Invalidate outside the FUSE request and without holding the vault lock. */
static void *expire_pages(void *arg) {
    struct pollfd events[] = {{done, POLLIN, 0}, {expiry, POLLIN, 0}};
    for (;;) {
        if (poll(events, 2, -1) < 0) {
            if (errno == EINTR) continue;
            _exit(3);
        }
        if (events[0].revents) return NULL;
        uint64_t ticks;
        if (read(expiry, &ticks, sizeof ticks) != sizeof ticks) continue;
        pthread_mutex_lock(&lock);
        bool expired = now_ms() - gate.opened_at >= gate.window_ms;
        if (expired && gate.open) gate_lock(&gate);
        pthread_mutex_unlock(&lock);
        if (expired) {
            int a = fuse_invalidate_path(arg, "/alpha");
            int b = fuse_invalidate_path(arg, "/bravo");
            if ((a && a != -ENOENT) || (b && b != -ENOENT)) _exit(4);
        }
    }
}

static void *start(struct fuse_conn_info *conn, struct fuse_config *cfg) {
    (void)conn;
    cfg->remember = -1;
    expiry = timerfd_create(CLOCK_BOOTTIME, TFD_CLOEXEC | TFD_NONBLOCK);
    done = eventfd(0, EFD_CLOEXEC);
    if (expiry < 0 || done < 0 ||
        pthread_create(&worker, NULL, expire_pages, fuse_get_context()->fuse)) _exit(5);
    return NULL;
}

static void stop(void *data) {
    (void)data;
    if (eventfd_write(done, 1)) _exit(6);
    pthread_join(worker, NULL);
    close(expiry);
    close(done);
}

static const char *body(const char *path) {
    if (!strcmp(path, "/alpha")) return "synthetic alpha\n";
    if (!strcmp(path, "/bravo")) return "synthetic bravo\n";
    return NULL;
}

static int attributes(const char *path, struct stat *st, struct fuse_file_info *fi) {
    (void)fi;
    memset(st, 0, sizeof *st);
    st->st_uid = getuid();
    st->st_gid = getgid();
    if (!strcmp(path, "/")) {
        st->st_mode = S_IFDIR | 0500;
        st->st_nlink = 2;
    } else {
        const char *s = body(path);
        if (!s) return -ENOENT;
        st->st_mode = S_IFREG | 0400;
        st->st_nlink = 1;
        st->st_size = strlen(s);
    }
    return 0;
}

static int listing(const char *path, void *buf, fuse_fill_dir_t fill, off_t off,
                   struct fuse_file_info *fi, enum fuse_readdir_flags flags) {
    (void)off; (void)fi; (void)flags;
    if (strcmp(path, "/")) return -ENOTDIR;
    const char *names[] = {".", "..", "alpha", "bravo"};
    for (size_t i = 0; i < 4; ++i)
        if (fill(buf, names[i], NULL, 0, 0)) break;
    return 0;
}

static int open_file(const char *path, struct fuse_file_info *fi) {
    if (!body(path)) return -ENOENT;
    if ((fi->flags & O_ACCMODE) != O_RDONLY) return -EROFS;
    fi->direct_io = 1;
    fi->keep_cache = 0;
    return 0;
}

static int read_file(const char *path, char *buf, size_t size, off_t off,
                     struct fuse_file_info *fi) {
    (void)fi;
    const char *s = body(path);
    if (!s) return -ENOENT;
    if (off < 0) return -EINVAL;
    if (!size || (uint64_t)off >= strlen(s)) return 0;
    pthread_mutex_lock(&lock);
    enum gate_decision decision = gate_begin(&gate, now_ms());
    if (decision == GATE_PROMPT) {
        pthread_mutex_unlock(&lock);
        char reply;
        puts("prompt");
        fflush(stdout);
        struct pollfd input = {STDIN_FILENO, POLLIN, 0};
        bool yes = poll(&input, 1, 5000) > 0 &&
                   read(STDIN_FILENO, &reply, 1) == 1 && reply == 'y';
        pthread_mutex_lock(&lock);
        decision = gate_finish(&gate, now_ms(), yes) ? GATE_READ : GATE_DENY;
        if (decision == GATE_READ) {
            uint64_t end = gate.opened_at + gate.window_ms;
            struct itimerspec spec = {.it_value = {end / 1000, end % 1000 * 1000000}};
            if (timerfd_settime(expiry, TFD_TIMER_ABSTIME, &spec, NULL)) _exit(7);
        }
    }
    if (decision == GATE_READ) {
        size_t left = strlen(s) - (size_t)off;
        if (size > left) size = left;
        memcpy(buf, s + off, size);
    }
    pthread_mutex_unlock(&lock);
    return decision == GATE_READ ? (int)size : -EACCES;
}

int main(int argc, char **argv) {
    const struct fuse_operations ops = {
        .init = start, .destroy = stop,
        .getattr = attributes, .readdir = listing, .open = open_file, .read = read_file
    };
    return fuse_main(argc, argv, &ops, NULL);
}
