/**
 * ============================================================================
 * File: aegis_vpatch.c (BistroHardened Modular Dynamic Virtual Patcher v3)
 * SPDX-License-Identifier: Apache-2.0
 * Audit Fixes:
 *   - [1-1] Block openat2 with ENOSYS so all opens route through openat()
 *   - [1-3] Reject >256 path segments / truncation with -ENAMETOOLONG
 *   - [1-4] Enforce Landlock MAKE_SYM + post-open /proc/self/fd/<fd> re-check
 *           to eliminate symlink/hardlink virtual patch bypasses
 *   - [1-5] Pin AT_FDCWD via /proc/self/fd/<local_dfd> against chdir() races
 *   - [1-6] Warn on SIGHUP if a rule targets a syscall not hooked at startup
 *   - [3-1] Support native IPv6 ([::1]:port) in NET_UNVEIL / DENY / TRIPWIRE
 *   - [3-3] Multi-wrapper execve arm counting & full Phase-3 EROFS syscall set
 * Build: gcc -O2 -Wall -Wextra -pthread aegis_vpatch.c -o aegis-vpatch
 * ============================================================================
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <limits.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/landlock.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/audit.h>

extern char **environ;

#ifndef __X32_SYSCALL_BIT
#define __X32_SYSCALL_BIT 0x40000000U
#endif
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
#ifndef SECCOMP_RET_USER_NOTIF
#define SECCOMP_RET_USER_NOTIF 0x7fc00000U
#endif
#ifndef SECCOMP_FILTER_FLAG_NEW_LISTENER
#define SECCOMP_FILTER_FLAG_NEW_LISTENER (1UL << 3)
#endif
#ifndef SECCOMP_USER_NOTIF_FLAG_CONTINUE
#define SECCOMP_USER_NOTIF_FLAG_CONTINUE (1UL << 0)
#endif
#ifndef LANDLOCK_CREATE_RULESET_VERSION
#define LANDLOCK_CREATE_RULESET_VERSION (1U << 0)
#endif
#ifndef LANDLOCK_ACCESS_FS_REFER
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)
#endif
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif
#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_pidfd_getfd
#define __NR_pidfd_getfd 438
#endif

#define DEFAULT_POLICY_PATH "/etc/aegis.policy"
#define DEFAULT_VPATCH_PATH "/etc/aegis.vpatch"
#define RATCHET_SO_PATH     "/lib/libaegis_ratchet.so"
#define PRIVSEP_SO_PATH     "/lib/libaegis_privsep.so"
#define MAX_BPF_INSNS       512
#define MAX_VPATCH_RULES    256
#define MAX_SYSCALL_NR      1024

/* ============================================================================
 * 1. Virtual Patch Rule Table (SIGHUP Atomic Reload + IPv4/IPv6 + Phase 3)
 * ============================================================================ */
enum vpatch_type {
    VP_PATH_DENY = 1,
    VP_PATH_REDIR,
    VP_NET_DENY,
    VP_NET_UNVEIL,
    VP_TRIPWIRE_PATH,
    VP_TRIPWIRE_NET,
    VP_ORIGIN_ONLY,
    VP_SITE_DENY,
    VP_ARG_DENY,
};

enum phase3_action {
    P3_ACTION_LOCKDOWN = 0,
    P3_ACTION_KILL     = 1,
};

struct vpatch_rule {
    enum vpatch_type type;
    int              syscall_nr;
    int              arg_idx;
    uint64_t         arg_val;
    uint64_t         off_start;
    uint64_t         off_end;
    sa_family_t      net_family; /* AF_UNSPEC (*), AF_INET, or AF_INET6 */
    uint32_t         ipv4_be;
    struct in6_addr  ipv6_addr;
    uint16_t         port_be;
    char             str_a[PATH_MAX];
    char             str_b[PATH_MAX];
};

struct vpatch_table {
    struct vpatch_rule rules[MAX_VPATCH_RULES];
    size_t             count;
    bool               has_path_rules;
    bool               has_net_rules;
    bool               has_net_unveil;
    enum phase3_action p3_action;
};

static pthread_rwlock_t     g_vp_lock                 = PTHREAD_RWLOCK_INITIALIZER;
static struct vpatch_table *g_vp_table                = NULL;
static const char          *g_policy_path             = DEFAULT_POLICY_PATH;
static const char          *g_vpatch_path             = DEFAULT_VPATCH_PATH;
static pid_t                g_child_pid               = -1;
static int                  g_arm_exec_target         = 2;
static atomic_bool          g_phase3_lockdown         = false;
static bool                 g_hooked_nrs[MAX_SYSCALL_NR];
static bool                 g_bpf_hook_bitmap_frozen  = false;

/* ============================================================================
 * 2. Kernel Syscall Wrappers & Safe Helpers
 * ============================================================================ */
static inline int ll_create_ruleset(const struct landlock_ruleset_attr *attr, size_t size, __u32 flags) {
    return (int)syscall(__NR_landlock_create_ruleset, attr, size, flags);
}
static inline int ll_add_rule(int ruleset_fd, enum landlock_rule_type type, const void *attr, __u32 flags) {
    return (int)syscall(__NR_landlock_add_rule, ruleset_fd, type, attr, flags);
}
static inline int ll_restrict_self(int ruleset_fd, __u32 flags) {
    return (int)syscall(__NR_landlock_restrict_self, ruleset_fd, flags);
}
static inline int sys_pidfd_open(pid_t pid, unsigned int flags) {
    return (int)syscall(__NR_pidfd_open, pid, flags);
}
static inline int sys_pidfd_getfd(int pidfd, int targetfd, unsigned int flags) {
    return (int)syscall(__NR_pidfd_getfd, pidfd, targetfd, flags);
}

static int path_copy(char *dst, size_t dst_sz, const char *src) {
    int n = snprintf(dst, dst_sz, "%s", src);
    return (n < 0 || (size_t)n >= dst_sz) ? -1 : 0;
}

static bool is_write_open_flags(int flags) {
    if ((flags & O_ACCMODE) != O_RDONLY) return true;
    if (flags & (O_CREAT | O_TRUNC | O_APPEND)) return true;
#ifdef __O_TMPFILE
    if (flags & __O_TMPFILE) return true;
#endif
    return false;
}

/* [Audit Fix 3-3] Comprehensive filesystem mutation syscall list for Phase-3 EROFS */
static const int FS_MUTATION_SYSCALLS[] = {
    __NR_creat,
    __NR_unlink,
    __NR_unlinkat,
    __NR_rename,
    __NR_renameat,
#ifdef __NR_renameat2
    __NR_renameat2,
#endif
    __NR_mkdir,
    __NR_mkdirat,
    __NR_rmdir,
    __NR_truncate,
    __NR_ftruncate,
#ifdef __NR_fallocate
    __NR_fallocate,
#endif
    __NR_chmod,
    __NR_fchmod,
    __NR_fchmodat,
#ifdef __NR_fchmodat2
    __NR_fchmodat2,
#endif
    __NR_utimensat,
    __NR_link,
    __NR_linkat,
    __NR_symlink,
    __NR_symlinkat,
};

static bool is_fs_mutation_syscall(int nr) {
    for (size_t i = 0; i < sizeof(FS_MUTATION_SYSCALLS) / sizeof(FS_MUTATION_SYSCALLS[0]); i++) {
        if (FS_MUTATION_SYSCALLS[i] == nr) return true;
    }
    return false;
}

static void engage_phase3_tripwire(pid_t offending_pid, enum phase3_action act, const char *reason) {
    bool expected = false;
    if (atomic_compare_exchange_strong(&g_phase3_lockdown, &expected, true)) {
        fprintf(stderr,
                "\n[!!! AEGIS PHASE-3 EMERGENCY LOCKDOWN ENGAGED !!!]\n"
                "  Trigger : %s (PID %d)\n"
                "  Action  : %s\n\n",
                reason, (int)offending_pid,
                (act == P3_ACTION_KILL)
                    ? "Immediate SIGKILL termination"
                    : "Dynamic Read-Only FS (EROFS) + Outbound Network Air-Gap (ENETDOWN)");
    }
    if (act == P3_ACTION_KILL) {
        if (offending_pid > 1) kill(offending_pid, SIGKILL);
        if (g_child_pid > 1)   kill(g_child_pid, SIGKILL);
    }
}

/* ============================================================================
 * 3. Confused Deputy Prevention: Landlocked Opener Dedicated Thread
 * ============================================================================ */
struct opener_ipc {
    pthread_mutex_t mtx;
    pthread_cond_t  cv_req;
    pthread_cond_t  cv_res;
    int             ruleset_fd;
    bool            ready;
    bool            has_req;
    int             dfd;
    const char     *path;
    int             flags;
    mode_t          mode;
    int             ret_fd;
    int             ret_err;
};

static struct opener_ipc g_opener = {
    .mtx    = PTHREAD_MUTEX_INITIALIZER,
    .cv_req = PTHREAD_COND_INITIALIZER,
    .cv_res = PTHREAD_COND_INITIALIZER,
};

static void add_landlock_path(int ruleset_fd, const char *path, __u64 access_rights) {
    struct stat st;
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) return;

    if (fstat(fd, &st) == 0 && !S_ISDIR(st.st_mode)) {
        access_rights &= (LANDLOCK_ACCESS_FS_EXECUTE |
                          LANDLOCK_ACCESS_FS_WRITE_FILE |
                          LANDLOCK_ACCESS_FS_READ_FILE |
                          LANDLOCK_ACCESS_FS_TRUNCATE);
    }
    if (access_rights != 0) {
        struct landlock_path_beneath_attr rule = {
            .allowed_access = access_rights,
            .parent_fd      = fd,
        };
        (void)ll_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0);
    }
    close(fd);
}

static int build_opener_ruleset_from_policy(const char *policy_path, const char *real_target) {
    int abi = ll_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    __u64 handled_fs = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE |
                       LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
                       LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
                       LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR |
                       LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK |
                       LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
                       LANDLOCK_ACCESS_FS_MAKE_SYM;
    if (abi >= 2) handled_fs |= LANDLOCK_ACCESS_FS_REFER;
    if (abi >= 3) handled_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;

    struct landlock_ruleset_attr attr = { .handled_access_fs = handled_fs };
    int ruleset_fd = ll_create_ruleset(&attr, sizeof(attr), 0);
    if (ruleset_fd < 0) {
        perror("[-] aegis-vpatch: landlock_create_ruleset failed");
        exit(EXIT_FAILURE);
    }

    __u64 rx = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_EXECUTE;
    __u64 ro = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    __u64 rw = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
               LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_MAKE_REG |
               LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
               LANDLOCK_ACCESS_FS_REMOVE_DIR;
    if (abi >= 2) rw |= LANDLOCK_ACCESS_FS_REFER;
    if (abi >= 3) rw |= LANDLOCK_ACCESS_FS_TRUNCATE;

    FILE *fp = fopen(policy_path, "r");
    if (fp) {
        char line[2048];
        while (fgets(line, sizeof(line), fp)) {
            line[strcspn(line, "\r\n")] = '\0';
            if (strncmp(line, "RX ", 3) == 0) add_landlock_path(ruleset_fd, line + 3, rx);
            else if (strncmp(line, "RO ", 3) == 0) add_landlock_path(ruleset_fd, line + 3, ro);
            else if (strncmp(line, "RW ", 3) == 0) add_landlock_path(ruleset_fd, line + 3, rw);
        }
        fclose(fp);
    }

    if (access(RATCHET_SO_PATH, R_OK) == 0) add_landlock_path(ruleset_fd, RATCHET_SO_PATH, rx);
    if (access(PRIVSEP_SO_PATH, R_OK) == 0) add_landlock_path(ruleset_fd, PRIVSEP_SO_PATH, rx);
    if (real_target && real_target[0] == '/') add_landlock_path(ruleset_fd, real_target, rx);
    return ruleset_fd;
}

static void *landlocked_opener_thread(void *arg) {
    (void)arg;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 ||
        ll_restrict_self(g_opener.ruleset_fd, 0) < 0) {
        perror("[-] aegis-vpatch: opener lockdown failed");
        _exit(EXIT_FAILURE);
    }

    pthread_mutex_lock(&g_opener.mtx);
    g_opener.ready = true;
    pthread_cond_signal(&g_opener.cv_res);

    for (;;) {
        while (!g_opener.has_req) {
            pthread_cond_wait(&g_opener.cv_req, &g_opener.mtx);
        }
        int fd = openat(g_opener.dfd, g_opener.path, g_opener.flags | O_CLOEXEC, g_opener.mode);
        g_opener.ret_fd  = fd;
        g_opener.ret_err = (fd < 0) ? errno : 0;
        g_opener.has_req = false;
        pthread_cond_signal(&g_opener.cv_res);
    }
    return NULL;
}

static int openat_as_landlocked_child(int dfd, const char *path, int flags, mode_t mode, int *out_err) {
    pthread_mutex_lock(&g_opener.mtx);
    g_opener.dfd     = dfd;
    g_opener.path    = path;
    g_opener.flags   = flags;
    g_opener.mode    = mode;
    g_opener.has_req = true;
    pthread_cond_signal(&g_opener.cv_req);
    while (g_opener.has_req) {
        pthread_cond_wait(&g_opener.cv_res, &g_opener.mtx);
    }
    int fd   = g_opener.ret_fd;
    *out_err = g_opener.ret_err;
    pthread_mutex_unlock(&g_opener.mtx);
    return fd;
}

/* ============================================================================
 * 4. Virtual Patch Parser (IPv4 + Native IPv6) & SIGHUP Hot-Reloader
 * ============================================================================ */
static bool parse_net_endpoint(const char *spec_in, struct vpatch_rule *r) {
    char spec[128] = {0};
    if (sscanf(spec_in, "%127s", spec) != 1) return false;

    if (spec[0] == '[') {
        /* Bracketed IPv6: [::1]:5432 or [*]:0 */
        char *rb = strchr(spec, ']');
        if (!rb || rb[1] != ':') return false;
        *rb = '\0';
        const char *ip6_s = spec + 1;
        uint16_t port = (uint16_t)strtoul(rb + 2, NULL, 10);
        if (strcmp(ip6_s, "*") == 0) {
            r->net_family = AF_UNSPEC;
        } else if (inet_pton(AF_INET6, ip6_s, &r->ipv6_addr) == 1) {
            r->net_family = AF_INET6;
        } else {
            return false;
        }
        r->port_be = htons(port);
        return true;
    }

    char *colon = strchr(spec, ':');
    if (!colon) return false;
    *colon = '\0';
    uint16_t port = (uint16_t)strtoul(colon + 1, NULL, 10);
    struct in_addr addr;
    if (strcmp(spec, "*") == 0 || strcmp(spec, "0.0.0.0") == 0) {
        r->net_family = (strcmp(spec, "*") == 0) ? AF_UNSPEC : AF_INET;
        r->ipv4_be    = 0;
    } else if (inet_pton(AF_INET, spec, &addr) == 1) {
        r->net_family = AF_INET;
        r->ipv4_be    = addr.s_addr;
    } else {
        return false;
    }
    r->port_be = htons(port);
    return true;
}

static bool reload_vpatch_table(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) return false;

    struct vpatch_table *nt = calloc(1, sizeof(*nt));
    if (!nt) { fclose(fp); return false; }
    nt->p3_action = P3_ACTION_LOCKDOWN;

    char line[2048];
    while (fgets(line, sizeof(line), fp) && nt->count < MAX_VPATCH_RULES) {
        line[strcspn(line, "\r\n")] = '\0';
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0' || *p == '#') continue;

        struct vpatch_rule *r = &nt->rules[nt->count];
        char mode_str[32] = {0};
        bool added = false;

        if (sscanf(p, "VPATCH_PHASE3_ACTION %31s", mode_str) == 1) {
            if (strcmp(mode_str, "KILL") == 0) nt->p3_action = P3_ACTION_KILL;
            else                               nt->p3_action = P3_ACTION_LOCKDOWN;
        } else if (sscanf(p, "VPATCH_PATH_DENY %4095s", r->str_a) == 1) {
            r->type = VP_PATH_DENY;
            nt->has_path_rules = true;
            added = true;
        } else if (sscanf(p, "VPATCH_TRIPWIRE_PATH %4095s", r->str_a) == 1) {
            r->type = VP_TRIPWIRE_PATH;
            nt->has_path_rules = true;
            added = true;
        } else if (sscanf(p, "VPATCH_PATH_REDIR %4095s %4095s", r->str_a, r->str_b) == 2) {
            r->type = VP_PATH_REDIR;
            nt->has_path_rules = true;
            added = true;
        } else if (strncmp(p, "VPATCH_NET_DENY ", 16) == 0) {
            if (parse_net_endpoint(p + 16, r)) {
                r->type = VP_NET_DENY;
                nt->has_net_rules = true;
                added = true;
            }
        } else if (strncmp(p, "VPATCH_NET_UNVEIL ", 18) == 0) {
            if (parse_net_endpoint(p + 18, r)) {
                r->type = VP_NET_UNVEIL;
                nt->has_net_rules  = true;
                nt->has_net_unveil = true;
                added = true;
            }
        } else if (strncmp(p, "VPATCH_TRIPWIRE_NET ", 20) == 0) {
            if (parse_net_endpoint(p + 20, r)) {
                r->type = VP_TRIPWIRE_NET;
                nt->has_net_rules = true;
                added = true;
            }
        } else if (sscanf(p, "VPATCH_ORIGIN_ONLY %d %4095s", &r->syscall_nr, r->str_a) == 2) {
            r->type = VP_ORIGIN_ONLY;
            added = true;
        } else if (sscanf(p, "VPATCH_SITE_DENY %d %4095s %lx %lx",
                          &r->syscall_nr, r->str_a, &r->off_start, &r->off_end) == 4) {
            r->type = VP_SITE_DENY;
            added = true;
        } else if (sscanf(p, "VPATCH_ARG_DENY %d %d %lx",
                          &r->syscall_nr, &r->arg_idx, &r->arg_val) == 3) {
            if (r->arg_idx >= 0 && r->arg_idx < 6) {
                r->type = VP_ARG_DENY;
                added = true;
            }
        }

        if (added) {
            /* [Audit Fix 1-6] Warn explicitly if SIGHUP adds a syscall not hooked in startup BPF */
            if (g_bpf_hook_bitmap_frozen && r->syscall_nr > 0 &&
                (r->syscall_nr >= MAX_SYSCALL_NR || !g_hooked_nrs[r->syscall_nr])) {
                fprintf(stderr,
                        "[!] WARNING: aegis-vpatch: rule for syscall nr=%d cannot be hot-added via SIGHUP "
                        "(not hooked in startup BPF; container restart required)\n",
                        r->syscall_nr);
            }
            nt->count++;
        }
    }
    fclose(fp);

    pthread_rwlock_wrlock(&g_vp_lock);
    struct vpatch_table *old = g_vp_table;
    g_vp_table = nt;
    pthread_rwlock_unlock(&g_vp_lock);
    free(old);

    fprintf(stderr, "[+] aegis-vpatch: active rules = %zu (net_unveil=%s, from '%s')\n",
            nt->count, nt->has_net_unveil ? "ON" : "OFF", path);
    return true;
}

/* ============================================================================
 * 5. ASLR-Aware RIP Call-Site Resolver & Strict Lexical Path Normalizer
 * ============================================================================ */
static bool resolve_rip_to_elf_offset(pid_t pid, uint64_t rip,
                                      char *out_mod, size_t mod_sz, uint64_t *out_off) {
    char maps_path[64];
    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", (int)pid);
    FILE *fp = fopen(maps_path, "r");
    if (!fp) return false;

    char line[PATH_MAX + 128];
    bool found = false;
    while (fgets(line, sizeof(line), fp)) {
        uint64_t start = 0, end = 0, pgoff = 0;
        char perms[8] = {0}, path[PATH_MAX] = {0};
        int n = sscanf(line, "%lx-%lx %7s %lx %*x:%*x %*u %4095[^\n]",
                       &start, &end, perms, &pgoff, path);
        if (n >= 4 && rip >= start && rip < end) {
            char *trimmed = path;
            while (*trimmed == ' ') trimmed++;
            (void)path_copy(out_mod, mod_sz, trimmed);
            *out_off = pgoff + (rip - start);
            found = true;
            break;
        }
    }
    fclose(fp);
    return found;
}

static ssize_t read_remote_mem(pid_t pid, uint64_t remote_addr, void *buf, size_t len) {
    struct iovec local  = { .iov_base = buf, .iov_len = len };
    struct iovec remote = { .iov_base = (void *)(uintptr_t)remote_addr, .iov_len = len };
    return process_vm_readv(pid, &local, 1, &remote, 1, 0);
}

static int read_remote_path(pid_t pid, uint64_t addr, char *out, size_t out_sz) {
    if (addr == 0 || out_sz == 0) return -1;
    size_t off = 0;
    while (off < out_sz - 1) {
        size_t chunk = (out_sz - 1 - off < 256) ? (out_sz - 1 - off) : 256;
        ssize_t n = read_remote_mem(pid, addr + off, out + off, chunk);
        if (n <= 0) {
            char c;
            if (read_remote_mem(pid, addr + off, &c, 1) != 1) return -1;
            out[off++] = c;
            if (c == '\0') return 0;
            continue;
        }
        for (ssize_t i = 0; i < n; i++) {
            if (out[off + (size_t)i] == '\0') return 0;
        }
        off += (size_t)n;
    }
    /* Path exceeded PATH_MAX - 1 without NUL terminator -> reject! */
    return -1;
}

/* [Audit Fix 1-3] Never silently drop >256 segments or truncated paths */
static int normalize_lexical_path(const char *raw, char *out, size_t out_sz) {
    char buf[PATH_MAX * 2 + 32];
    if (path_copy(buf, sizeof(buf), raw) < 0 || out_sz < 2) {
        return -ENAMETOOLONG;
    }
    const char *segs[256];
    int nseg = 0;
    char *save = NULL;
    for (char *tok = strtok_r(buf, "/", &save); tok; tok = strtok_r(NULL, "/", &save)) {
        if (strcmp(tok, ".") == 0) continue;
        if (strcmp(tok, "..") == 0) {
            if (nseg > 0) nseg--;
            continue;
        }
        if (nseg >= 256) return -ENAMETOOLONG;
        segs[nseg++] = tok;
    }
    if (nseg == 0) {
        return (path_copy(out, out_sz, "/") == 0) ? 0 : -ENAMETOOLONG;
    }
    size_t pos = 0;
    for (int i = 0; i < nseg; i++) {
        int w = snprintf(out + pos, out_sz - pos, "/%s", segs[i]);
        if (w < 0 || (size_t)w >= out_sz - pos) return -ENAMETOOLONG;
        pos += (size_t)w;
    }
    return 0;
}

static bool match_path_pattern(const char *pat, const char *path) {
    size_t plen = strlen(pat), slen = strlen(path);
    if (plen > 1 && pat[0] == '*') {
        const char *suf = pat + 1;
        size_t suflen = plen - 1;
        return (slen >= suflen && strcmp(path + slen - suflen, suf) == 0);
    }
    if (plen > 1 && pat[plen - 1] == '*') {
        return (strncmp(path, pat, plen - 1) == 0);
    }
    return (strcmp(pat, path) == 0);
}

static void evaluate_path_rules(const struct vpatch_table *vt, const char *check_path,
                                bool *out_blocked, bool *out_tripwire, const char **out_redir) {
    for (size_t i = 0; i < vt->count; i++) {
        const struct vpatch_rule *r = &vt->rules[i];
        if (r->type == VP_TRIPWIRE_PATH && match_path_pattern(r->str_a, check_path)) {
            *out_tripwire = true;
            *out_blocked  = true;
            return;
        } else if (r->type == VP_PATH_DENY && match_path_pattern(r->str_a, check_path)) {
            *out_blocked = true;
            return;
        } else if (r->type == VP_PATH_REDIR && match_path_pattern(r->str_a, check_path)) {
            *out_redir = r->str_b;
            return;
        }
    }
}

/* ============================================================================
 * 6. seccomp_unotify Mediation Loop
 * ============================================================================ */
static bool notif_id_still_valid(int listener_fd, uint64_t id) {
    return (ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &id) == 0);
}

static void send_notif_resp(int listener_fd, uint64_t id, int64_t val, int32_t err, uint32_t flags) {
    struct seccomp_notif_resp resp = { .id = id, .val = val, .error = err, .flags = flags };
    (void)ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
}

static bool match_net_rule(const struct vpatch_rule *r, sa_family_t fam,
                           uint32_t v4_be, const struct in6_addr *v6, uint16_t port_be) {
    if (r->port_be != 0 && r->port_be != port_be) return false;
    if (r->net_family == AF_UNSPEC) return true;
    if (r->net_family != fam) return false;
    if (fam == AF_INET) {
        return (r->ipv4_be == 0 || r->ipv4_be == v4_be);
    }
    if (fam == AF_INET6 && v6) {
        return (memcmp(&r->ipv6_addr, v6, sizeof(*v6)) == 0);
    }
    return false;
}

static void *vpatch_mediation_thread(void *arg) {
    int  listener_fd = *(int *)arg;
    int  exec_seen   = 0;
    bool armed       = false;

    for (;;) {
        struct seccomp_notif req;
        memset(&req, 0, sizeof(req));
        if (ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_RECV, &req) < 0) {
            if (errno == EINTR || errno == ENOENT) continue;
            break;
        }

        int nr = req.data.nr;

        /* [Audit Fix 3-3] Count execve across wrapper chain (supports aegis-privsep fork) */
        if (!armed) {
            if (nr == __NR_execve) {
                exec_seen++;
                if (exec_seen >= g_arm_exec_target) {
                    armed = true;
                }
            }
            send_notif_resp(listener_fd, req.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
            continue;
        }

        bool in_p3 = atomic_load(&g_phase3_lockdown);

        /* [Phase 3 Fast-Path] Zero-TOCTOU immediate EROFS on all filesystem mutations */
        if (in_p3 && is_fs_mutation_syscall(nr)) {
            fprintf(stderr, "[PHASE3-EROFS] Blocked filesystem mutation syscall nr=%d (pid=%u)\n", nr, req.pid);
            send_notif_resp(listener_fd, req.id, 0, -EROFS, 0);
            continue;
        }

        bool blocked   = false;
        int  block_err = -EACCES;

        pthread_rwlock_rdlock(&g_vp_lock);
        const struct vpatch_table *vt = g_vp_table;
        enum phase3_action p3_act = vt ? vt->p3_action : P3_ACTION_LOCKDOWN;

        /* [A] Scalar arg patches & ASLR RIP call-site verification */
        if (vt && vt->count > 0) {
            char mod_path[PATH_MAX] = {0};
            uint64_t elf_off = 0;
            bool rip_resolved = false;

            for (size_t i = 0; i < vt->count; i++) {
                const struct vpatch_rule *r = &vt->rules[i];
                if (r->type == VP_ARG_DENY && r->syscall_nr == nr) {
                    if (req.data.args[r->arg_idx] == r->arg_val) {
                        fprintf(stderr, "[VPATCH-BLOCK] Scalar arg patch: pid=%u nr=%d arg[%d]=0x%llx\n",
                                req.pid, nr, r->arg_idx, (unsigned long long)r->arg_val);
                        blocked = true; block_err = -EPERM; break;
                    }
                } else if ((r->type == VP_ORIGIN_ONLY || r->type == VP_SITE_DENY) && r->syscall_nr == nr) {
                    if (!rip_resolved) {
                        rip_resolved = resolve_rip_to_elf_offset((pid_t)req.pid,
                                                                 req.data.instruction_pointer,
                                                                 mod_path, sizeof(mod_path), &elf_off);
                        if (!notif_id_still_valid(listener_fd, req.id)) {
                            blocked = true; block_err = -ESRCH; break;
                        }
                    }
                    if (r->type == VP_ORIGIN_ONLY && (!rip_resolved || strcmp(mod_path, r->str_a) != 0)) {
                        fprintf(stderr, "[VPATCH-BLOCK] Origin violation: pid=%u nr=%d from '%s'+0x%lx\n",
                                req.pid, nr, mod_path, elf_off);
                        blocked = true; block_err = -EPERM; break;
                    } else if (r->type == VP_SITE_DENY && rip_resolved &&
                               strcmp(mod_path, r->str_a) == 0 &&
                               elf_off >= r->off_start && elf_off < r->off_end) {
                        fprintf(stderr, "[VPATCH-BLOCK] Vulnerable callsite patched: '%s'+0x%lx\n",
                                mod_path, elf_off);
                        blocked = true; block_err = -EACCES; break;
                    }
                }
            }
        }

        if (blocked) {
            pthread_rwlock_unlock(&g_vp_lock);
            send_notif_resp(listener_fd, req.id, 0, block_err, 0);
            continue;
        }

        /* [B] File Virtual Patching + Symlink Post-Verification + Phase-3 EROFS */
        if ((nr == __NR_open || nr == __NR_openat) && (in_p3 || (vt && vt->has_path_rules))) {
            int      tracee_dfd = (nr == __NR_open) ? AT_FDCWD : (int)req.data.args[0];
            uint64_t path_ptr   = (nr == __NR_open) ? req.data.args[0] : req.data.args[1];
            int      flags      = (nr == __NR_open) ? (int)req.data.args[1] : (int)req.data.args[2];
            mode_t   mode       = (nr == __NR_open) ? (mode_t)req.data.args[2] : (mode_t)req.data.args[3];

            if (in_p3 && is_write_open_flags(flags)) {
                pthread_rwlock_unlock(&g_vp_lock);
                fprintf(stderr, "[PHASE3-EROFS] Write open denied in Emergency Lockdown (pid=%u flags=0x%x)\n",
                        req.pid, (unsigned int)flags);
                send_notif_resp(listener_fd, req.id, 0, -EROFS, 0);
                continue;
            }

            if (!vt || !vt->has_path_rules) {
                pthread_rwlock_unlock(&g_vp_lock);
                send_notif_resp(listener_fd, req.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
                continue;
            }

            int pidfd = sys_pidfd_open((pid_t)req.pid, 0);
            char raw_path[PATH_MAX];
            if (pidfd < 0 || read_remote_path((pid_t)req.pid, path_ptr, raw_path, sizeof(raw_path)) < 0 ||
                !notif_id_still_valid(listener_fd, req.id)) {
                if (pidfd >= 0) close(pidfd);
                pthread_rwlock_unlock(&g_vp_lock);
                send_notif_resp(listener_fd, req.id, 0, -EFAULT, 0);
                continue;
            }

            int local_dfd = -1;
            char combined[PATH_MAX * 2 + 16];
            if (raw_path[0] == '/') {
                if (path_copy(combined, sizeof(combined), raw_path) < 0) {
                    close(pidfd);
                    pthread_rwlock_unlock(&g_vp_lock);
                    send_notif_resp(listener_fd, req.id, 0, -ENAMETOOLONG, 0);
                    continue;
                }
            } else {
                char link_proc[64], base_dir[PATH_MAX];
                if (tracee_dfd == AT_FDCWD) {
                    snprintf(link_proc, sizeof(link_proc), "/proc/%u/cwd", req.pid);
                    local_dfd = open(link_proc, O_PATH | O_DIRECTORY | O_CLOEXEC);
                    /* [Audit Fix 1-5] Pin readlink to local_dfd so concurrent chdir() cannot race! */
                    if (local_dfd >= 0) {
                        snprintf(link_proc, sizeof(link_proc), "/proc/self/fd/%d", local_dfd);
                    }
                } else if (tracee_dfd >= 0) {
                    local_dfd = sys_pidfd_getfd(pidfd, tracee_dfd, 0);
                    if (local_dfd >= 0) {
                        snprintf(link_proc, sizeof(link_proc), "/proc/self/fd/%d", local_dfd);
                    }
                }
                if (local_dfd < 0 || !notif_id_still_valid(listener_fd, req.id)) {
                    if (local_dfd >= 0) close(local_dfd);
                    close(pidfd);
                    pthread_rwlock_unlock(&g_vp_lock);
                    send_notif_resp(listener_fd, req.id, 0, -EBADF, 0);
                    continue;
                }
                ssize_t blen = readlink(link_proc, base_dir, sizeof(base_dir) - 1);
                if (blen <= 0 || (size_t)blen >= sizeof(base_dir) - 1) {
                    close(local_dfd);
                    close(pidfd);
                    pthread_rwlock_unlock(&g_vp_lock);
                    send_notif_resp(listener_fd, req.id, 0, -ENAMETOOLONG, 0);
                    continue;
                }
                base_dir[blen] = '\0';
                snprintf(combined, sizeof(combined), "%s/%s", base_dir, raw_path);
            }

            char norm_path[PATH_MAX];
            int norm_rc = normalize_lexical_path(combined, norm_path, sizeof(norm_path));
            if (norm_rc < 0) {
                if (local_dfd >= 0) close(local_dfd);
                close(pidfd);
                pthread_rwlock_unlock(&g_vp_lock);
                send_notif_resp(listener_fd, req.id, 0, norm_rc, 0);
                continue;
            }

            const char *redir_target = NULL;
            bool tripwire_hit = false;
            evaluate_path_rules(vt, norm_path, &blocked, &tripwire_hit, &redir_target);
            if (blocked && !tripwire_hit) {
                fprintf(stderr, "[VPATCH-BLOCK] Path virtual patch denied '%s'\n", norm_path);
            } else if (redir_target) {
                fprintf(stderr, "[VPATCH-REDIR] '%s' -> '%s'\n", norm_path, redir_target);
            }

            int opened_fd = -1, open_err = EACCES;
            if (!blocked) {
                if (redir_target) {
                    opened_fd = open(redir_target, (flags & ~O_CLOEXEC) | O_CLOEXEC, mode);
                    open_err  = (opened_fd < 0) ? errno : 0;
                } else {
                    int use_dfd = (raw_path[0] == '/') ? AT_FDCWD : local_dfd;
                    opened_fd = openat_as_landlocked_child(use_dfd, raw_path, flags, mode, &open_err);

                    /* [Audit Fix 1-4] Post-open canonical path verification via /proc/self/fd/<fd>
                     * Eliminates any symlink/hardlink/mount alias bypass before ADDFD! */
                    if (opened_fd >= 0) {
                        char fd_proc[64], real_resolved[PATH_MAX];
                        snprintf(fd_proc, sizeof(fd_proc), "/proc/self/fd/%d", opened_fd);
                        ssize_t rlen = readlink(fd_proc, real_resolved, sizeof(real_resolved) - 1);
                        if (rlen <= 0 || (size_t)rlen >= sizeof(real_resolved) - 1) {
                            close(opened_fd);
                            opened_fd = -1;
                            open_err  = EACCES;
                        } else {
                            real_resolved[rlen] = '\0';
                            const char *post_redir = NULL;
                            evaluate_path_rules(vt, real_resolved, &blocked, &tripwire_hit, &post_redir);
                            if (blocked) {
                                fprintf(stderr, "[VPATCH-BLOCK] Symlink/resolved target denied '%s' (via '%s')\n",
                                        real_resolved, norm_path);
                                close(opened_fd);
                                opened_fd = -1;
                            } else if (post_redir) {
                                fprintf(stderr, "[VPATCH-REDIR] Symlink target '%s' -> '%s'\n",
                                        real_resolved, post_redir);
                                close(opened_fd);
                                opened_fd = open(post_redir, (flags & ~O_CLOEXEC) | O_CLOEXEC, mode);
                                open_err  = (opened_fd < 0) ? errno : 0;
                            }
                        }
                    }
                }
            }

            if (tripwire_hit) {
                char reason[256];
                snprintf(reason, sizeof(reason), "Decoy Honey-File Tripwire touched: '%.180s'", norm_path);
                engage_phase3_tripwire((pid_t)req.pid, p3_act, reason);
            }
            pthread_rwlock_unlock(&g_vp_lock);

            if (local_dfd >= 0) close(local_dfd);
            close(pidfd);

            if (blocked || opened_fd < 0) {
                if (opened_fd >= 0) close(opened_fd);
                send_notif_resp(listener_fd, req.id, 0, -(blocked ? EACCES : open_err), 0);
                continue;
            }

            struct seccomp_notif_addfd addfd = {
                .id          = req.id,
                .flags       = 0,
                .srcfd       = (uint32_t)opened_fd,
                .newfd       = 0,
                .newfd_flags = (flags & O_CLOEXEC) ? O_CLOEXEC : 0,
            };
            int remote_fd = ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_ADDFD, &addfd);
            int add_err   = errno;
            close(opened_fd);

            if (remote_fd < 0) send_notif_resp(listener_fd, req.id, 0, -add_err, 0);
            else               send_notif_resp(listener_fd, req.id, remote_fd, 0, 0);
            continue;
        }

        /* [C] Network unveil (IPv4 + IPv6 Default-Deny) & SSRF Tripwire & Phase-3 Air-Gap */
        if (nr == __NR_connect && (in_p3 || (vt && vt->has_net_rules))) {
            int       tracee_sfd = (int)req.data.args[0];
            uint64_t  addr_ptr   = req.data.args[1];
            socklen_t addr_len   = (socklen_t)req.data.args[2];

            struct sockaddr_storage ss;
            memset(&ss, 0, sizeof(ss));

            int pidfd = sys_pidfd_open((pid_t)req.pid, 0);
            if (pidfd < 0 || addr_len < sizeof(sa_family_t) || addr_len > sizeof(ss) ||
                read_remote_mem((pid_t)req.pid, addr_ptr, &ss, addr_len) != (ssize_t)addr_len ||
                !notif_id_still_valid(listener_fd, req.id)) {
                if (pidfd >= 0) close(pidfd);
                pthread_rwlock_unlock(&g_vp_lock);
                send_notif_resp(listener_fd, req.id, 0, -EFAULT, 0);
                continue;
            }

            if (in_p3 && (ss.ss_family == AF_INET || ss.ss_family == AF_INET6)) {
                pthread_rwlock_unlock(&g_vp_lock);
                close(pidfd);
                fprintf(stderr, "[PHASE3-AIRGAP] Outbound connect severed in Emergency Lockdown (pid=%u)\n", req.pid);
                send_notif_resp(listener_fd, req.id, 0, -ENETDOWN, 0);
                continue;
            }

            sa_family_t eff_fam = AF_UNSPEC;
            uint32_t dst_v4 = 0;
            struct in6_addr dst_v6;
            memset(&dst_v6, 0, sizeof(dst_v6));
            uint16_t dst_port = 0;
            char addr_disp[INET6_ADDRSTRLEN + 8] = "unknown";

            if (ss.ss_family == AF_INET && addr_len >= sizeof(struct sockaddr_in)) {
                const struct sockaddr_in *sin = (const struct sockaddr_in *)&ss;
                eff_fam  = AF_INET;
                dst_v4   = sin->sin_addr.s_addr;
                dst_port = sin->sin_port;
                inet_ntop(AF_INET, &dst_v4, addr_disp, sizeof(addr_disp));
            } else if (ss.ss_family == AF_INET6 && addr_len >= sizeof(struct sockaddr_in6)) {
                const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)&ss;
                dst_port = sin6->sin6_port;
                if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
                    eff_fam = AF_INET;
                    memcpy(&dst_v4, &sin6->sin6_addr.s6_addr[12], 4);
                    inet_ntop(AF_INET, &dst_v4, addr_disp, sizeof(addr_disp));
                } else {
                    eff_fam = AF_INET6;
                    dst_v6  = sin6->sin6_addr;
                    char v6_raw[INET6_ADDRSTRLEN] = {0};
                    inet_ntop(AF_INET6, &dst_v6, v6_raw, sizeof(v6_raw));
                    snprintf(addr_disp, sizeof(addr_disp), "[%s]", v6_raw);
                }
            }

            int net_err = EACCES;
            if (vt && (ss.ss_family == AF_INET || ss.ss_family == AF_INET6)) {
                if (eff_fam == AF_UNSPEC) {
                    /* Malformed / truncated sockaddr length -> reject */
                    blocked = true;
                    net_err = EINVAL;
                } else {
                    bool unveiled_ok  = false;
                    bool tripwire_hit = false;

                    for (size_t i = 0; i < vt->count; i++) {
                        const struct vpatch_rule *r = &vt->rules[i];
                        if (r->type != VP_TRIPWIRE_NET && r->type != VP_NET_DENY && r->type != VP_NET_UNVEIL) {
                            continue;
                        }
                        if (!match_net_rule(r, eff_fam, dst_v4, &dst_v6, dst_port)) continue;

                        if (r->type == VP_TRIPWIRE_NET) {
                            tripwire_hit = true;
                            blocked      = true;
                            break;
                        } else if (r->type == VP_NET_DENY) {
                            fprintf(stderr, "[VPATCH-BLOCK] SSRF virtual patch denied %s:%u\n",
                                    addr_disp, ntohs(dst_port));
                            blocked = true;
                            break;
                        } else if (r->type == VP_NET_UNVEIL) {
                            unveiled_ok = true;
                        }
                    }

                    if (tripwire_hit) {
                        char reason[256];
                        snprintf(reason, sizeof(reason), "Honey-IP / Metadata Tripwire touched: %s:%u",
                                 addr_disp, ntohs(dst_port));
                        engage_phase3_tripwire((pid_t)req.pid, p3_act, reason);
                        net_err = ENETDOWN;
                    } else if (!blocked && vt->has_net_unveil && !unveiled_ok) {
                        fprintf(stderr, "[NET-UNVEIL-DENY] Default-Deny blocked unlisted endpoint %s:%u (pid=%u)\n",
                                addr_disp, ntohs(dst_port), req.pid);
                        blocked = true;
                    }
                }
            }
            pthread_rwlock_unlock(&g_vp_lock);

            if (blocked) {
                close(pidfd);
                send_notif_resp(listener_fd, req.id, 0, -net_err, 0);
                continue;
            }

            int dup_sfd = sys_pidfd_getfd(pidfd, tracee_sfd, 0);
            close(pidfd);
            if (dup_sfd < 0 || !notif_id_still_valid(listener_fd, req.id)) {
                if (dup_sfd >= 0) close(dup_sfd);
                send_notif_resp(listener_fd, req.id, 0, -EBADF, 0);
                continue;
            }

            int rc  = connect(dup_sfd, (const struct sockaddr *)&ss, addr_len);
            int err = (rc < 0) ? errno : 0;
            close(dup_sfd);

            send_notif_resp(listener_fd, req.id, 0, (rc < 0) ? -err : 0, 0);
            continue;
        }

        pthread_rwlock_unlock(&g_vp_lock);
        send_notif_resp(listener_fd, req.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
    }
    return NULL;
}

/* ============================================================================
 * 7. Lightweight Chain BPF Builder & Startup Hook Bitmap
 * ============================================================================ */
static void record_hooked_nr(int nr) {
    if (nr >= 0 && nr < MAX_SYSCALL_NR) g_hooked_nrs[nr] = true;
}

static void init_hooked_syscalls_bitmap(void) {
    memset(g_hooked_nrs, 0, sizeof(g_hooked_nrs));
    record_hooked_nr(__NR_execve);
    record_hooked_nr(__NR_open);
    record_hooked_nr(__NR_openat);
    record_hooked_nr(__NR_ioctl);
    record_hooked_nr(__NR_connect);
    for (size_t i = 0; i < sizeof(FS_MUTATION_SYSCALLS) / sizeof(FS_MUTATION_SYSCALLS[0]); i++) {
        record_hooked_nr(FS_MUTATION_SYSCALLS[i]);
    }
    pthread_rwlock_rdlock(&g_vp_lock);
    if (g_vp_table) {
        for (size_t i = 0; i < g_vp_table->count; i++) {
            int snr = g_vp_table->rules[i].syscall_nr;
            if (snr > 0) record_hooked_nr(snr);
        }
    }
    pthread_rwlock_unlock(&g_vp_lock);
    g_bpf_hook_bitmap_frozen = true;
}

static void bpf_emit(struct sock_filter *buf, size_t *idx, struct sock_filter insn) {
    if (*idx >= MAX_BPF_INSNS) _exit(EXIT_FAILURE);
    buf[(*idx)++] = insn;
}
static void bpf_errno_nr(struct sock_filter *buf, size_t *idx, uint32_t nr, uint16_t err) {
    bpf_emit(buf, idx, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
    bpf_emit(buf, idx, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (err & SECCOMP_RET_DATA)));
}
static void bpf_notif_nr(struct sock_filter *buf, size_t *idx, uint32_t nr) {
    bpf_emit(buf, idx, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
    bpf_emit(buf, idx, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF));
}

static int install_vpatch_listener_bpf(void) {
    struct sock_filter f[MAX_BPF_INSNS];
    size_t n = 0;

    bpf_emit(f, &n, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)));
    bpf_emit(f, &n, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0));
    bpf_emit(f, &n, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));

    bpf_emit(f, &n, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)));
    bpf_emit(f, &n, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, __X32_SYSCALL_BIT, 0, 1));
    bpf_emit(f, &n, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));

#ifdef __NR_openat2
    /* [Audit Fix 1-1] Force libc fallback from openat2 -> openat even in standalone mode */
    bpf_errno_nr(f, &n, __NR_openat2, ENOSYS);
#endif

    for (int nr = 0; nr < MAX_SYSCALL_NR; nr++) {
        if (g_hooked_nrs[nr]) {
            bpf_notif_nr(f, &n, (uint32_t)nr);
        }
    }

    bpf_emit(f, &n, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    struct sock_fprog prog = { .len = (unsigned short)n, .filter = f };
    return (int)syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
}

/* ============================================================================
 * 8. SCM_RIGHTS FD Transfer, Multi-Wrapper Chain Detector & Main
 * ============================================================================ */
static int send_fd(int sock, int fd) {
    char dummy = 'V';
    struct iovec iov = { .iov_base = &dummy, .iov_len = 1 };
    char cmsgbuf[CMSG_SPACE(sizeof(int))];
    memset(cmsgbuf, 0, sizeof(cmsgbuf));
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cmsgbuf, .msg_controllen = sizeof(cmsgbuf) };
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type  = SCM_RIGHTS;
    cmsg->cmsg_len   = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
    return (sendmsg(sock, &msg, 0) < 0) ? -1 : 0;
}

static int recv_fd(int sock) {
    char dummy;
    struct iovec iov = { .iov_base = &dummy, .iov_len = 1 };
    char cmsgbuf[CMSG_SPACE(sizeof(int))];
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cmsgbuf, .msg_controllen = sizeof(cmsgbuf) };
    if (recvmsg(sock, &msg, 0) <= 0) return -1;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_type != SCM_RIGHTS) return -1;
    int fd = -1;
    memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
    return fd;
}

static bool ends_with(const char *str, const char *suffix) {
    size_t slen = strlen(str), suflen = strlen(suffix);
    return (slen >= suflen && strcmp(str + slen - suflen, suffix) == 0);
}

/* [Audit Fix 3-3] Accurately count wrapper execve hops (e.g. aegis-privsep -> aegis-init -> target) */
static void detect_wrapper_chain(int argc, char *argv[], int start_idx,
                                 int *out_execs, const char **out_real_target) {
    int exec_hops = 1;
    int cur = start_idx;

    while (cur < argc) {
        if (ends_with(argv[cur], "aegis-privsep")) {
            exec_hops++;
            cur++;
            while (cur < argc && strcmp(argv[cur], "--") != 0) cur++;
            if (cur < argc && strcmp(argv[cur], "--") == 0) cur++;
        } else if (ends_with(argv[cur], "aegis-init")) {
            exec_hops++;
            cur++;
            while (cur < argc && strncmp(argv[cur], "--", 2) == 0) cur++;
        } else {
            break;
        }
    }

    *out_execs       = exec_hops;
    *out_real_target = (cur < argc) ? argv[cur] : argv[start_idx];
}

int main(int argc, char *argv[]) {
    int idx = 1;
    int manual_arm_execs = 0;

    while (idx < argc && strncmp(argv[idx], "--", 2) == 0) {
        if (strcmp(argv[idx], "--vpatch") == 0 && idx + 1 < argc) {
            g_vpatch_path = argv[idx + 1];
            idx += 2;
        } else if (strcmp(argv[idx], "--policy") == 0 && idx + 1 < argc) {
            g_policy_path = argv[idx + 1];
            idx += 2;
        } else if (strcmp(argv[idx], "--arm-execs") == 0 && idx + 1 < argc) {
            manual_arm_execs = atoi(argv[idx + 1]);
            idx += 2;
        } else if (strcmp(argv[idx], "--") == 0) {
            idx++;
            break;
        } else {
            break;
        }
    }

    if (idx >= argc || argv[idx][0] != '/') {
        fprintf(stderr,
                "Usage: %s [--vpatch <file>] [--policy <file>] [--arm-execs <N>] </abs/wrapper_or_target> [args...]\n",
                argv[0]);
        return EXIT_FAILURE;
    }

    const char *real_target = argv[idx];
    detect_wrapper_chain(argc, argv, idx, &g_arm_exec_target, &real_target);
    if (manual_arm_execs > 0) g_arm_exec_target = manual_arm_execs;

    reload_vpatch_table(g_vpatch_path);
    init_hooked_syscalls_bitmap();
    int ruleset_fd = build_opener_ruleset_from_policy(g_policy_path, real_target);

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0) {
        perror("[-] socketpair");
        return EXIT_FAILURE;
    }

    pid_t parent_pid = getpid();
    g_child_pid = fork();
    if (g_child_pid < 0) {
        perror("[-] fork");
        return EXIT_FAILURE;
    }

    if (g_child_pid == 0) {
        close(sv[0]);
        close(ruleset_fd);
#ifdef PR_SET_PTRACER
        prctl(PR_SET_PTRACER, (unsigned long)parent_pid, 0, 0, 0);
#endif
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) _exit(EXIT_FAILURE);

        int listener_fd = install_vpatch_listener_bpf();
        if (listener_fd < 0 || send_fd(sv[1], listener_fd) < 0) _exit(EXIT_FAILURE);
        close(listener_fd);
        close(sv[1]);

        execve(argv[idx], &argv[idx], environ);
        perror("[-] aegis-vpatch: execve failed");
        _exit(EXIT_FAILURE);
    }

    close(sv[1]);
    int listener_fd = recv_fd(sv[0]);
    close(sv[0]);
    if (listener_fd < 0) {
        fprintf(stderr, "[-] aegis-vpatch: failed to receive listener fd\n");
        return EXIT_FAILURE;
    }

    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGHUP);
    sigaddset(&mask, SIGUSR1);
    sigaddset(&mask, SIGCHLD);
    pthread_sigmask(SIG_BLOCK, &mask, NULL);

    g_opener.ruleset_fd = ruleset_fd;
    pthread_t opener_tid;
    if (pthread_create(&opener_tid, NULL, landlocked_opener_thread, NULL) != 0) return EXIT_FAILURE;
    pthread_mutex_lock(&g_opener.mtx);
    while (!g_opener.ready) pthread_cond_wait(&g_opener.cv_res, &g_opener.mtx);
    pthread_mutex_unlock(&g_opener.mtx);
    close(ruleset_fd);

    pthread_t med_tid;
    if (pthread_create(&med_tid, NULL, vpatch_mediation_thread, &listener_fd) != 0) return EXIT_FAILURE;

    int exit_code = EXIT_SUCCESS;
    for (;;) {
        int sig = 0;
        if (sigwait(&mask, &sig) != 0) continue;
        if (sig == SIGHUP) {
            reload_vpatch_table(g_vpatch_path);
        } else if (sig == SIGUSR1) {
            atomic_store(&g_phase3_lockdown, false);
            fprintf(stderr, "[+] aegis-vpatch: Phase-3 Lockdown manually cleared via SIGUSR1\n");
        } else if (sig == SIGCHLD) {
            int status = 0;
            if (waitpid(g_child_pid, &status, WNOHANG) == g_child_pid) {
                exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : (128 + WTERMSIG(status));
                break;
            }
        }
    }

    close(listener_fd);
    return exit_code;
}
