/**
 * ============================================================================
 * File: test_heartbleed_poc.c
 * SPDX-License-Identifier: Apache-2.0
 * Purpose: Empirical PoC contrasting Legacy Heap Residue vs. aegis-privsep
 *          (memfd_secret(2) Vault + Phase-2 Memory Evaporation at listen())
 *
 * Build:
 *   gcc -O2 -Wall -Wextra test_heartbleed_poc.c -o test_heartbleed_poc -ldl
 *
 * Run:
 *   1) Legacy Baseline (Both secrets leaked in RAM scan):
 *      ./test_heartbleed_poc --legacy
 *
 *   2) Hardened with aegis-privsep (0 bytes leaked in RAM scan):
 *      printf "EPHEMERAL db_boot AEGIS_DB_BOOT_PASS_2026_ULTRA_SECRET\nKEYLESS tls_master_key PRIVATE_KEY_RSA_PRIME_99887766_HEARTBLEED_TARGET\n" > /tmp/aegis.secrets
 *      ./aegis-privsep /tmp/aegis.secrets -- env LD_PRELOAD=./libaegis_privsep.so ./test_heartbleed_poc --hardened
 * ============================================================================
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <dlfcn.h>
#include <sys/socket.h>
#include <netinet/in.h>

/* Split needle construction so the scanner's own .rodata string does not self-match */
static void build_target_boot_secret(char *out, size_t sz) {
    snprintf(out, sz, "%s_%s_%s", "AEGIS_DB_BOOT", "PASS_2026", "ULTRA_SECRET");
}

static void build_target_master_key(char *out, size_t sz) {
    snprintf(out, sz, "%s_%s_%s", "PRIVATE_KEY_RSA", "PRIME_99887766", "HEARTBLEED_TARGET");
}

/* Simulated Heartbleed Attack: Scans all writable RAM VMAs in /proc/self/maps */
static size_t heartbleed_scan_process_ram(const char *needle, uintptr_t ignore_stack_addr) {
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) return 0;

    size_t needle_len = strlen(needle);
    size_t hits = 0;
    char line[512];

    while (fgets(line, sizeof(line), fp)) {
        uintptr_t start = 0, end = 0;
        unsigned long inode = 0;
        char perms[8] = {0}, path[256] = {0};
        int n = sscanf(line, "%lx-%lx %7s %*s %*s %lu %255[^\r\n]", &start, &end, perms, &inode, path);
        if (n < 4 || perms[0] != 'r' || perms[1] != 'w') continue;
        if (inode != 0 && !strstr(path, "memfd") && !strstr(path, "secret")) continue;

        size_t region_sz = (size_t)(end - start);
        const uint8_t *p = (const uint8_t *)start;
        for (size_t offset = 0; offset + needle_len <= region_sz; offset++) {
            uintptr_t cur = start + offset;
            if (cur >= ignore_stack_addr && cur < ignore_stack_addr + 256) continue;
            if (memcmp(p + offset, needle, needle_len) == 0) {
                hits++;
                printf("    [!] HEARTBLEED HIT #%zu at VMA 0x%lx (%s): \"%.48s\"\n",
                       hits, (unsigned long)cur, (n >= 5 ? path : "[anonymous/heap]"),
                       (const char *)(p + offset));
            }
        }
    }
    fclose(fp);
    return hits;
}

typedef int (*sign_fn_t)(const char *, const char *, char *, size_t);

int main(int argc, char **argv) {
    bool legacy_mode = (argc > 1 && strcmp(argv[1], "--legacy") == 0);
    printf("======================================================================\n");
    printf("  Mirai-Aegis Empirical PoC: Heartbleed RAM Dump vs. aegis-privsep\n");
    printf("  Mode: %s\n", legacy_mode ? "[LEGACY UNPROTECTED SERVER]" : "[AEGIS-PRIVSEP + PHASE-2 EVAPORATION]");
    printf("======================================================================\n");

    char *boot_buf = (char *)malloc(128);
    char *master_key_buf = (char *)malloc(128);
    if (!boot_buf || !master_key_buf) return 1;
    memset(boot_buf, 0, 128);
    memset(master_key_buf, 0, 128);

    /* ---------------- PHASE 1: Server Initialization ---------------- */
    printf("\n[Phase 1] Bootstrapping server & loading secrets...\n");
    if (legacy_mode) {
        build_target_boot_secret(boot_buf, 128);
        build_target_master_key(master_key_buf, 128);
        printf("  -> Legacy init loaded boot secret (len=%zu) and master key (len=%zu) into heap.\n",
               strlen(boot_buf), strlen(master_key_buf));
    } else {
        int fd = open("/run/aegis/ephemeral/db_boot", O_RDONLY);
        if (fd < 0) {
            perror("  [ERROR] Phase 1 open(/run/aegis/ephemeral/db_boot) failed");
            return 1;
        }
        ssize_t r = read(fd, boot_buf, 127);
        close(fd);
        if (r <= 0) {
            fprintf(stderr, "  [ERROR] Failed to read ephemeral secret\n");
            return 1;
        }
        boot_buf[r] = '\0';
        printf("  -> Phase 1 Ephemeral secret verified & consumed for DB auth (len=%zd).\n", r);
    }

    /* ---------------- PHASE 2: Entering Network Loop (listen) ---------------- */
    printf("\n[Phase 2] Calling listen() to enter network serving state...\n");
    int srv_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (srv_sock >= 0) {
        (void)listen(srv_sock, 128);
    }

    if (!legacy_mode) {
        printf("\n[Attack Test 1] Simulating Phase-2 LFI re-open of /run/aegis/ephemeral/db_boot...\n");
        int lfi_fd = open("/run/aegis/ephemeral/db_boot", O_RDONLY);
        if (lfi_fd < 0) {
            printf("  -> [BLOCKED] open() denied in Phase 2 (errno=%d: %s)\n", errno, strerror(errno));
        } else {
            printf("  -> [FAILED] Secret file was still readable in Phase 2!\n");
            close(lfi_fd);
        }

        printf("\n[Service Check] Requesting Keyless Crypto-Oracle signature in Phase 2...\n");
        sign_fn_t fn_sign = (sign_fn_t)dlsym(RTLD_DEFAULT, "aegis_privsep_sign");
        if (fn_sign) {
            char sig[128] = {0};
            if (fn_sign("tls_master_key", "GET /api/v1/transfer HTTP/1.1", sig, sizeof(sig)) == 0) {
                printf("  -> [200 OK] Keyless signature generated by Vault: %.32s...\n", sig);
            } else {
                printf("  -> [ERROR] Keyless signature RPC failed!\n");
            }
        }
    }

    printf("\n[Attack Test 2] Launching Simulated HEARTBLEED Full-RAM Scanner (/proc/self/maps)...\n");
    char needle_boot[128] = {0};
    char needle_key[128] = {0};
    build_target_boot_secret(needle_boot, sizeof(needle_boot));
    build_target_master_key(needle_key, sizeof(needle_key));

    printf("  Scanning worker RAM for EPHEMERAL Boot Secret...\n");
    size_t boot_hits = heartbleed_scan_process_ram(needle_boot, (uintptr_t)needle_boot);

    printf("  Scanning worker RAM for MASTER Private Key...\n");
    size_t key_hits = heartbleed_scan_process_ram(needle_key, (uintptr_t)needle_key);

    printf("\n----------------------------------------------------------------------\n");
    printf("  HEARTBLEED RAM SCAN SUMMARY (%s):\n", legacy_mode ? "LEGACY" : "AEGIS-PRIVSEP");
    printf("    * Ephemeral Boot Secret exposures in worker RAM : %zu\n", boot_hits);
    printf("    * Master Private Key exposures in worker RAM    : %zu\n", key_hits);
    printf("----------------------------------------------------------------------\n");

    if (srv_sock >= 0) close(srv_sock);
    free(boot_buf);
    free(master_key_buf);
    return (!legacy_mode && (boot_hits > 0 || key_hits > 0)) ? 1 : 0;
}
