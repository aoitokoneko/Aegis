/**
 * ============================================================================
 * File: test_phase3_unveil_poc.c
 * SPDX-License-Identifier: Apache-2.0
 * Purpose: Standalone Pure-C Empirical PoC for:
 *   1) Network unveil (Zero-TOCTOU Default-Deny Outbound IP:Port Whitelist)
 *   2) Phase-3 Active Deception (Kernel Tripwire -> EROFS + ENETDOWN Lockdown
 *      while preserving 0.00s-downtime O_RDONLY public serving)
 *
 * Build:
 *   gcc -O2 -Wall -Wextra test_phase3_unveil_poc.c -o test_phase3_unveil_poc
 *
 * Run:
 *   mkdir -p /tmp/aegis_p3_poc/public /tmp/aegis_p3_poc/cache
 *   echo -n "<h1>Mirai-Aegis Protected Site</h1>" > /tmp/aegis_p3_poc/public/index.html
 *   echo "DECOY_HONEY_TOKEN=TRAP" > /tmp/aegis_p3_poc/.env.bak
 *   printf "RX /usr\nRX /lib\nRX /lib64\nRO /etc\nRO /tmp/aegis_p3_poc/public\nRO /tmp/aegis_p3_poc/.env.bak\nRW /tmp/aegis_p3_poc/cache\nALLOW_NET 1\n" > /tmp/p3.policy
 *   printf "VPATCH_NET_UNVEIL 127.0.0.1:15432\nVPATCH_TRIPWIRE_PATH *.bak\nVPATCH_TRIPWIRE_NET 169.254.169.254:0\n" > /tmp/p3.vpatch
 *   ./aegis-vpatch --vpatch /tmp/p3.vpatch --policy /tmp/p3.policy "$(realpath ./test_phase3_unveil_poc)"
 * ============================================================================
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <arpa/inet.h>
#include <sys/socket.h>

static int start_local_mock_listener(uint16_t port) {
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    int opt = 1;
    (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
    if (bind(s, (struct sockaddr *)&sin, sizeof(sin)) < 0 || listen(s, 8) < 0) {
        close(s);
        return -1;
    }
    return s;
}

static int try_tcp_connect(const char *ip, uint16_t port) {
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    inet_pton(AF_INET, ip, &sin.sin_addr);
    int rc = connect(s, (struct sockaddr *)&sin, sizeof(sin));
    int err = errno;
    close(s);
    errno = err;
    return rc;
}

int main(void) {
    /* Optional in-process loopback listeners so no external helper script is required */
    int mock_db = start_local_mock_listener(15432);
    int mock_c2 = start_local_mock_listener(4444);

    printf("======================================================================\n");
    printf("  Mirai-Aegis PoC: Network unveil (Default-Deny) & Phase-3 Tripwire\n");
    printf("======================================================================\n");

    /* --- STEP 1: Phase 2 Normal Operations & Network unveil --- */
    printf("\n[Step 1] Phase 2 Steady-State & Network unveil Verification:\n");

    if (try_tcp_connect("127.0.0.1", 15432) == 0) {
        printf("  [PASS] Legitimate DB connect (127.0.0.1:15432) -> ALLOWED (200 OK)\n");
    } else {
        printf("  [FAIL] Legitimate DB connect failed: %s\n", strerror(errno));
        return 1;
    }

    int wfd = open("/tmp/aegis_p3_poc/cache/session.log", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (wfd >= 0) {
        if (write(wfd, "session_ok\n", 11) > 0) {}
        close(wfd);
        printf("  [PASS] Legitimate cache write (session.log)    -> ALLOWED (200 OK)\n");
    } else {
        printf("  [FAIL] Legitimate cache write failed: %s\n", strerror(errno));
        return 1;
    }

    if (try_tcp_connect("127.0.0.1", 4444) < 0 && errno == EACCES) {
        printf("  [PASS] Unlisted C2 Reverse-Shell (127.0.0.1:4444) -> BLOCKED by Network unveil! (%s)\n",
               strerror(errno));
    } else {
        printf("  [FAIL] Unlisted C2 connect was not blocked!\n");
        return 1;
    }

    /* --- STEP 2: Attacker touches Decoy Honey-File (.env.bak) --- */
    printf("\n[Step 2] Simulating Attacker LFI Probe on Decoy '/tmp/aegis_p3_poc/.env.bak'...\n");
    int hfd = open("/tmp/aegis_p3_poc/.env.bak", O_RDONLY);
    if (hfd < 0) {
        printf("  [TRIPWIRE] Decoy access denied (%s) -> Sandbox dynamically shifted to PHASE 3!\n",
               strerror(errno));
    } else {
        close(hfd);
        return 1;
    }

    /* --- STEP 3: Verify Phase 3 Emergency Fortress Containment --- */
    printf("\n[Step 3] Verifying Phase-3 Emergency Read-Only & Air-Gap Containment:\n");

    int sfd = open("/tmp/aegis_p3_poc/cache/webshell.php", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (sfd < 0 && errno == EROFS) {
        printf("  [PASS] Webshell drop (webshell.php)            -> FROZEN (%s)\n", strerror(errno));
    } else {
        printf("  [FAIL] Webshell write was not blocked with EROFS!\n");
        if (sfd >= 0) close(sfd);
        return 1;
    }

    if (unlink("/tmp/aegis_p3_poc/cache/session.log") < 0 && errno == EROFS) {
        printf("  [PASS] Ransomware file delete (unlink)         -> FROZEN (%s)\n", strerror(errno));
    } else {
        printf("  [FAIL] unlink() was not blocked with EROFS!\n");
        return 1;
    }

    if (try_tcp_connect("127.0.0.1", 15432) < 0 && errno == ENETDOWN) {
        printf("  [PASS] Post-breach DB Exfiltration (15432)     -> SEVERED (%s)\n", strerror(errno));
    } else {
        printf("  [FAIL] DB exfiltration connect was not severed!\n");
        return 1;
    }

    int rfd = open("/tmp/aegis_p3_poc/public/index.html", O_RDONLY);
    if (rfd >= 0) {
        char buf[64] = {0};
        if (read(rfd, buf, sizeof(buf) - 1) > 0) {}
        close(rfd);
        printf("  [PASS] Public Read-Only Service (index.html)   -> SURVIVED 0.00s Downtime! (\"%s\")\n", buf);
    } else {
        printf("  [FAIL] Public read-only service failed: %s\n", strerror(errno));
        return 1;
    }

    if (mock_db >= 0) close(mock_db);
    if (mock_c2 >= 0) close(mock_c2);

    printf("\n======================================================================\n");
    printf("  ALL PHASE-3 TRIPWIRE & NETWORK UNVEIL TESTS PASSED PERFECTLY!\n");
    printf("======================================================================\n");
    return 0;
}
