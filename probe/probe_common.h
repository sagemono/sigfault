// sigfault v1.0.0
//
// Mae'r Cymraeg yn iaith gwreiddiol Cymru
//
// Mae Cymraeg yn diddorol iawn ac mae'r cyfrifiadur wedi siarad yn naturiol
//
// Nadolig Llawen
//
// sagemono 2026
//
// https://sage.derg.lol/2026/sigfault/

#ifndef PROBE_COMMON_H
#define PROBE_COMMON_H

#define main erkdump_main
#include "../erkdump/main.c"
#undef main

#ifdef LV0LDR2
#include "lv0ldr2_header.inc"
#define STOP_WIN 0x36D5ULL
#else
#include "metldr2_header.inc"
#define STOP_WIN 0x36D2ULL
#endif

#ifndef FORCE
#define FORCE 0
#endif
#ifndef HARNESS
#define HARNESS 0
#endif

#define STOP_FIXED 0x0020ULL
#define BE_MMIO 0x20000000000ULL
#define SPE_STRIDE 0x80000ULL
#define M_CONTEXT 0x28ULL
#define M_PS 0x38ULL
#define M_PRIV1 0x40ULL

// goddamn boilerplate
static u64 lb_hcall6o(u64 n, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6, u64 a7, u64 out[6]) {
    register u64 r3 __asm__("r3") = n, r4 __asm__("r4") = a1, r5 __asm__("r5") = a2,
                 r6 __asm__("r6") = a3, r7 __asm__("r7") = a4, r8 __asm__("r8") = a5,
                 r9 __asm__("r9") = a6, r10 __asm__("r10") = a7,
                 r11 __asm__("r11") = g_route_num;
    __asm__ volatile("sc" : "+r"(r3), "+r"(r4), "+r"(r5), "+r"(r6), "+r"(r7), "+r"(r8), "+r"(r9), "+r"(r10), "+r"(r11)
                     :
                     : "r0", "r12", "lr", "ctr", "xer", "cr0", "cr1", "cr5", "cr6", "cr7", "memory");
    if (out) {
        out[0] = r4; out[1] = r5; out[2] = r6;
        out[3] = r7; out[4] = r8; out[5] = r9;
    }
    return r3;
}

static u64 lb_hash(const u64 *w, int n) {
    u64 h = 0xCBF29CE484222325ULL;
    int i, b;

    for (i = 0; i < n; i++)
        for (b = 56; b >= 0; b -= 8) {
            h ^= (w[i] >> b) & 0xFFULL;
            h *= 0x100000001B3ULL;
        }

    return h;
}

static u64 lb_tb(void) {
    u64 t;
    __asm__ volatile ("mftb %0" : "=r"(t));
    return t;
}

#ifdef WITH_SCREEN
#include "screen.h"
static char lbline[160];
static int  lblen;
static void lb_put(const char *s) {
    while (*s && lblen < (int)sizeof lbline - 1) lbline[lblen++] = *s++;
}

static void lb_hex(u64 v) {
    static const char H[] = "0123456789abcdef";
    int i;
    lb_put("0x");
    for (i = 60; i >= 0; i -= 4)
        if (lblen < (int)sizeof lbline - 1) lbline[lblen++] = H[(v >> i) & 0xF];
}
static void lb_end(void) { lbline[lblen] = 0; screen_putline(lbline); lblen = 0; }



#else
#define lb_put(s) ((void)0)
#define lb_hex(v) ((void)0)
#define lb_end() ((void)0)
#endif

static void cp(const char *what, u64 v) {
    os("[PROBE] "); os(what); os(" "); ohex(v); os("\r\n");
    oflush();
    lb_put("[PROBE] "); lb_put(what); lb_put(" "); lb_hex(v); lb_end();
}

static void say(const char *s) {
    os("[PROBE] "); os(s); os("\r\n");
    oflush();
    lb_put("[PROBE] "); lb_put(s); lb_end();
}

static u64 rd32(u64 a) { return lv1_peek(a & ~7ULL) & 0xFFFFFFFFULL; }
static void wr32(u64 a, u64 v) { lv1_poke(a & ~7ULL, v & 0xFFFFFFFFULL); }

static int status_sane(u64 st) { return (st & 0xF800ULL) == 0; }

static u64 g_lastrc;

static int lb_save(const char *name, const unsigned char *buf, int len) {
    char path[80];
    int fd = -1, p, i, n;
    uint64_t nw = 0;

    for (p = 0; p < 8; p++) {
        const char *pre = "/dev_usb00";
        // todo:
        // mount to /dev_home/ for kit

        n = 0;
        for (i = 0; pre[i]; i++) path[n++] = pre[i];

        path[n++] = (char)('0' + p);
        path[n++] = '/';

        for (i = 0; name[i]; i++) path[n++] = name[i];
        path[n] = 0;

        if (cellFsOpen(path, FS_WRITE_FLAGS, &fd, NULL, 0) == 0 && fd >= 0) {
            cellFsWrite(fd, buf, (uint64_t)len, &nw);
            cellFsFsync(fd);
            cellFsClose(fd);
            return p;
        }
    }

    {
        const char *pre = "/dev_hdd0/tmp/";
        n = 0;
        for (i = 0; pre[i]; i++) path[n++] = pre[i];
        for (i = 0; name[i]; i++) path[n++] = name[i];
        path[n] = 0;
    }

    g_lastrc = (u64)cellFsOpen(path, FS_WRITE_FLAGS, &fd, NULL, 0);

    if (g_lastrc == 0 && fd >= 0) {

        cellFsWrite(fd, buf, (uint64_t)len, &nw);
        cellFsFsync(fd);
        cellFsClose(fd);
        return 100;
    }

    {
        const char *pre = "/app_home/";
        n = 0;
        for (i = 0; pre[i]; i++) path[n++] = pre[i];
        for (i = 0; name[i]; i++) path[n++] = name[i];
        path[n] = 0;
    }

    if (cellFsOpen(path, FS_WRITE_FLAGS, &fd, NULL, 0) == 0 && fd >= 0) {
        cellFsWrite(fd, buf, (uint64_t)len, &nw);
        cellFsFsync(fd);
        cellFsClose(fd);
        return 200;
    }

    return -1;
}

static unsigned char g_container[0x11000];

static u64 container_len(u64 at) {
    u64 size1 = lv1_peek(at + 0x00ULL) >> 32;
    u64 size2 = lv1_peek(at + 0x10ULL) >> 32;

    cp("container size1", size1);

    if (size1 == 0 || size1 != size2) {
        cp("container size2 disagrees", size2);
        return 0;
    }

    return size1 * 16ULL + 0x40ULL;
}

static void dump_container(u64 at, u64 len) {
    u64 i;
    int where;

    if (len == 0 || len > sizeof g_container) {
        cp("container too large to dump, size", len);
        return;
    }

    for (i = 0; i < len; i += 8) {
        u64 v = lv1_peek(at + i), b;

        for (b = 0; b < 8 && i + b < len; b++)
            g_container[i + b] = (unsigned char)(v >> (56 - 8 * b));
    }

    where = lb_save("metldr_container.bin", g_container, (int)len);

    cp("container dst (usb 0-7, 100 hdd, 200 app, -1 fail)",
       (u64)(s64)where);

        // todo: 
        // decrypt on kit and print plaintext boot string


    if (where < 0)
        cp("container open rc", g_lastrc);
}

static u64 find_spe_table(void) {
    u64 a;

    for (a = 0x300000ULL; a < 0x800000ULL; a += 8ULL) {
        u64 i, hits = 0, ok = 1;

        for (i = 0; i < 8 && ok; i++) {
            u64 p = lv1_peek(a + 8ULL * i);

            if (p == 0) continue;
            if (p < 0x400000ULL || p >= 0x1000000ULL) { ok = 0; break; }

            if (lv1_peek(p + M_PS) != BE_MMIO + SPE_STRIDE * i) { ok = 0; break; }
            hits++;
        }

        if (ok && hits >= 6) return a;
    }

    return 0;
}

#endif
