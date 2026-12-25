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

#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <sys/tty.h>
#include <stdint.h>
#include <cell/cell_fs.h>

typedef unsigned long long u64;
typedef unsigned int u32;
typedef long long s64;

static char obuf[4096];
static int  olen;

#define FS_WRITE_FLAGS (0x001 | 0x040 | 0x200)
#define ERKLOG_HDD "/dev_hdd0/tmp/erk.log"
#define ERKLOG_USB "/dev_usb000/erk.log"
static int g_logfd = -1;
static int g_logwhere = -1;

#ifndef ERKLOG
#define ERKLOG 1
#endif

static void flog_open(void)
{
#if ERKLOG

    if (cellFsOpen(ERKLOG_USB, FS_WRITE_FLAGS, &g_logfd, NULL, 0) == 0) { g_logwhere = 1; return; }
    if (cellFsOpen(ERKLOG_HDD, FS_WRITE_FLAGS, &g_logfd, NULL, 0) == 0) { g_logwhere = 0; return; }
#endif
    g_logfd = -1;
}

#define ERKKEY_USB "/dev_usb000/eid_root_key.bin"
#define ERKKEY_HDD "/dev_hdd0/tmp/eid_root_key.bin"

static int  g_keywhere = -1;
static u64  g_keyrc = ~0ULL;

static void key_write(const unsigned char *key, int len) {
    int fd = -1, i, allzero = 1;
    uint64_t nw = 0;

    for (i = 0; i < len; i++) if (key[i]) { allzero = 0; break; }
    if (allzero) return;

    g_keyrc = (u64)cellFsOpen(ERKKEY_USB, FS_WRITE_FLAGS, &fd, NULL, 0);

    if (g_keyrc == 0 && fd >= 0) {
        g_keywhere = 1;
    } else {
        g_keyrc = (u64)cellFsOpen(ERKKEY_HDD, FS_WRITE_FLAGS, &fd, NULL, 0);
        if (g_keyrc != 0 || fd < 0) return;
        g_keywhere = 0;
    }

    cellFsWrite(fd, key, (uint64_t)len, &nw);
    cellFsFsync(fd);
    cellFsClose(fd);
}


static void os(const char *s) {
    while (*s && olen < (int)sizeof obuf - 1) obuf[olen++] = *s++;
}

static void oflush(void) {
    unsigned int w = 0;

    if (olen) {
        sys_tty_write(SYS_TTYP_PPU_STDOUT, obuf, olen, &w);
        if (g_logfd >= 0) {
            uint64_t nw = 0;
            cellFsWrite(g_logfd, obuf, (uint64_t)olen, &nw);
            cellFsFsync(g_logfd);
        }
    }

    olen = 0;
}


static void ohex(u64 v) {
    char t[19]; int i;
    t[0] = '0'; t[1] = 'x';
    for (i = 0; i < 16; i++) t[2 + i] = "0123456789abcdef"[(v >> (60 - 4 * i)) & 15];
    t[18] = 0; os(t);
}

static void odec(s64 v) {
    char t[24]; int n = 0, i;
    if (v < 0) { os("-"); v = -v; }
    if (v == 0) { os("0"); return; }
    while (v && n < 23) { t[n++] = (char)('0' + (v % 10)); v /= 10; }
    for (i = n - 1; i >= 0; i--) { char c[2]; c[0] = t[i]; c[1] = 0; os(c); }
}

u64 OFFSET_HVSC_REDIRECT = 0;

#define PORTAL_NUM 610
static u64 NR_PEEK = 6, NR_POKE = 7;

static u64 g_route_num = PORTAL_NUM;
static u64 g_rt_slotA, g_rt_slotB, g_rt_oA, g_rt_oB, g_rt_tbl;
static int g_rt_on;
static u64 kpeek(u64 addr);
static void kpoke(u64 addr, u64 val);
static void route_restore(void);

#include "ourprims.inc"

static u64 kpeek(u64 addr)        { return sys5(NR_PEEK, addr, 0, 0, 0, 0); }
static void kpoke(u64 addr, u64 v){ sys5(NR_POKE, addr, v, 0, 0, 0); }

#define hcall6(n, a1, a2, a3, a4, a5, a6, o1, o2, o3) \
    hcall7(n, a1, a2, a3, a4, a5, a6, 0, o1, o2, o3)

#ifndef CFWLV1
#define CFWLV1 0
#endif

#define BK_NONE (-1)
#define BK_182  0
#define BK_34   1
#define BK_SC11 2
#define BK_SC8  3
static int g_lv1bk =
#if CFWLV1
    BK_SC8;
#else
    BK_182;
#endif

u64 lv1_peek(u64 addr) {
    u64 o1 = 0, o2 = 0, o3 = 0;

    switch (g_lv1bk) {
    case BK_34:   return hcall6(34, addr, 0, 0, 0, 0, 0, &o1, &o2, &o3);
    case BK_SC11: return sys5(11, addr, 0, 0, 0, 0);
    case BK_SC8:  return sys5(8,  addr, 0, 0, 0, 0);
    default:      return hcall6(182, addr, 0, 0, 0, 0, 0, &o1, &o2, &o3);
    }
}

void lv1_poke(u64 addr, u64 value) {
    u64 o1 = 0, o2 = 0, o3 = 0;
    switch (g_lv1bk) {
    case BK_34:   hcall6(35, addr, value, 0, 0, 0, 0, &o1, &o2, &o3); return;
    case BK_SC11:
    case BK_SC8:  sys5(9, addr, value, 0, 0, 0); return;
    default:      hcall6(183, addr, value, 0, 0, 0, 0, &o1, &o2, &o3); return;
    }
}

static int pick_lv1_backend(void) {
    static const char *NM[4] = { "hcall 182/183", "hcall 34/35", "syscall 11/9", "syscall 8/9" };
    static const int ORDER[4] = { BK_182, BK_34, BK_SC11, BK_SC8 };

    const u64 HVTBL = 0x372D08ULL;

    int saved = g_lv1bk, i;

    for (i = 0; i < 4; i++) {
        u64 e0, e1;
        g_lv1bk = ORDER[i];
        os("[ERK] lv1 via "); os(NM[ORDER[i]]); os(" : "); oflush();

        e0 = lv1_peek(HVTBL + 0);
        e1 = lv1_peek(HVTBL + 8);

        ohex(e0); os(" "); ohex(e1);

        if (e0 >= 0x1000ULL && e0 < 0x800000ULL &&
            e1 >= 0x1000ULL && e1 < 0x800000ULL) {
            os("   WORKS\r\n"); oflush();
            return ORDER[i];
        }

        os("   no\r\n"); oflush();
    }

    g_lv1bk = saved;

    return BK_NONE;
}

u64  lv2_peek(u64 addr) { return sys5(NR_PEEK, addr, 0, 0, 0, 0); }
void lv2_poke(u64 addr, u64 v) { sys5(NR_POKE, addr, v, 0, 0, 0); }

void lv2_poke32(u64 a, u32 v) {
    u64 al = a & ~7ULL, cur = lv2_peek(al);
    if (a & 4) cur = (cur & ~0xFFFFFFFFULL) | (u64)v;
    else       cur = (cur & 0xFFFFFFFFULL) | ((u64)v << 32);
    lv2_poke(al, cur);
}

void lv2_poke16(u64 a, unsigned short v) {
    u64 al = a & ~7ULL, cur = lv2_peek(al);

    int sh = 48 - 8 * (int)(a & 6);
    cur = (cur & ~(0xFFFFULL << sh)) | ((u64)v << sh);
    lv2_poke(al, cur);
}

void lv2_poke8(u64 a, unsigned char v) {
    u64 al = a & ~7ULL, cur = lv2_peek(al);
    int sh = 56 - 8 * (int)(a & 7);
    cur = (cur & ~(0xFFULL << sh)) | ((u64)v << sh);

    lv2_poke(al, cur);
}

int lv1_insert_htab_entry(u64 htab_id, u64 hpte_group, u64 hpte_v, u64 hpte_r, u64 bolted_flag, u64 flags, u64 *hpte_index, u64 *hpte_evicted_v, u64 *hpte_evicted_r) {
    u64 o1 = 0, o2 = 0, o3 = 0;
    u64 rc = hcall6(158, htab_id, hpte_group, hpte_v, hpte_r, bolted_flag, flags, &o1, &o2, &o3);
    if (hpte_index)      *hpte_index = o1;
    if (hpte_evicted_v)  *hpte_evicted_v = o2;
    if (hpte_evicted_r)  *hpte_evicted_r = o3;
    return (int)rc;
}

int lv1_write_htab_entry(u64 vas_id, u64 index, u64 hi, u64 lo) {
    u64 o1 = 0, o2 = 0, o3 = 0;

    return (int)hcall6(1, vas_id, index, hi, lo, 0, 0, &o1, &o2, &o3);
}

#include "common.h"
#ifndef OPD1630
#define OPD1630 0
#endif
#if !OPD1630

#undef  PAYLOAD_OPD_OFFSET
#define PAYLOAD_OPD_OFFSET  g_opd
static u64 g_opd = (0x8000000000000000ULL | 0x7F3400ULL);
#endif
#include "erk.h"
#include "mm.h"
#include "payload.h"
#include "evilnat/payload_481C_489C.h"
#include "evilnat/payload_481D_489D.h"
#include "evilnat/mm.cpp"
#include "evilnat/payload.cpp"

static int run_payload(u64 arg, u64 arg_size) {
    return (int)sys5(SYSCALL_RUN_PAYLOAD, arg, arg_size, 0, 0, 0);
}

static const long int payload_size = 0x32E0;

static unsigned char payload[0x32E0];
u64 toc = 0;

static u64 htab_ori, map1_ori, map2_ori, spe_ori, permission_ori, OPD1_ori, OPD2_ori;

static u64 patches[8] = {
    HTAB_PROTECTION_OFFSET, HTAB_PROTECTION_PATCH,
    MAP1_OFFSET,            MAP1_PATCH,
    MAP2_OFFSET,            MAP2_PATCH,
    SPE_REGISTER_OFFSET,    SPE_REGISTER_PATCH
};

static int make_patches(void) {
    htab_ori = lv1_peek(HTAB_PROTECTION_OFFSET);
    map1_ori = lv1_peek(MAP1_OFFSET);
    map2_ori = lv1_peek(MAP2_OFFSET);
    spe_ori  = lv1_peek(SPE_REGISTER_OFFSET);
    permission_ori = lv2_peek(PERMISSION_OFFSET);
    OPD1_ori = lv2_peek(OPD_OFFSET + 0);
    OPD2_ori = lv2_peek(OPD_OFFSET + 8);

    for (int i = 0; i < 7; i += 2) {
        lv1_poke(patches[i], patches[i + 1]);
        if (lv1_peek(patches[i]) != patches[i + 1])
            return 2;
    }

    lv2_poke(PERMISSION_OFFSET, PERMISSION_PATCH);

    return 0;
}

static int restore_patches(void) {
    lv1_poke(HTAB_PROTECTION_OFFSET, htab_ori);
    lv1_poke(MAP1_OFFSET, map1_ori);
    lv1_poke(MAP2_OFFSET, map2_ori);
    lv1_poke(SPE_REGISTER_OFFSET, spe_ori);
    lv2_poke(PERMISSION_OFFSET, permission_ori);
    lv2_poke(OPD_OFFSET + 0, OPD1_ori);
    lv2_poke(OPD_OFFSET + 8, OPD2_ori);
    return 0;
}


static unsigned char keybuf[METLDR_SIZE] __attribute__((aligned(128)));

static int erk_dump_key(unsigned char output[0x30]) {
    int result = 1, payload_installed = 0, patches_installed = 0;

    if (lv2_peek(CEX_OFFSET) == CEX) {
        OFFSET_HVSC_REDIRECT = REDIRECT_OFFSET;
        memcpy(payload, payload_481C_489C, sizeof(payload_481C_489C));
        toc = TOC_OFFSET;

    } else if (lv2_peek(CEX_OFFSET - 0x10) == CEX) {
        OFFSET_HVSC_REDIRECT = REDIRECT_490_OFFSET;
        toc = TOC_490_OFFSET;
        return -10;

    } else if (lv2_peek(DEX_OFFSET) == DEX) {
        OFFSET_HVSC_REDIRECT = REDIRECT_DEX_OFFSET;
        memcpy(payload, payload_481D_489D, sizeof(payload_481D_489D));
        toc = TOC_DEX_OFFSET;

    } else {
        return -1;
    }

    os("[ERK] toc "); ohex(toc); os("\r\n"); oflush();

    lv2_copy_from_user(payload, PAYLOAD_OFFSET, payload_size);

    result = make_patches();

    os("[ERK] make_patches rc "); ohex((u64)(s64)result); os("\r\n"); oflush();

    if (result != 0) goto error;
    patches_installed = 1;

#if !OPD1630

    {
        static const u64 CAND[] = {
            0x8000000000000000ULL | 0x7F3400ULL,
            0x8000000000000000ULL | 0x7F4000ULL,
            0x8000000000000000ULL | 0x001630ULL,
        };

        const u64 MAGIC = 0xA5A5C0DE5A5A1234ULL;
        int picked = -1;


        for (int i = 0; i < 3 && picked < 0; i++) {
            u64 o0 = lv2_peek(CAND[i] + 0), o1 = lv2_peek(CAND[i] + 8), b0, b1;
            lv2_poke(CAND[i] + 0, MAGIC);
            lv2_poke(CAND[i] + 8, ~MAGIC);
            b0 = lv2_peek(CAND[i] + 0); b1 = lv2_peek(CAND[i] + 8);
            lv2_poke(CAND[i] + 0, o0);
            lv2_poke(CAND[i] + 8, o1);
            if (b0 == MAGIC && b1 == ~MAGIC) { picked = i; g_opd = CAND[i]; }
        }

        if (picked < 0) {
            os("[ERK] no writable opd, stopping\r\n"); oflush();
            result = -20; goto error;
        }

        os("[ERK] opd "); ohex(g_opd); os("\r\n"); oflush();
    }
#endif

    result = install_payload();

    os("[ERK] install_payload rc "); ohex((u64)(s64)result);
    os("\r\n"); oflush();
    if (result != 0) goto error;

    payload_installed = 1;

    if (lv2_peek(PAYLOAD_OPD_OFFSET) != PAYLOAD_OFFSET || lv2_peek(PAYLOAD_OPD_OFFSET + 8) != toc) {
        os("[ERK] descriptor did not land, stopping\r\n"); oflush();
        result = -21; goto error;
    }

    memset(keybuf, 0, 0x100);
    result = run_payload((u64)(unsigned long)keybuf, EID_ROOT_KEY_SIZE);
    os("[ERK] run_payload rc "); ohex((u64)(s64)result); os("\r\n"); oflush();
    if (result != 0) goto error;

    memcpy(output, keybuf, EID_ROOT_KEY_SIZE);
    result = 0;

error:
    if (payload_installed) remove_payload();
    if (patches_installed) restore_patches();

    return result;
}

int main(int argc, char **argv)
{
    unsigned char key[0x30];
    int rc = -99;

    (void)argc; (void)argv;
    memset(key, 0, sizeof key);

    flog_open();

    os("\r\n[ERKDUMP] Evilnat EID dumper on HEN\r\n");
    os("[ERKDUMP] log -> ");
    os(g_logwhere == 0 ? ERKLOG_HDD : g_logwhere == 1 ? ERKLOG_USB : "none (open failed)");
    os("\r\n");

    oflush();

    if (route_install() == 0) {
        int bk = pick_lv1_backend();
        if (bk == BK_NONE) {

            os("[ERK] no lv1 access, run the installer pkg fisrt\r\n");
            oflush();

        } else {
            g_lv1bk = bk;
            rc = erk_dump_key(key);
            if (rc == 0) key_write(key, 0x30);
        }

        route_restore();
    }

    os("[ERKDUMP] rc "); ohex((u64)(s64)rc); os("\r\n");
    {
        int allzero = 1, nz = 0, i;
        for (i = 0; i < 0x30; i++) if (key[i]) { allzero = 0; nz++; }
        os("[ERKDUMP] key: ");

        if (allzero) {
            os("all zero, nothing recovered\r\n");

        } else {
            os("0x30 bytes, "); odec((s64)nz); os(" non-zero -> ");
            os(g_keywhere == 1 ? ERKKEY_USB : g_keywhere == 0 ? ERKKEY_HDD : "NOT WRITTEN");
            if (g_keywhere < 0) { os(", open rc "); ohex(g_keyrc); }
            os("\r\n[ERKDUMP] bytes not logged\r\n");
        }
    }

    oflush();

    if (g_logfd >= 0) cellFsClose(g_logfd);
    return 0;
}
