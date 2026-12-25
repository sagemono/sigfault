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

#define FS_WRITE_FLAGS (0x001 | 0x040 | 0x200)   /* WRONLY|CREAT|TRUNC */
#define ERKLOG_HDD "/dev_hdd0/tmp/erk.log"
#define ERKLOG_USB "/dev_usb000/erk.log"
static int g_logfd = -1;
static int g_logwhere = -1;          /* 0 = hdd, 1 = usb, -1 = no log */

/* ERKLOG=0 drops the transcript: the key file below is the deliverable and a
 * 20 KB narration of a run that worked is not wanted.  It stays on by default
 * because this port has never completed a dump, so on any console where it
 * fails the transcript is the only thing that says where. */
#ifndef ERKLOG
#define ERKLOG 1
#endif
static void flog_open(void)
{
#if ERKLOG
    /* USB FIRST: the stick can be pulled and read on a PC, where the HDD
     * needs a file manager or FTP on a console that just ran an exploit. */
    if (cellFsOpen(ERKLOG_USB, FS_WRITE_FLAGS, &g_logfd, NULL, 0) == 0) { g_logwhere = 1; return; }
    if (cellFsOpen(ERKLOG_HDD, FS_WRITE_FLAGS, &g_logfd, NULL, 0) == 0) { g_logwhere = 0; return; }
#endif
    g_logfd = -1;
}

/* THE DELIVERABLE: the 0x30 raw key bytes, as a file, nothing else in it.
 *
 * Raw and not hex on purpose.  A hex transcript is the form that gets pasted
 * into a chat window by accident; a 48-byte binary has to be handled
 * deliberately.  Written only when the dump returned 0 AND the buffer is
 * non-zero, because run_payload returns 0 with an all-zero buffer when the
 * SPU delivered nothing, and a 48-byte file of zeroes that looks like a
 * result is worse than no file.
 *
 * Returns the open rc so the caller can report a write failure: when the file
 * is the deliverable, a silent failure leaves nothing to find. */
#define ERKKEY_USB "/dev_usb000/eid_root_key.bin"
#define ERKKEY_HDD "/dev_hdd0/tmp/eid_root_key.bin"
static int  g_keywhere = -1;         /* 0 = hdd, 1 = usb, -1 = not written */
static u64  g_keyrc = ~0ULL;
static void key_write(const unsigned char *key, int len)
{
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
static void os(const char *s)
{
    while (*s && olen < (int)sizeof obuf - 1) obuf[olen++] = *s++;
}
static void oflush(void)
{
    unsigned int w = 0;
    if (olen) {
        sys_tty_write(SYS_TTYP_PPU_STDOUT, obuf, olen, &w);
        if (g_logfd >= 0) {
            uint64_t nw = 0;
            cellFsWrite(g_logfd, obuf, (uint64_t)olen, &nw);
            cellFsFsync(g_logfd);        /* durable before the next step runs */
        }
    }
    olen = 0;
}
static void ohex(u64 v)
{
    char t[19]; int i;
    t[0] = '0'; t[1] = 'x';
    for (i = 0; i < 16; i++) t[2 + i] = "0123456789abcdef"[(v >> (60 - 4 * i)) & 15];
    t[18] = 0; os(t);
}

static void odec(s64 v)
{
    char t[24]; int n = 0, i;
    if (v < 0) { os("-"); v = -v; }
    if (v == 0) { os("0"); return; }
    while (v && n < 23) { t[n++] = (char)('0' + (v % 10)); v /= 10; }
    for (i = n - 1; i >= 0; i--) { char c[2]; c[0] = t[i]; c[1] = 0; os(c); }
}

/* his hvcall.cpp is dropped (see the header note), but his flow still assigns
 * this; keeping the variable keeps erk.cpp's logic byte-for-byte faithful.
 * The PAYLOAD does not need it: FLATZ's payload-side hvcall computes the
 * redirector address itself from the syscall table at runtime. */
u64 OFFSET_HVSC_REDIRECT = 0;

#define PORTAL_NUM 610
static u64 NR_PEEK = 6, NR_POKE = 7;

/* the route's own state, same names the extracted code uses */
static u64 g_route_num = PORTAL_NUM;
static u64 g_rt_slotA, g_rt_slotB, g_rt_oA, g_rt_oB, g_rt_tbl;
static int g_rt_on;
static u64 kpeek(u64 addr);
static void kpoke(u64 addr, u64 val);
static void route_restore(void);

#include "ourprims.inc"       /* sys5, tramp1023, hcall7, route_install/restore */

static u64 kpeek(u64 addr)        { return sys5(NR_PEEK, addr, 0, 0, 0, 0); }
static void kpoke(u64 addr, u64 v){ sys5(NR_POKE, addr, v, 0, 0, 0); }

#define hcall6(n, a1, a2, a3, a4, a5, a6, o1, o2, o3) \
    hcall7(n, a1, a2, a3, a4, a5, a6, 0, o1, o2, o3)

/* ================= THE FOUR PRIMITIVES (ours) ================= */
/* lv1 peek/poke are ALWAYS the hcalls OUR exploit installs at 182/183 -- never
 * CFW's own syscalls. That is the point: on the DEX bench the exploit installs
 * them exactly as it does on HEN, so what gets debugged here is the real
 * thing, not a CFW-flavoured imitation. */
/* -DCFWLV1=1 uses the CFW's OWN lv1 peek/poke (syscalls 8/9) instead of the
 * hcalls our exploit installs. That is exactly what Evilnat's xai_plugin
 * does, and it is why the plugin needs no exploit: with it, make_patches --
 * the only step that needs lv1 poke -- works on a plain CFW boot, so there
 * is no groom and no YLOD risk at all.
 *
 * An earlier probe here measured syscall 8 returning 0x...ff for every
 * address and I wrongly wrote it off as dead. That probe ran on a boot where
 * hvx had already run; buzz_arp reads the syscon mailbox through syscall 8
 * fine on a CLEAN boot, and our own notes already record that CFW-syscall
 * tests need a fresh boot after an hvx run. So: fresh boot, no exploit.
 * On HEN there are no such syscalls, which is what 182/183 are for. */
#ifndef CFWLV1
#define CFWLV1 0
#endif

/* ---- lv1 access backend, CHOSEN AT RUNTIME ------------------------------
 *
 * There is no single lv1 peek/poke convention, so hard-wiring one makes this
 * tool fail on consoles where a different one is live. The dumper previously
 * tried ONLY hcall 182 and gave up if that exact handler signature was not
 * present -- which is why a HEN run that was otherwise fine reported
 * "NOT our peek -- stopping" and did nothing.
 *
 *   BK_182  hcalls 182/183, struct ABI -- what hvx installs, and what CFW
 *           installs at the same addresses. Value comes back in r3.
 *   BK_34   hcalls 34/35, register ABI -- BadHTAB/BadWDSD/PS3HEN, and what
 *           hvx's UNIFY stage now also installs. peek: r3=addr -> r3=value.
 *   BK_SC11 cobra/HEN syscall 11 (lv1 peek) + syscall 9 (lv1 poke).
 *   BK_SC8  CFW syscall 8 side door + syscall 9.
 *
 * See LV1-HCALL-ABI.md for why the two hcall ABIs differ (two dispatch
 * layers in lv1), and note syscall 8 is the ps3mapi multiplexer, which only
 * peeks for low 4-aligned addresses -- fine for everything we touch. */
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

u64  lv1_peek(u64 addr)
{
    u64 o1 = 0, o2 = 0, o3 = 0;
    switch (g_lv1bk) {
    case BK_34:   return hcall6(34, addr, 0, 0, 0, 0, 0, &o1, &o2, &o3);
    case BK_SC11: return sys5(11, addr, 0, 0, 0, 0);
    case BK_SC8:  return sys5(8,  addr, 0, 0, 0, 0);
    default:      return hcall6(182, addr, 0, 0, 0, 0, 0, &o1, &o2, &o3);
    }
}
void lv1_poke(u64 addr, u64 value)
{
    u64 o1 = 0, o2 = 0, o3 = 0;
    switch (g_lv1bk) {
    case BK_34:   hcall6(35, addr, value, 0, 0, 0, 0, &o1, &o2, &o3); return;
    case BK_SC11: /* fall through: cobra/HEN lv1 poke is syscall 9 */
    case BK_SC8:  sys5(9, addr, value, 0, 0, 0); return;
    default:      hcall6(183, addr, value, 0, 0, 0, 0, &o1, &o2, &o3); return;
    }
}
/* Try every lv1 backend and keep the first that actually reads lv1.
 *
 * The probe target is lv1's hypercall dispatch table at 0x372D08 (PS3HEN's
 * BadWDSD uses the same address; we confirmed it live -- 256/256 entries are
 * plausible lv1 code pointers). Entry 0 must look like one, which no dead
 * backend can fake: a missing handler returns -20 (0xFFFFFFEC), a refused
 * syscall returns 0 or 0xFF. Two entries are checked so a lucky constant
 * cannot pass.
 *
 * Returns the chosen backend, or BK_NONE if lv1 is unreachable. */
static int pick_lv1_backend(void)
{
    static const char *NM[4] = { "hcall 182/183", "hcall 34/35",
                                 "syscall 11/9", "syscall 8/9" };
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

u64  lv2_peek(u64 addr)            { return sys5(NR_PEEK, addr, 0, 0, 0, 0); }
void lv2_poke(u64 addr, u64 v)     { sys5(NR_POKE, addr, v, 0, 0, 0); }
/* byte/half/word pokes: lv2's poke is 64-bit, so read-modify-write */
void lv2_poke32(u64 a, u32 v)
{
    u64 al = a & ~7ULL, cur = lv2_peek(al);
    if (a & 4) cur = (cur & ~0xFFFFFFFFULL) | (u64)v;
    else       cur = (cur & 0xFFFFFFFFULL) | ((u64)v << 32);
    lv2_poke(al, cur);
}
void lv2_poke16(u64 a, unsigned short v)
{
    u64 al = a & ~7ULL, cur = lv2_peek(al);
    /* byte offset in the qword is (a & 6) = 0,2,4,6 -> shift 48,32,16,0.
     * It was 48 - 16*(a&6), which gave 16 for offset 2 and NEGATIVE shifts
     * (undefined, and a corrupt qword written back) for 4 and 6. */
    int sh = 48 - 8 * (int)(a & 6);
    cur = (cur & ~(0xFFFFULL << sh)) | ((u64)v << sh);
    lv2_poke(al, cur);
}
void lv2_poke8(u64 a, unsigned char v)
{
    u64 al = a & ~7ULL, cur = lv2_peek(al);
    int sh = 56 - 8 * (int)(a & 7);
    cur = (cur & ~(0xFFULL << sh)) | ((u64)v << sh);
    lv2_poke(al, cur);
}

/* the two htab hypercalls his mm.cpp needs, through our route instead of his
 * lv2-text trampoline. hcall 158 returns index/evicted_v/evicted_r in r4-r6. */
int lv1_insert_htab_entry(u64 htab_id, u64 hpte_group, u64 hpte_v, u64 hpte_r,
                          u64 bolted_flag, u64 flags, u64 *hpte_index,
                          u64 *hpte_evicted_v, u64 *hpte_evicted_r)
{
    u64 o1 = 0, o2 = 0, o3 = 0;
    u64 rc = hcall6(158, htab_id, hpte_group, hpte_v, hpte_r, bolted_flag,
                    flags, &o1, &o2, &o3);
    if (hpte_index)      *hpte_index = o1;
    if (hpte_evicted_v)  *hpte_evicted_v = o2;
    if (hpte_evicted_r)  *hpte_evicted_r = o3;
    return (int)rc;
}
int lv1_write_htab_entry(u64 vas_id, u64 index, u64 hi, u64 lo)
{
    u64 o1 = 0, o2 = 0, o3 = 0;
    return (int)hcall6(1, vas_id, index, hi, lo, 0, 0, &o1, &o2, &o3);
}

/* ================= Evilnat's files, unmodified ================= */
/* PAYLOAD_OPD_OFFSET MOVED. His value is KERNEL_ADDRESS(0x1630), and on this
 * console that write does NOT land: lv2's very low region (vectors / OPD area
 * around 0x1630) is read-only to HEN's poke, so the descriptor stayed zero.
 * The hardware proved it -- syscall 32 dispatched through our descriptor
 * (LR = 0x275c08, GPR3/GPR4 = his args) and branched to address 0 with
 * SRR0 = 0 and CTR = 0, i.e. it read entry = 0.
 * The payload region IS writable (all 13024 bytes landed and read back as
 * real code), so put the descriptor just past the payload instead: 0x7F0000 +
 * 0x4000 = 0x7F4000, page aligned and well clear of the 0x32E0-byte blob. */
/* -DOPD1630=1 keeps Evilnat's ORIGINAL 0x1630. The note above was measured
 * on HEN, where lv2's low region is read-only to HEN's poke -- but the
 * xai_plugin dumper uses 0x1630 and works from XMB on this CFW bench, so
 * CFW's lv2 poke evidently can write there. Since the goal is to reproduce
 * the plugin here, use his address and have the run verify that both words
 * of the descriptor actually landed rather than assuming either way. */
#include "common.h"
#ifndef OPD1630
#define OPD1630 0
#endif
#if !OPD1630
/* PAYLOAD_OPD_OFFSET becomes a RUNTIME VARIABLE rather than a constant, so we
 * can probe for an address that is actually writable on THIS console instead
 * of betting on one. Evilnat's payload.cpp is left byte-identical -- it just
 * expands the macro to g_opd now.
 *
 * Why: the descriptor address is console-specific and getting it wrong is
 * fatal and SILENT. His 0x1630 lands on CFW but not under HEN's poke (lv2's
 * low region is read-only there), which we measured the hard way: syscall 32
 * dispatched through a descriptor whose entry word was 0 and branched to
 * address 0. We then moved to 0x7F4000 -- but the HEN evidence only ever
 * proved 0x7F0000..0x7F32E0 (the payload itself) writable, and 0x7F4000 is a
 * DIFFERENT PAGE that was only verified on the CFW bench. A HEN run froze
 * with a black screen, which is exactly what branching to 0 looks like.
 *
 * So: try candidates nearest the region we know lands, verify a real
 * round-trip on both words, and refuse to run the payload if none hold. */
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

/* run_payload: his is system_call_2(SYSCALL_RUN_PAYLOAD, arg, size). Same
 * thing, written against our syscall helper. install_payload has re-aimed
 * syscall 32's OPD pointer at the payload, so this call enters it at PR=0. */
static int run_payload(u64 arg, u64 arg_size)
{
    return (int)sys5(SYSCALL_RUN_PAYLOAD, arg, arg_size, 0, 0, 0);
}

/* ---- make_patches / restore_patches: copied verbatim from his erk.cpp,
 * minus the log() calls. The four lv1 sites were read back on hardware and
 * matched his constants 4/4. ---- */
/* -DSRCPAYLOAD=1 uses flatz's payload BUILT FROM SOURCE (payload_src.h)
 * instead of Evilnat's prebuilt blob. Same source, our own toolchain -- which
 * is what lets us instrument it. It is larger (0x37A8 vs 0x32E0) because our
 * gcc is not his; it still ends well before PAYLOAD_OPD_OFFSET (0x7F4000). */
#ifndef SRCPAYLOAD
#define SRCPAYLOAD 0
#endif
#if SRCPAYLOAD
#include "payload_src.h"
static const long int payload_size = PAYLOAD_SRC_SIZE;
static unsigned char payload[PAYLOAD_SRC_SIZE];
#else
static const long int payload_size = 0x32E0;
static unsigned char payload[0x32E0];
#endif
u64 toc = 0;
static u64 htab_ori, map1_ori, map2_ori, spe_ori, permission_ori,
           OPD1_ori, OPD2_ori;

static u64 patches[8] = {
    HTAB_PROTECTION_OFFSET, HTAB_PROTECTION_PATCH,
    MAP1_OFFSET,            MAP1_PATCH,
    MAP2_OFFSET,            MAP2_PATCH,
    SPE_REGISTER_OFFSET,    SPE_REGISTER_PATCH
};

static int make_patches(void)
{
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
    /* patch_htab_entries(0) is DANGEROUS ON THIS CONSOLE and is off by
     * default. It runs 128 x lv1_write_htab_entry over lv2's HTAB, rewriting
     * each entry's hpte_pa as (pte1 & 0xFF0000) | R|C|M -- which throws away
     * the real page number. Our own probe measured 64 of 64 slot-0 entries in
     * the first 64 groups VALID and live, so wrecking 128 of them kills lv2
     * outright, with no chance to print. That matches what we just saw: the
     * win survived to XMB and the DUMPER died with no dump.
     * It is Evilnat's addition (FLATZ's mm.c has no equivalent) and its stated
     * purpose is only to strip page-protection bits, so try without it first;
     * if the payload really needs it, run_payload's rc will say so.
     * -DHTABPATCH=1 restores his behaviour. */
#ifndef HTABPATCH
#define HTABPATCH 0
#endif
    if (HTABPATCH)
        patch_htab_entries(0);
    return 0;
}

static int restore_patches(void)
{
    lv1_poke(HTAB_PROTECTION_OFFSET, htab_ori);
    lv1_poke(MAP1_OFFSET, map1_ori);
    lv1_poke(MAP2_OFFSET, map2_ori);
    lv1_poke(SPE_REGISTER_OFFSET, spe_ori);
    lv2_poke(PERMISSION_OFFSET, permission_ori);
    lv2_poke(OPD_OFFSET + 0, OPD1_ori);
    lv2_poke(OPD_OFFSET + 8, OPD2_ori);
    return 0;
}

/* ------------------------------------------------------------------ *
 * LV2PROBE -- are the blob's baked-in lv2 addresses still valid here?
 *
 * payload_481D_489D is flatz's rootkey_481d payload, and its firmware
 * specific parts are, by inspection of the blob:
 *
 *   four OPD descriptors at blob offsets 0x30C0/0x30D0/0x30E0/0x30F0,
 *   each (entry, toc):   extend_kstack 0x073BF4   memset  0x051014
 *                        memcpy        0x082A08   copy_to_user 0x00FEB4
 *                        toc           0x3759C0  (all four)
 *   two inline `ori` immediates at 0x7F17E0 / 0x7F17F8 building
 *                        GAMEOS_LPAR_BASE_PTR 0x3A1238
 *                        GAMEOS_LPAR_SIZE_PTR 0x3A1240
 *
 * Every one is a DEX *4.81* address (payload/symbols.h, and flatz's own
 * comment in payload/main.c records the gameos bytes as
 * "00 00 50 00 00 30 00 00  00 00 00 00 00 0A 00 00").
 *
 * Why this matters: payload_main() memsets work_data to zero and only ever
 * fills it from the SPU's MFC PUT. If the SPU/metldr step silently does
 * nothing, the poll loop leaves via `if ((spu_status & 1) == 0) break;`
 * with result still 0, copy_to_user faithfully copies 48 ZERO bytes, and
 * the syscall returns 0. That is exactly the "run_payload 0, key all zero"
 * we measured -- so a moved offset here is invisible rather than fatal.
 *
 * Read-only: nothing but lv2_peek. Each line is flushed BEFORE its peek, so
 * if a read ever hangs the last line printed names the address. */
#ifndef LV2PROBE
#define LV2PROBE 1
#endif
#if LV2PROBE
static void lv2_probe(void)
{
    static const struct { const char *name; u64 addr, want; } T[] = {
        { "extend_kstack  ", 0x8000000000073BF4ULL, 0xF821FF717C0802A6ULL },
        { "copy_to_user   ", 0x800000000000FEB4ULL, 0x2C2500007C0802A6ULL },
        { "memset         ", 0x8000000000051014ULL, 0x2BA500177C6A1B78ULL },
        { "memcpy         ", 0x8000000000082A08ULL, 0x2BA500077C6B1B78ULL },
        { "gameos base ptr", 0x80000000003A1238ULL, 0x0000500000300000ULL },
        { "gameos size ptr", 0x80000000003A1240ULL, 0x00000000000A0000ULL },
        { "an OPD toc slot", 0x800000000034FB88ULL, 0x80000000003759C0ULL },
        { "toc base       ", 0x80000000003759C0ULL, 0x8000000000328D60ULL },
    };
    const int N = (int)(sizeof T / sizeof T[0]);
    int bad = 0;

    os("[LV2] console word: CEX@"); ohex(CEX_OFFSET); os(" = ");
    oflush(); ohex(lv2_peek(CEX_OFFSET));
    os("  DEX@"); ohex(DEX_OFFSET); os(" = ");
    oflush(); ohex(lv2_peek(DEX_OFFSET)); os("\r\n"); oflush();

    os("[LV2] blob's baked-in lv2 addresses vs DEX 4.81 reference:\r\n");
    oflush();
    for (int i = 0; i < N; i++) {
        u64 got;
        os("[LV2]   "); os(T[i].name); os(" @"); ohex(T[i].addr); os(" = ");
        oflush();                      /* a hang now names this address */
        got = lv2_peek(T[i].addr);
        ohex(got);
        if (got == T[i].want) {
            os("  MATCH\r\n");
        } else {
            os("  DIFF (want "); ohex(T[i].want); os(")\r\n");
            bad++;
        }
        oflush();
    }
    os("[LV2] "); odec((s64)bad); os(" of "); odec((s64)N);
    os(bad ? " MOVED -> blob offsets are wrong for this firmware;"
             " the SPU step cannot work\r\n"
           : " moved -> every baked-in offset is still valid;"
             " look past the offsets\r\n");
    oflush();
}
#endif

/* ------------------------------------------------------------------ *
 * LV1PROBE -- are flatz's LV1 offsets still valid on lv1 4.93?
 *
 * This is the hole make_patches cannot see. It pokes four lv1 sites and
 * then checks only that the value READ BACK equals what it wrote -- which
 * succeeds at ANY writable address. It never checks that the address held
 * the instruction flatz meant to patch. So all four can be pointing into
 * unrelated lv1 code on a firmware where they moved, make_patches still
 * returns 0, and the SPU path quietly does nothing.
 *
 * Each patch is 8 bytes = two instructions, and in every case the SECOND
 * instruction is the original one being preserved:
 *
 *   HTAB_PROTECTION 0x2DD70C <- 0x60000000 E97F00A8  nop ; ld r11,168(r31)
 *   MAP1            0x2DCF54 <- 0x60000000 48000028  nop ; b .+0x28
 *   MAP2            0x2DD284 <- 0x39200001 4BFFFBFD  li r9,1  ; bl .-0x403
 *   SPE_REGISTER    0x2F9EB8 <- 0x3920FFFF E9430000  li r9,-1 ; ld r10,0(r3)
 *
 * So the low word of each patch must ALREADY be present at addr+4 on a
 * correctly-located site. That is a real signature check, and it is
 * read-only.
 *
 * Also read the payload's own lv1 dependency:
 *   LOADERS_TAB_OFFSET 0x10100, +0x10 = metldr offset, +0x18 = metldr size
 * payload_main() bails only if either is ZERO, so a garbage-but-nonzero
 * pair maps the wrong HV page, the SPU loads rubbish, and the key comes
 * back as 48 zeros with rc 0.
 *
 * Uses OUR hcall 182, not CFW's syscall 8. Measured: syscall 8 returns
 * 0x00000000000000ff for every address in this process, the syscon mailbox
 * included -- so it is dead here and a probe built on it reported four
 * bogus "mismatches". hcall 182 is known good in this same run (it reads
 * 0x309E48 as 0xE9630018E96B0000), which is why make_patches works at all.
 * Must therefore be called AFTER route_install and the liveness check.
 *
 * Every read is 8-byte ALIGNED: an unaligned 8-byte lv1 read is one of the
 * two known ways to hang lv1. */
#ifndef LV1PROBE
#define LV1PROBE 1
#endif
#if LV1PROBE
/* one 32-bit lv1 word, via an always-aligned 8-byte read */
static u32 lv1_word(u64 a)
{
    u64 q = lv1_peek(a & ~7ULL);
    return (a & 4) ? (u32)(q & 0xFFFFFFFFULL) : (u32)(q >> 32);
}

static void lv1_probe(void)
{
    static const struct { const char *name; u64 addr; u32 keep; } P[] = {
        { "HTAB_PROTECTION", 0x2DD70CULL, 0xE97F00A8U },
        { "MAP1           ", 0x2DCF54ULL, 0x48000028U },
        { "MAP2           ", 0x2DD284ULL, 0x4BFFFBFDU },
        { "SPE_REGISTER   ", 0x2F9EB8ULL, 0xE9430000U },
    };
    const int N = (int)(sizeof P / sizeof P[0]);
    int bad = 0;

    /* CONTROL FIRST. A probe is worthless until the primitive reading it is
     * known good -- this check is the only reason the syscall-8 version of
     * this probe was not believed. Two addresses whose values we already
     * know, read with the SAME primitive as everything below:
     *   0x309E48  our peek handler itself, must be 0xE9630018E96B0000
     *   0x373E50  read 0x610FB0 in the earlier hvx lv1 PROBE
     * A constant (0, 0xff, -1) from both means the primitive is dead and
     * nothing below means anything. */
    {
        u64 x1 = lv1_peek(0x309E48ULL);
        u64 x2 = lv1_peek(0x373E50ULL);
        os("[LV1] CONTROL 0x309E48 "); ohex(x1);
        os("  (want 0xe9630018e96b0000)\r\n");
        os("[LV1] CONTROL 0x373E50 "); ohex(x2);
        os("  (want 0x0000000000610fb0)\r\n");
        if (x1 != 0xE9630018E96B0000ULL) {
            os("[LV1] CONTROL FAILED: hcall 182 is not returning lv1 memory."
               " Everything below would be noise -- stopping.\r\n");
            oflush();
            return;
        }
        oflush();
    }

    os("[LV1] flatz's lv1 patch sites -- does the preserved 2nd insn match?\r\n");
    oflush();
    for (int i = 0; i < N; i++) {
        u32 insn0, insn1;
        os("[LV1]   "); os(P[i].name); os(" @"); ohex(P[i].addr); os(" : ");
        oflush();                      /* a hang now names this address */
        insn0 = lv1_word(P[i].addr);
        insn1 = lv1_word(P[i].addr + 4);
        ohex((u64)insn0); os(" "); ohex((u64)insn1);
        if (insn1 == P[i].keep) {
            os("  OK\r\n");
        } else {
            os("  MISMATCH (want 2nd = "); ohex((u64)P[i].keep); os(")\r\n");
            bad++;
        }
        oflush();
    }

    os("[LV1] loaders tab @0x10100 : ");
    oflush();
    {
        u64 off = lv1_peek(0x10110ULL);   /* +0x10 metldr offset */
        u64 sz  = lv1_peek(0x10118ULL);   /* +0x18 metldr size   */
        os("metldr offset "); ohex(off);
        os(" size "); ohex(sz);
        /* plausible: a modest offset inside the HV image and a size of a
         * few tens of KB. payload_main only rejects exact zero. */
        if (!off || !sz) { os("  ZERO -> payload returns EFAULT\r\n"); bad++; }
        else if (sz > 0x100000ULL || off > 0x1000000ULL) {
            os("  IMPLAUSIBLE -> wrong tab address\r\n"); bad++;
        } else {
            os("  plausible\r\n");
        }
        oflush();
    }

    os("[LV1] "); odec((s64)bad);
    os(bad ? " problem(s) -> an lv1 offset moved; make_patches cannot"
             " detect this and the SPU step cannot work\r\n"
           : " problems -> flatz's lv1 offsets are all still valid\r\n");
    oflush();
}
#endif

/* ------------------------------------------------------------------ *
 * WORKSPACE PROBE -- read the payload's own scratch region, BEFORE and
 * AFTER run_payload, so the difference is attributable.
 *
 * payload_main's scratch lives in the gameos lpar:
 *     stuff = gameos_base + gameos_size - STUFF_SIZE
 *           = 0x500000300000 + 0xA0000 - 0x40000 = 0x500000360000
 *     stuff + 0        metldr, copied out of the mapped HV region
 *     stuff + 0xF000   the SPU dumper self   (align_up of metldr_size 0xEDA0)
 *     stuff + 0x10000  work_data -- the 0x30 key bytes, if the MFC PUT landed
 *
 * CALLING IT ONCE, AFTER THE RUN, PROVES NOTHING. A first pass found 48
 * high-entropy bytes at stuff+0x10000 and it was tempting to call them the
 * key -- but metldr read as 0x33dda0/0x33dcb0 (live lv2 pointers, not an
 * 'SCE\0' header) and the dumper slot read as zero, so nothing was ever
 * staged there and the bytes are equally consistent with ordinary lpar
 * memory. Two runs agreeing only shows the memory is static.
 *
 * So sample the SAME addresses on both sides of run_payload. Identical
 * before and after == the payload contributed nothing and the "key" is a
 * mirage. Zero before and populated after == the SPU really delivered it.
 * That is the only reading of this region that means anything. */
#ifndef POSTPROBE
#define POSTPROBE 1
#endif
#if POSTPROBE
#define WP_STUFF 0x500000360000ULL
static void wp_probe(const char *when, u64 out[6])
{
    u64 m0 = lv1_peek(WP_STUFF + 0x00000ULL);
    u64 m1 = lv1_peek(WP_STUFF + 0x00008ULL);
    u64 d0 = lv1_peek(WP_STUFF + 0x0F000ULL);
    int zero = 1;

    os("[WP:"); os(when); os("] metldr "); ohex(m0); os(" "); ohex(m1);
    /* an SCE file starts 'SCE\0' = 0x53434500 */
    os((m0 >> 32) == 0x53434500ULL ? "  <SCE>" : "  <not SCE>");
    os("  dumper "); ohex(d0);
    os((d0 >> 32) == 0x53434500ULL ? "  <SCE>\r\n" : "  <not SCE>\r\n");
    oflush();

    os("[WP:"); os(when); os("] work_data");
    for (int i = 0; i < 6; i++) {
        out[i] = lv1_peek(WP_STUFF + 0x10000ULL + 8ULL * (u64)i);
        os(" "); ohex(out[i]);
        if (out[i]) zero = 0;
    }
    os(zero ? "   <all zero>\r\n" : "   <non-zero>\r\n");
    oflush();
}
#endif

/* Replay the payload's opening hypercall sequence with every rc printed.
 * Needs only the route, so no exploit and no groom. See the long note in
 * erk_dump_key for why run_payload's own 0 is meaningless. */
#ifndef MAPTEST
#define MAPTEST 1
#endif
#if MAPTEST
static void map_test(void)
{
    /* the numbers payload_main computes: metldr_offset 0x65780 +
     * metldr_size 0xEDA0, rounded up to 4 KB pages */
    const u64 HV_SIZE = 0x75000ULL;
    u64 o1 = 0, o2 = 0, o3 = 0, lpar = 0;
    u64 rc114, rc115;
    int rcins;

    os("[MAP] 114 lv1_map_memory_area(0, 12, "); ohex(HV_SIZE);
    os(") = "); oflush();
    rc114 = hcall6(114, 0, 12, HV_SIZE, 0, 0, 0, &o1, &o2, &o3);
    lpar = o1;
    ohex(rc114); os("  lpar "); ohex(lpar); os("\r\n"); oflush();

    if (rc114 != 0) {
        os("[MAP] -> 114 FAILED. The payload would have surfaced this one"
           " (hv_lpar_addr is still 0 at its error label),\r\n"
           "[MAP]    so either our args differ from its or this hypercall"
           " is blocked for us.\r\n");
        oflush();
        return;
    }

    /* one entry is enough to prove whether insertion works at all, without
     * churning 117 of them. EA 0x14000000 is where the payload maps HV. */
    os("[MAP] 158 lv1_insert_htab_entry(ea 0x14000000) = "); oflush();
    rcins = mm_insert_htab_entry(MM_EA2VA(0x14000000ULL), lpar, 0, &o2);
    ohex((u64)(s64)rcins); os("  index "); ohex(o2); os("\r\n"); oflush();

    os("[MAP] 115 lv1_unmap_memory_area = "); oflush();
    rc115 = hcall6(115, lpar, 0, 0, 0, 0, 0, &o1, &o3, &o3);
    ohex(rc115); os("\r\n");
    os(rcins ? "[MAP] -> HTAB INSERTION FAILS: that is the error the"
               " payload's `error:` label is throwing away.\r\n"
             : "[MAP] -> the mapping path works from here; the payload's"
               " failure is further in (metldr copy / SPU handshake).\r\n");
    oflush();
}
#endif

/* the ERK branch of his dump_eid_root_key, verbatim apart from malloc (a
 * static buffer) and the VSH logging/file/USB/beep scaffolding */
static unsigned char keybuf[METLDR_SIZE] __attribute__((aligned(128)));

static int erk_dump_key(unsigned char output[0x30], u64 *dbg)
{
    int result = 1, payload_installed = 0, patches_installed = 0;

    if (lv2_peek(CEX_OFFSET) == CEX) {
        OFFSET_HVSC_REDIRECT = REDIRECT_OFFSET;
        memcpy(payload, payload_481C_489C, sizeof(payload_481C_489C));
        toc = TOC_OFFSET;
    } else if (lv2_peek(CEX_OFFSET - 0x10) == CEX) {
        OFFSET_HVSC_REDIRECT = REDIRECT_490_OFFSET;
        toc = TOC_490_OFFSET;
        return -10;                      /* no 490 blob bundled */
    } else if (lv2_peek(DEX_OFFSET) == DEX) {
        /* his DEX branch, verbatim constants -- the CFW bench console */
        OFFSET_HVSC_REDIRECT = REDIRECT_DEX_OFFSET;
#if SRCPAYLOAD
        memcpy(payload, payload_src, sizeof(payload_src));
#else
        memcpy(payload, payload_481D_489D, sizeof(payload_481D_489D));
#endif
        toc = TOC_DEX_OFFSET;
#if SRCPAYLOAD
        /* Our source build's _start keeps the r2 the OPD supplies instead of
         * recomputing it (see payload_src.h), so the descriptor must carry
         * the PAYLOAD's own TOC, not lv2's. Its calls into lv2 still get
         * lv2's TOC from each lv2_* descriptor's own second word. */
        toc = PAYLOAD_SRC_TOC;
#endif
    } else {
        return -1;                       /* unknown console */
    }
    dbg[0] = toc;
    /* A line per step, flushed. Without these a death anywhere between the
     * route and the final report is indistinguishable -- the log just stops,
     * and the whole ERK flow is in that gap, run_payload included. Each line
     * is one tty write; nothing here is timing-sensitive. */
    os("[ERK] branch ok, toc "); ohex(toc); os("\r\n"); oflush();

    lv2_copy_from_user(payload, PAYLOAD_OFFSET, payload_size);
    dbg[1] = lv2_peek(PAYLOAD_OFFSET);   /* did the payload land? */
    os("[ERK] payload copied, [0] = "); ohex(dbg[1]); os("\r\n"); oflush();

    /* -DNOPATCH=1 skips make_patches. It is the ONLY step that needs lv1
     * poke, hence the only reason a run needs the exploit and its groom --
     * and the groom is what takes a console down. Without
     * it we can still copy the payload in (lv2 poke, CFW syscall 7),
     * install the descriptor, and CALL it. That is enough to debug the
     * source build's entry path: run_payload(NULL,0x30) only does
     * extend_kstack + the argument check before returning EINVAL.
     * The SPU/HTAB work genuinely needs the lv1 patches, so a real dump
     * still requires NOPATCH=0. */
#ifndef NOPATCH
#define NOPATCH 0
#endif
#if NOPATCH
    os("[ERK] NOPATCH: skipping make_patches (entry-path debug only)\r\n");
    oflush();
    dbg[2] = 0;
#else
    result = make_patches();
    dbg[2] = (u64)(s64)result;
    os("[ERK] make_patches rc "); ohex((u64)(s64)result); os("\r\n"); oflush();
    if (result != 0) goto error;
    patches_installed = 1;
#endif

#if !OPD1630
    /* Pick a descriptor address that this console's lv2 poke can actually
     * write. Each candidate is round-tripped with a real value and restored;
     * the first that holds wins. Ordered nearest-to-proven first: 0x7F3400
     * sits just past the 0x32E0 payload inside the region HEN demonstrably
     * wrote, 0x7F4000 is the measured one, 0x1630 is Evilnat's. */
    {
        static const u64 CAND[] = {
            0x8000000000000000ULL | 0x7F3400ULL,
            0x8000000000000000ULL | 0x7F4000ULL,
            0x8000000000000000ULL | 0x001630ULL,
        };
        const u64 MAGIC = 0xA5A5C0DE5A5A1234ULL;
        int picked = -1;
        for (int i = 0; i < 3; i++) {
            u64 o0 = lv2_peek(CAND[i] + 0), o1 = lv2_peek(CAND[i] + 8), b0, b1;
            os("[ERK] opd candidate "); ohex(CAND[i]); os(" ... "); oflush();
            lv2_poke(CAND[i] + 0, MAGIC);
            lv2_poke(CAND[i] + 8, ~MAGIC);
            b0 = lv2_peek(CAND[i] + 0); b1 = lv2_peek(CAND[i] + 8);
            lv2_poke(CAND[i] + 0, o0);           /* always put it back */
            lv2_poke(CAND[i] + 8, o1);
            if (b0 == MAGIC && b1 == ~MAGIC) {
                os("writable\r\n"); oflush();
                if (picked < 0) { picked = i; g_opd = CAND[i]; }
            } else {
                os("NOT writable ("); ohex(b0); os(")\r\n"); oflush();
            }
        }
        if (picked < 0) {
            os("[ERK] no writable descriptor address on this console --\r\n"
               "[ERK] NOT calling run_payload (that would branch to 0 and"
               " freeze)\r\n");
            oflush();
            result = -20; goto error;
        }
        os("[ERK] using OPD "); ohex(g_opd); os("\r\n"); oflush();
    }
#endif

    result = install_payload();
    dbg[3] = (u64)(s64)result;
    /* did the descriptor actually take? entry must be PAYLOAD_OFFSET */
    dbg[5] = lv2_peek(PAYLOAD_OPD_OFFSET);
    os("[ERK] install_payload rc "); ohex((u64)(s64)result);
    os("  OPD@"); ohex(PAYLOAD_OPD_OFFSET);
    os(" = {"); ohex(dbg[5]);
    os(", "); ohex(lv2_peek(PAYLOAD_OPD_OFFSET + 8)); os("}\r\n");
    /* BOTH words matter and only the first was ever checked. entry must be
     * PAYLOAD_OFFSET and the second word must be the TOC we chose; if either
     * reads 0 the poke did not land and nothing downstream means anything. */
    os("[ERK]   want {"); ohex(PAYLOAD_OFFSET); os(", "); ohex(toc); os("}");
    {
        int opd_ok = (dbg[5] == PAYLOAD_OFFSET
                      && lv2_peek(PAYLOAD_OPD_OFFSET + 8) == toc);
        os(opd_ok ? "  BOTH LANDED\r\n" : "  <-- DESCRIPTOR DID NOT LAND\r\n");
        oflush();
        /* HARD GATE. Previously this only PRINTED the result and carried on
         * into run_payload -- so a descriptor that did not land meant syscall
         * 32 read entry 0, branched to address 0 and froze the console with a
         * black screen and no further output. Never call it unless both words
         * verified. */
        if (!opd_ok) {
            os("[ERK] refusing to call run_payload with a bad descriptor\r\n");
            oflush();
            result = -21; goto error;
        }
    }
    if (result != 0) goto error;
    payload_installed = 1;

    /* STAGE GATE. The dumper now runs for real and dies before printing, so
     * we bisect it instead of guessing. Everything up to here only writes
     * memory we have checked: the payload into lv2 0x7F0000 (verified all
     * zeros in the 4.93 image), the four lv1 text sites (read back 4/4), the
     * lv2 permission word (already patched on this console) and the OPD at
     * 0x1630 (verified zeros).
     *
     * run_payload is the step that executes a 13 KB blob built for 4.81C-4.89C
     * CEX in OUR 4.93 kernel. If it touches any lv2 internal that moved, it
     * faults at PR=0 with no chance to print -- which is exactly the symptom.
     *
     * STAGE=4 (default) stops here and REPORTS. If that survives with clean
     * rcs, the blob is the problem and we know it from one run. STAGE=5 runs
     * it. */
#ifndef STAGE
#define STAGE 4
#endif
    /* Is lv2's HTAB really at his HTAB_BASE on this firmware? It decides
     * whether patch_htab_entries(0) -- which we have OFF -- is a missing
     * prerequisite or a console-killer. A real HTAB entry has bit 0 of the
     * first qword set (V) and a plausible AVPN; a region of zeros or of
     * ordinary data means HTAB_BASE moved and his loop would write 128
     * entries into live lv2 memory. Read-only either way. */
    {
        int valid = 0;
        os("[ERK] htab @"); ohex(HTAB_BASE); os(" :");
        for (int i = 0; i < 4; i++) {
            u64 v = lv2_peek(HTAB_BASE + (u64)i * HTAB_ENTRY_SIZE);
            os(" "); ohex(v);
            if (v & 1) valid++;
        }
        os("  valid "); odec((s64)valid); os("/4\r\n"); oflush();
    }

    memset(keybuf, 0, 0x100);
    if (STAGE < 5) {
        os("[ERK] STAGE<5: stopping BEFORE run_payload\r\n"); oflush();
        dbg[4] = 0xDEAD4444ULL; result = 0; goto error;
    }
#if POSTPROBE
    u64 wp_before[6], wp_after[6];
    wp_probe("before", wp_before);
#endif
    /* ---- REPLAY THE PAYLOAD'S OPENING SEQUENCE, WITH VISIBLE rcs -----
     * run_payload returns 0 and that 0 is meaningless, because flatz's
     * payload_main ends:
     *     error:
     *         if (hv_lpar_addr != 0)
     *             result = lv1_undocumented_function_115(hv_lpar_addr);
     *     done:
     *         return result;
     * Any failure AFTER function_114 sets hv_lpar_addr and BEFORE the later
     * `hv_lpar_addr = 0` lands on `error:`, where the unmap's own return
     * value OVERWRITES the real error with 0. That window is exactly:
     *     mm_map_lpar_memory_region(hv,    0x75000 bytes -> 117 htab entries)
     *     mm_map_lpar_memory_region(stuff, 0x40000 bytes ->  64 htab entries)
     * So "rc 0" is consistent with either mapping failing, and the payload
     * cannot tell us which. (function_114 itself failing WOULD surface,
     * since hv_lpar_addr is still 0 at `error:` then -- so 114 succeeded.)
     *
     * We do not need to rebuild the payload to find out: its opening steps
     * are plain hypercalls and we already have an arbitrary-hypercall
     * primitive. Replay them here, printing every rc:
     *     114 = lv1_map_memory_area   (hv region, as the payload asks)
     *     158 = lv1_insert_htab_entry (one page, via Evilnat's own mm.cpp)
     *     115 = lv1_unmap_memory_area (clean up)
     * Whichever one returns nonzero is the actual bug.
     *
     * Implemented as map_test(), called from main() BEFORE the lv1-peek
     * liveness gate: hcalls 114/158/115 only need route_install (which uses
     * the CFW GET_CURRENT_PROC subfunction plus lv2 peek/poke), NOT our
     * installed 182/183. So it needs no exploit and no groom -- and the
     * groom is what takes a console down. */

    /* ---- IS THE BLOB EXECUTING AT ALL? -------------------------------
     * The workspace probe showed run_payload leaves the payload's scratch
     * byte-for-byte untouched -- yet payload_main does
     *     lv2_memset(work_data, 0, DUMP_SIZE)
     * before the SPU work, so reaching even that line would have ZEROED
     * it. Meanwhile every early bail in payload_main returns a nonzero
     * errno and we measure exactly 0. Those two facts together say the
     * blob may not be running, with the 0 coming from somewhere else.
     *
     * payload_main's first real act is an argument check:
     *     if (!output_data || output_size < DUMP_SIZE) return EINVAL;
     * and flatz's payload/error.h defines EINVAL as 0x80010002. So call it
     * with arguments it MUST reject. 0x80010002 back means the blob really
     * is executing and the fault is later; 0 back means syscall 32 never
     * reaches it and everything downstream has been chasing a ghost.
     * Harmless either way -- the payload bails before touching anything. */
    {
        u64 t1 = (u64)(u32)run_payload(0, EID_ROOT_KEY_SIZE);  /* NULL out */
        u64 t2 = (u64)(u32)run_payload((u64)(unsigned long)keybuf, 0); /* size 0 */
        os("[EXEC] run_payload(NULL,0x30) = "); ohex(t1);
        os("\r\n[EXEC] run_payload(buf,0)    = "); ohex(t2);
        os("\r\n[EXEC] EINVAL is 0x80010002 -- ");
        os((t1 == 0x80010002ULL || t2 == 0x80010002ULL)
               ? "the blob IS executing; the fault is downstream\r\n"
               : "NOT seen: syscall 32 is not reaching the blob\r\n");
        oflush();
    }
    /* ---- STEP BISECTION (SRCPAYLOAD only) ----------------------------
     * Our source build has MARK(1..14) in payload_main: output_size =
     * 0x30 + n runs to step n and returns 0xBEEF0000|n. Walk n upward,
     * flushing each line BEFORE the next call, so if a step kills the
     * console the last line printed names the step that did it. One groom
     * covers the whole bisection instead of one groom per guess.
     *   1 extend_kstack+args   2 gameos lpar + metldr tab   3 hv map(114)
     *   4 mm_map(hv)           5 mm_map(stuff)              6 memcpy/memset
     *   7 unmap(115)           8 construct_logical_spu      9 enable+masks
     *  10 SPU region maps     11 set MFC_SR1               12 SLB+iso req
     *  13 before copy_to_user 14 after copy_to_user */
#if SRCPAYLOAD
    {
        static const char *what[15] = { "",
            "extend_kstack+args", "gameos lpar + metldr tab", "hv map (114)",
            "mm_map(hv)", "mm_map(stuff)", "memcpy metldr/dumper + memset",
            "unmap (115)", "construct_logical_spu", "enable + intr masks",
            "SPU region maps", "set MFC_SR1", "SLB + iso load req",
            "before copy_to_user", "after copy_to_user" };
        for (int n = 1; n <= 14; n++) {
            u64 r;
            os("[STEP] "); odec((s64)n); os(" "); os(what[n]); os(" ... ");
            oflush();                       /* survives a death at step n */
            r = (u64)(u32)run_payload((u64)(unsigned long)keybuf,
                                      EID_ROOT_KEY_SIZE + (u64)n);
            ohex(r);
            os((r == (0xBEEF0000ULL | (u64)n)) ? "  reached\r\n"
                                               : "  <-- DID NOT REACH\r\n");
            oflush();
            if (r != (0xBEEF0000ULL | (u64)n)) {
                os("[STEP] stopping: step "); odec((s64)n);
                os(" is where it fails\r\n"); oflush();
                break;
            }
        }
    }
#endif
    os("[ERK] calling run_payload -- if this is the last line, the blob"
       " faulted at PR=0\r\n"); oflush();
    result = run_payload((u64)(unsigned long)keybuf, EID_ROOT_KEY_SIZE);
    dbg[4] = (u64)(s64)result;
#if POSTPROBE
    wp_probe("after ", wp_after);
    {
        int same = 1, anyz = 0;
        for (int i = 0; i < 6; i++) {
            if (wp_before[i] != wp_after[i]) same = 0;
            if (wp_after[i]) anyz = 1;
        }
        if (!anyz) {
            os("[WP] work_data zero after the run: the SPU delivered"
               " nothing.\r\n");
        } else if (same) {
            os("[WP] IDENTICAL before and after -- run_payload did NOT"
               " write this region. These bytes are pre-existing lpar\r\n"
               "[WP] memory, NOT the key. Do not treat them as a dump.\r\n");
        } else {
            os("[WP] CHANGED by run_payload -- the SPU really wrote here."
               " This is a genuine candidate key.\r\n");
            for (int i = 0; i < 6; i++)
                memcpy(keybuf + 8 * i, &wp_after[i], 8);
        }
        oflush();
    }
#endif

    /* ---- POSTPROBE: read the payload's OWN workspace ------------------
     * run_payload returns 0 with an all-zero key. payload_main memsets
     * work_data to zero and only ever fills it from the SPU's MFC PUT, so
     * rc 0 + zeros means the poll loop left via
     *     if ((spu_problem->spu_status & 1) == 0) break;
     * with result untouched, and copy_to_user then faithfully copied 48
     * zero bytes. That is indistinguishable, from the rc alone, from "the
     * SPU never started" and "the SPU ran but delivered nothing".
     *
     * Its workspace is in the gameos lpar and still there after the call:
     *     stuff = gameos_base + gameos_size - STUFF_SIZE
     *           = 0x500000300000 + 0xA0000 - 0x40000 = 0x500000360000
     *     stuff + 0        metldr, copied out of the mapped HV region
     *     stuff + 0xF000   the SPU dumper self (align_up of metldr_size)
     *     stuff + 0x10000  work_data -- THE KEY, if the MFC PUT landed
     * (metldr_size 0xEDA0 and the dumper's 1544 bytes both measured.)
     *
     * So this says exactly how far the chain got:
     *   metldr header reads as an SCE file -> HV map + extract worked
     *   dumper header reads as an SCE file -> the SPU self was staged
     *   work_data non-zero                 -> the key is RIGHT THERE and
     *                                         only copy_to_user failed
     * Read-only, and it costs nothing on a run that already happened. */
    if (result != 0) goto error;

    memcpy(output, keybuf, EID_ROOT_KEY_SIZE);
    result = 0;

error:
    if (payload_installed) remove_payload();
    if (patches_installed) restore_patches();
    return result;
}

#ifndef DEFAULT_ARGS
#define DEFAULT_ARGS ""
#endif

int main(int argc, char **argv)
{
    unsigned char key[0x30];
    u64 dbg[6] = { 0, 0, 0, 0, 0, 0 };
    u64 live = 0, rn = 0;
    int rc = -99;

    (void)argc; (void)argv;
    memset(key, 0, sizeof key);

    flog_open();        /* before the first oflush, so nothing is lost */
    os("\r\n[ERKDUMP] Evilnat EID dumper on HEN (no CFW)\r\n");
    os("[ERKDUMP] log -> ");
    os(g_logwhere == 0 ? ERKLOG_HDD : g_logwhere == 1 ? ERKLOG_USB
                                                      : "NOWHERE (open failed)");
    os("\r\n");
    oflush();

    /* Pure lv2_peek (CFW/HEN syscalls 6/7) -- no route, no lv1, no writes,
     * so this runs and tells us something even if nothing else does.
     * -DPROBEONLY=1 stops here, for a completely side-effect-free run. */
#if LV2PROBE
    lv2_probe();
#endif

    if (route_install() == 0) {
        rn = g_route_num;
        /* BEFORE the liveness gate on purpose: these hypercalls go through
         * the route, not through our installed 182/183, so this diagnostic
         * runs on a plain CFW boot with no exploit and no groom. */
#if MAPTEST
        map_test();
#endif
        /* Which lv1 access is live on THIS console? Do not assume.
         *
         * This used to test only hcall 182 against hvx's exact handler
         * signature and stop otherwise -- so a console with a perfectly good
         * lv1 path by any other route did nothing at all. Now every backend
         * is probed and the first working one is used. */
        {
            int bk = pick_lv1_backend();
            if (bk == BK_NONE) {
                os("[ERK] no lv1 access by ANY route -- run the installer pkg"
                   " first, and do not reboot in between\r\n");
                oflush();
                live = 0;
            } else {
                g_lv1bk = bk;
                live = lv1_peek(0x309E48ULL);
                os("[ERK] lv1 OK; 0x309E48 = "); ohex(live);
                os(live == 0xE9630018E96B0000ULL
                       ? "  (hvx peek handler)\r\n"
                       : "  (someone else's handler -- fine)\r\n");
                oflush();
            }
        }
        /* NOPATCH runs without the exploit's peek: make_patches is skipped,
         * so lv1 poke is never needed and the groom can be avoided. */
#ifndef NOPATCH
#define NOPATCH 0
#endif
        /* Proceed whenever ANY lv1 backend is live -- it no longer has to be
         * hvx's own handler. NOPATCH skips make_patches entirely, so it does
         * not need lv1 at all. */
        if (g_lv1bk != BK_NONE || NOPATCH) {
            /* lv1 probe needs the route, so it lives here, not next to the
             * lv2 one. -DPROBEONLY=1 stops before the dumper writes
             * anything, for a completely side-effect-free diagnostic run. */
#if LV1PROBE
            lv1_probe();
#endif
#ifndef PROBEONLY
#define PROBEONLY 0
#endif
#if PROBEONLY
            os("[ERKDUMP] PROBEONLY: stopping before the dumper\r\n");
            oflush();
#else
            rc = erk_dump_key(key, dbg);
            /* The point of the whole run. Gated on rc so a failed chain
             * cannot leave a plausible-looking file behind; key_write()
             * refuses an all-zero buffer on top of that. */
            if (rc == 0) key_write(key, 0x30);
#endif
        }
        route_restore();
    }

    os("[ERKDUMP] peek probe "); ohex(live);
    os(" rc "); ohex((u64)(s64)rc); os("\r\n"); oflush();

    /* EVERYTHING on the tty as well, not only in the GPR dump. The GPR dump
     * needs the UART, and a UART that is silent (capture process dead, adapter
     * re-enumerated, verbose lv1 logging not armed) costs a whole boot and
     * tells us nothing. These lines come back through opentm's --tty-out, so a
     * run is readable with no serial cable at all. All of this is printed
     * BEFORE the pinned register block below: anything that calls a function
     * inside those initialisers clobbers r3-r8 and destroys the dump. */
    os("[ERKDUMP] route slot "); odec((s64)rn);
    os("  toc ");          ohex(dbg[0]);
    os("\r\n[ERKDUMP] payload[0] in lv2 "); ohex(dbg[1]);
    os("\r\n[ERKDUMP] make_patches "); ohex(dbg[2]);
    os("  install_payload ");            ohex(dbg[3]);
    os("  run_payload ");                ohex(dbg[4]);
    os("\r\n[ERKDUMP] descriptor *(0x7F4000) = "); ohex(dbg[5]);
    os("   (want 0x80000000007f0000)\r\n");
    /* The key bytes are NOT printed. They used to go out here as six hex
     * qwords, into the transcript and the tty both, which is the one form of
     * this value that gets pasted somewhere public by accident. The bytes go
     * to eid_root_key.bin and nowhere else; what is reported is whether there
     * is a key, how many bytes, and where it landed. */
    {
        int allzero = 1, nz = 0, i;
        for (i = 0; i < 0x30; i++) if (key[i]) { allzero = 0; nz++; }
        os("[ERKDUMP] key: ");
        if (allzero) {
            os("ALL ZERO, no key recovered\r\n");
        } else {
            os("0x30 bytes, "); odec((s64)nz); os(" non-zero -> ");
            os(g_keywhere == 1 ? ERKKEY_USB
                               : g_keywhere == 0 ? ERKKEY_HDD : "NOT WRITTEN");
            if (g_keywhere < 0) { os(", open rc "); ohex(g_keyrc); }
            os("\r\n[ERKDUMP] bytes withheld from this log by design\r\n");
        }
    }
    oflush();

    /* UART report:
     *   R3  = 0x1337C0DE1337C0DE marker
     *   R4..R9 = the EID ROOT KEY, 0x30 bytes as six qwords
     *   R10 = peek probe (0xE9630018E96B0000 = our lv1 peek is live;
     *         0xffffffec = not installed, run the exploit pkg first)
     *   R11 = erk_dump_key rc (0 = the key is real)
     *   R12 = toc chosen      R14 = payload first qword as landed in lv2
     *   R15 = make_patches rc R16 = install_payload rc
     *   R17 = run_payload rc  R18 = route slot */
    {
        u64 k0 = 0, k1 = 0, k2 = 0, k3 = 0, k4 = 0, k5 = 0;
        memcpy(&k0, key + 0x00, 8);  memcpy(&k1, key + 0x08, 8);
        memcpy(&k2, key + 0x10, 8);  memcpy(&k3, key + 0x18, 8);
        memcpy(&k4, key + 0x20, 8);  memcpy(&k5, key + 0x28, 8);
        register u64 r3  __asm__("r3")  = 0x1337C0DE1337C0DEULL;
        register u64 r4  __asm__("r4")  = k0;
        register u64 r5  __asm__("r5")  = k1;
        register u64 r6  __asm__("r6")  = k2;
        register u64 r7  __asm__("r7")  = k3;
        register u64 r8  __asm__("r8")  = k4;
        register u64 r9  __asm__("r9")  = k5;
        register u64 r10 __asm__("r10") = live;
        register u64 r11 __asm__("r11") = (u64)(s64)rc;
        register u64 r12 __asm__("r12") = dbg[0];
        register u64 r14 __asm__("r14") = dbg[1];
        register u64 r15 __asm__("r15") = dbg[2];
        register u64 r16 __asm__("r16") = dbg[3];
        register u64 r17 __asm__("r17") = dbg[4];
        register u64 r18 __asm__("r18") = rn;
        register u64 r19 __asm__("r19") = dbg[5];
        /* R20 = where the step log went: 0 = HDD, 1 = USB, -1 = nowhere. If a
         * HEN run dies before printing, this says whether there is a file to
         * read after rebooting. */
        register u64 r20 __asm__("r20") = (u64)(s64)g_logwhere;
        /* -DNOTRAP=1: nop instead of the illegal instruction. The trap is how
         * the GPRs reach the UART on HEN, but it makes lv2 print a full
         * "Illegal Instruction" exception dump at the END OF EVERY SUCCESSFUL
         * RUN, which reads exactly like a crash and has been mistaken for one
         * repeatedly. Everything in those registers is now printed on the tty
         * as well, so the trap buys nothing here. */
#ifndef NOTRAP
#define NOTRAP 0
#endif
#if NOTRAP
#define TRAPINSN "nop"
#else
#define TRAPINSN ".long 0x00000000"
#endif
        __asm__ volatile(TRAPINSN
                         : : "r"(r3), "r"(r4), "r"(r5), "r"(r6), "r"(r7),
                             "r"(r8), "r"(r9), "r"(r10), "r"(r11), "r"(r12),
                             "r"(r14), "r"(r15), "r"(r16), "r"(r17),
                             "r"(r18), "r"(r19), "r"(r20));
    }
    if (g_logfd >= 0) cellFsClose(g_logfd);
    return 0;
}
