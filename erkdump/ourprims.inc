static inline u64 sys5(u64 n, u64 a, u64 b, u64 c, u64 d, u64 e)
{
    register u64 r3 __asm__("r3") = a, r4 __asm__("r4") = b, r5 __asm__("r5") = c,
                 r6 __asm__("r6") = d, r7 __asm__("r7") = e, r11 __asm__("r11") = n;
    __asm__ volatile("sc" : "+r"(r3), "+r"(r4), "+r"(r5), "+r"(r6), "+r"(r7),
                             "+r"(r11)
                     :
                     : "r0", "r8", "r9", "r10", "r12", "lr", "ctr", "xer",
                       "cr0", "cr1", "cr5", "cr6", "cr7", "memory");
    return r3;
}

extern const unsigned char tramp1023[];
__asm__(
    ".pushsection .text,\"ax\"\n"
    ".globl tramp1023\n"
    "tramp1023:\n"
    "  mflr 0\n"
    "  stdu 1,-0x20(1)\n"
    "  std 0,0x10(1)\n"
    "  mr 11,3\n"
    "  mr 3,4\n  mr 4,5\n  mr 5,6\n  mr 6,7\n  mr 7,8\n  mr 8,9\n  mr 9,10\n"
    "  sc 1\n"
    "  ld 0,0x10(1)\n"
    "  addi 1,1,0x20\n"
    "  mtlr 0\n"
    "  blr\n"
    ".popsection\n"
);

static u64 hcall7(u64 n, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6, u64 a7, u64 *o1, u64 *o2, u64 *o3) {
    register u64 r3 __asm__("r3") = n, r4 __asm__("r4") = a1, r5 __asm__("r5") = a2,
                 r6 __asm__("r6") = a3, r7 __asm__("r7") = a4, r8 __asm__("r8") = a5,
                 r9 __asm__("r9") = a6, r10 __asm__("r10") = a7,
                 r11 __asm__("r11") = g_route_num;
    __asm__ volatile("sc" : "+r"(r3), "+r"(r4), "+r"(r5), "+r"(r6), "+r"(r7),
                             "+r"(r8), "+r"(r9), "+r"(r10), "+r"(r11)
                     :
                     : "r0", "r12", "lr", "ctr", "xer",
                       "cr0", "cr1", "cr5", "cr6", "cr7", "memory");
    if (o1) *o1 = r4;
    if (o2) *o2 = r5;
    if (o3) *o3 = r6;
    return r3;
}

static int route_install(void)
{
    volatile u64 pbuf = 0;
    u64 rc = sys5(8, 0x7777, 0x0024, (u64)(unsigned long)&pbuf, 0, 0);
    if (rc != 0) { os("[route] GET_CURRENT_PROC rc="); ohex(rc); os("\r\n"); return -1; }
    u64 proc = pbuf;
    if ((proc >> 40) != 0x800000) { os("[route] bad proc ptr "); ohex(proc); os("\r\n"); return -1; }
    u64 tbl = kpeek(proc + 0);
    if ((tbl >> 40) != 0x800000) { os("[route] bad table ptr "); ohex(tbl); os("\r\n"); return -1; }

    u64 v[23];
    for (int i = 0; i < 23; i++)
        v[i] = kpeek(tbl + (1000ULL + (u64)i) * 8);

    u64 ENO = 0; int best = 0;

    for (int i = 0; i < 23; i++) {
        if ((v[i] >> 40) != 0x800000) continue;
        int c = 0;
        for (int j = 0; j < 23; j++) if (v[j] == v[i]) c++;
        if (c > best) { best = c; ENO = v[i]; }
    }

    if (best < 8) {
        os("[route] no ENOSYS pattern in 1000..1022 (best x"); odec((s64)best);
        os(" = "); ohex(ENO); os(")\r\n");
        return -1;
    }

    os("[route] ENOSYS desc "); ohex(ENO); os(" x"); odec((s64)best); os("\r\n");
    u64 s = 0;
    for (int i = 0; i < 22; i++)
        if (v[i] == ENO && v[i + 1] == ENO) { s = 1000ULL + (u64)i; break; }
    if (s == 0) { os("[route] no free ENOSYS slot pair in 1000..1022\r\n"); return -1; }

    g_rt_tbl   = tbl;
    g_rt_slotA = tbl + s * 8;
    g_rt_slotB = tbl + (s + 1) * 8;
    g_rt_oA = kpeek(g_rt_slotA);
    g_rt_oB = kpeek(g_rt_slotB);


    kpoke(g_rt_slotA, (u64)(unsigned long)tramp1023);
    kpoke(g_rt_slotB, g_rt_slotA);

    if (kpeek(g_rt_slotB) != g_rt_slotA || kpeek(g_rt_slotA) != (u64)(unsigned long)tramp1023) {
        os("[route] poke did not land - abort\r\n");
        kpoke(g_rt_slotA, g_rt_oA); kpoke(g_rt_slotB, g_rt_oB);
        return -1;
    }

    g_route_num = s + 1;
    g_rt_on = 1;

    os("[route] syscall "); odec((s64)(s + 1)); os(" -> tramp1023 @");

    ohex((u64)(unsigned long)tramp1023); os("  (our table @"); ohex(tbl); os(")\r\n");
    oflush();

    return 0;
}


static void route_restore(void) {
    if (!g_rt_on)
        return;

    kpoke(g_rt_slotA, g_rt_oA);
    kpoke(g_rt_slotB, g_rt_oB);

    g_route_num = PORTAL_NUM;
    g_rt_on = 0;
}
