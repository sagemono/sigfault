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

#include <stdlib.h>
#include <string.h>

#include <cell/gcm.h>
#include <cell/dbgfont.h>
#include <sysutil/sysutil_sysparam.h>
#include <sysutil/sysutil_common.h>

#include "screen.h"

#define GCM_HOST_SIZE  (1 * 1024 * 1024)
#define GCM_CB_SIZE    (0x10000)
#define FRAME_COUNT    2

#define CONS_W   96
#define CONS_H   40
#define MAX_LINE 110
#define MAX_ROWS 44

static char s_lines[MAX_ROWS][MAX_LINE];
static int  s_count;
static int  s_head;

void screen_putline(const char *s)
{
    int idx;
    if (s_count < MAX_ROWS) {
        idx = s_count++;
    } else {
        idx = s_head;
        s_head = (s_head + 1) % MAX_ROWS;
    }
    int i = 0;
    while (s[i] && i < MAX_LINE - 1) {
        s_lines[idx][i] = s[i];
        i++;
    }
    s_lines[idx][i] = 0;
}

static const char *row_at(int n)
{
    int idx = (s_count < MAX_ROWS) ? n : (s_head + n) % MAX_ROWS;
    return s_lines[idx];
}

static uint32_t screen_width, screen_height;
static void    *local_heap_ptr;
static uint32_t color_pitch;
static uint32_t color_offset[FRAME_COUNT];
static uint32_t depth_offset;
static int      frame_index;

static int init_display(void)
{
    CellVideoOutState      vstate;
    CellVideoOutResolution vres;
    CellVideoOutConfiguration vconfig;
    CellGcmConfig          gcfg;
    void    *host_addr, *local_heap;
    uint32_t color_size;

    if (cellVideoOutGetState(CELL_VIDEO_OUT_PRIMARY, 0, &vstate) != CELL_OK)
        return -1;
    cellVideoOutGetResolution(vstate.displayMode.resolutionId, &vres);
    screen_width  = vres.width;
    screen_height = vres.height;
    color_pitch   = screen_width * 4;

    host_addr = memalign(1024 * 1024, GCM_HOST_SIZE);
    if (!host_addr)
        return -1;
    if (cellGcmInit(GCM_CB_SIZE, GCM_HOST_SIZE, host_addr) != CELL_OK)
        return -1;

    cellGcmGetConfiguration(&gcfg);
    local_heap = gcfg.localAddress;
    color_size = color_pitch * screen_height;

    for (int i = 0; i < FRAME_COUNT; i++) {
        cellGcmAddressToOffset(local_heap, &color_offset[i]);
        cellGcmSetDisplayBuffer(i, color_offset[i], color_pitch,
                                screen_width, screen_height);
        local_heap = (void *)((uintptr_t)local_heap + color_size);
    }
    cellGcmAddressToOffset(local_heap, &depth_offset);
    local_heap = (void *)((uintptr_t)local_heap + color_size);
    local_heap_ptr = local_heap;

    memset(&vconfig, 0, sizeof(vconfig));
    vconfig.resolutionId = vstate.displayMode.resolutionId;
    vconfig.format       = CELL_VIDEO_OUT_BUFFER_COLOR_FORMAT_X8R8G8B8;
    vconfig.pitch        = color_pitch;
    if (cellVideoOutConfigure(CELL_VIDEO_OUT_PRIMARY, &vconfig, NULL, 0) != CELL_OK)
        return -1;

    cellGcmSetFlipMode(CELL_GCM_DISPLAY_VSYNC);
    return 0;
}

static int init_dbgfont(void)
{
    CellDbgFontConfigGcm cfg;
    uint32_t max_chars   = CONS_W * (CONS_H + 8);
    uint32_t local_size  = CELL_DBGFONT_FRAGMENT_SIZE
                         + CELL_DBGFONT_TEXTURE_SIZE
                         + max_chars * CELL_DBGFONT_VERTEX_SIZE;

    memset(&cfg, 0, sizeof(cfg));
    cfg.localBufAddr = (uint32_t)(uintptr_t)local_heap_ptr;
    cfg.localBufSize = local_size;
    cfg.mainBufAddr  = 0;
    cfg.mainBufSize  = 0;
    cfg.screenWidth  = screen_width;
    cfg.screenHeight = screen_height;
    cfg.option       = CELL_DBGFONT_VERTEX_LOCAL | CELL_DBGFONT_TEXTURE_LOCAL
                     | CELL_DBGFONT_SYNC_ON | CELL_DBGFONT_VIEWPORT_ON
                     | CELL_DBGFONT_MINFILTER_LINEAR;

    return cellDbgFontInitGcm(&cfg);
}

static void set_render_target(void)
{
    CellGcmContextData *ctx = gCellGcmCurrentContext;
    CellGcmSurface sf;
    memset(&sf, 0, sizeof(sf));
    sf.type             = CELL_GCM_SURFACE_PITCH;
    sf.antialias        = CELL_GCM_SURFACE_CENTER_1;
    sf.colorFormat      = CELL_GCM_SURFACE_A8R8G8B8;
    sf.colorTarget      = CELL_GCM_SURFACE_TARGET_0;
    sf.colorLocation[0] = CELL_GCM_LOCATION_LOCAL;
    sf.colorOffset[0]   = color_offset[frame_index];
    sf.colorPitch[0]    = color_pitch;
    sf.colorLocation[1] = CELL_GCM_LOCATION_LOCAL;
    sf.colorPitch[1]    = 64;
    sf.colorLocation[2] = CELL_GCM_LOCATION_LOCAL;
    sf.colorPitch[2]    = 64;
    sf.colorLocation[3] = CELL_GCM_LOCATION_LOCAL;
    sf.colorPitch[3]    = 64;
    sf.depthFormat      = CELL_GCM_SURFACE_Z24S8;
    sf.depthLocation    = CELL_GCM_LOCATION_LOCAL;
    sf.depthOffset      = depth_offset;
    sf.depthPitch       = color_pitch;
    sf.width            = screen_width;
    sf.height           = screen_height;
    cellGcmSetSurface(ctx, &sf);
}

static void flip_frame(void)
{
    CellGcmContextData *ctx = gCellGcmCurrentContext;
    static int first = 1;
    if (!first)
        cellGcmSetWaitFlip(ctx);
    first = 0;
    cellGcmSetFlip(ctx, frame_index);
    cellGcmFlush(ctx);
    cellGcmSetWaitFlip(ctx);
    frame_index ^= 1;
}

static volatile int s_quit;

static void sysutil_cb(uint64_t status, uint64_t param, void *ud)
{
    (void)param; (void)ud;
    if (status == CELL_SYSUTIL_REQUEST_EXITGAME)
        s_quit = 1;
}

void screen_run(const char *title)
{
    if (init_display() != 0)
        return;
    if (init_dbgfont() != 0)
        return;

    cellSysutilRegisterCallback(0, sysutil_cb, NULL);

    while (!s_quit) {
        CellGcmContextData *ctx = gCellGcmCurrentContext;

        cellSysutilCheckCallback();

        set_render_target();
        cellGcmSetClearColor(ctx, 0xff101010);
        cellGcmSetClearSurface(ctx, CELL_GCM_CLEAR_R | CELL_GCM_CLEAR_G
                                  | CELL_GCM_CLEAR_B | CELL_GCM_CLEAR_A);

        cellDbgFontPuts(0.03f, 0.04f, 0.62f, 0xff60d0ff,
                        title ? title : "sigfault");

        float y = 0.11f;
        for (int i = 0; i < s_count; i++) {
            cellDbgFontPuts(0.03f, y, 0.50f, 0xffd8d8d8, row_at(i));
            y += 0.021f;
        }

        cellDbgFontDrawGcm();
        flip_frame();
    }

    cellSysutilUnregisterCallback(0);
}
