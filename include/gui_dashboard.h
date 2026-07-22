#ifndef GUI_DASHBOARD_H
#define GUI_DASHBOARD_H

#include <stdbool.h>
#include <stdint.h>
#include "ring_buffer.h"
#include "common.h"

typedef enum {
    MODE_IDS_PASSIVE = 0,
    MODE_IPS_ACTIVE  = 1
} EngineMode;

typedef enum {
    TAB_DASHBOARD = 0,
    TAB_IDS_MONITOR,
    TAB_IPS_BLOCKLIST
} DashboardTab;

typedef struct {
    RingBuffer* in_ring;      // Input ring buffer from SIEM correlation engine (AlertEvent)
    volatile bool running;
    EngineMode engine_mode;  // Active security mode
} GUIDashboardConfig;

void* gui_dashboard_thread_func(void* arg);

#endif // GUI_DASHBOARD_H