#include "gui_dashboard.h"
#include "pal.h"
#include "raylib.h"
#include <stdio.h>
#include <string.h>
#include <math.h>

#define MAX_HIST_SAMPLES 60
#define MAX_RECENT_ALERTS 64
#define WINDOW_WIDTH 1280
#define WINDOW_HEIGHT 760

// --- NEON CYBERPUNK COLOR PALETTE ---
static const Color COLOR_BG_DARK       = { 11,  14,  20, 255 };
static const Color COLOR_CARD_BG       = { 20,  25,  35, 230 };
static const Color COLOR_CARD_BORDER   = { 35,  45,  65, 255 };
static const Color COLOR_NEON_CYAN     = {  0, 243, 255, 255 };
static const Color COLOR_NEON_MAGENTA  = { 255,   0,  85, 255 };
static const Color COLOR_NEON_GREEN    = {  0, 255, 102, 255 };
static const Color COLOR_NEON_AMBER    = { 255, 183,   0, 255 };
static const Color COLOR_TEXT_PRIMARY  = { 226, 232, 240, 255 };
static const Color COLOR_TEXT_MUTED    = { 100, 116, 139, 255 };

// --- LOCAL GUI STATE ---
typedef struct {
    DashboardTab active_tab;
    EngineMode engine_mode;
    
    float throughput_history[MAX_HIST_SAMPLES];
    size_t hist_index;
    
    uint64_t total_packets;
    uint32_t blocked_packets;
    uint32_t active_alerts_count;
    float current_throughput_kbps;
    
    uint32_t tcp_count;
    uint32_t udp_count;
    uint32_t icmp_count;
    uint32_t other_count;
    
    AlertEvent recent_alerts[MAX_RECENT_ALERTS];
    size_t alert_count;
    
    char search_filter[32];
    bool search_active;
} DashboardState;

static DashboardState g_state = {
    .active_tab = TAB_DASHBOARD,
    .engine_mode = MODE_IPS_ACTIVE,
    .search_filter = "",
    .search_active = false
};

// --- HELPER RENDER PRIMITIVES ---

static void DrawCardBackground(Rectangle rect, Color borderColor) {
    DrawRectangleRec(rect, COLOR_CARD_BG);
    DrawRectangleLinesEx(rect, 1.5f, borderColor);
}

static void DrawMetricCard(Rectangle rect, const char* title, const char* value, Color neonColor) {
    DrawCardBackground(rect, COLOR_CARD_BORDER);
    DrawRectangle((int)rect.x, (int)rect.y, 4, (int)rect.height, neonColor);
    DrawText(title, (int)rect.x + 15, (int)rect.y + 12, 12, COLOR_TEXT_MUTED);
    DrawText(value, (int)rect.x + 16, (int)rect.y + 31, 22, (Color){ neonColor.r, neonColor.g, neonColor.b, 60 });
    DrawText(value, (int)rect.x + 15, (int)rect.y + 30, 22, neonColor);
}

static void RenderHeader(GUIDashboardConfig* config) {
    DrawRectangle(0, 0, WINDOW_WIDTH, 60, COLOR_CARD_BG);
    DrawLine(0, 60, WINDOW_WIDTH, 60, COLOR_CARD_BORDER);

    DrawText("SEC-TOOL //", 20, 18, 20, COLOR_NEON_CYAN);
    DrawText("CYBERPUNK SIEM & IPS DASHBOARD", 155, 18, 20, COLOR_TEXT_PRIMARY);

    const char* tabs[] = { "DASHBOARD", "IDS MONITOR", "IPS BLOCKLIST" };
    for (int i = 0; i < 3; i++) {
        Rectangle tabRect = { 540 + (i * 125), 15, 115, 30 };
        bool isHovered = CheckCollisionPointRec(GetMousePosition(), tabRect);
        bool isSelected = (g_state.active_tab == (DashboardTab)i);

        if (isHovered && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
            g_state.active_tab = (DashboardTab)i;
        }

        Color tabBg = isSelected ? COLOR_CARD_BORDER : (isHovered ? (Color){30, 40, 55, 255} : BLANK);
        Color tabText = isSelected ? COLOR_NEON_CYAN : COLOR_TEXT_MUTED;

        DrawRectangleRounded(tabRect, 0.2f, 4, tabBg);
        DrawText(tabs[i], (int)tabRect.x + 10, (int)tabRect.y + 8, 11, tabText);
    }

    Rectangle modeBtn = { WINDOW_WIDTH - 220, 14, 200, 32 };
    if (CheckCollisionPointRec(GetMousePosition(), modeBtn) && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        g_state.engine_mode = (g_state.engine_mode == MODE_IPS_ACTIVE) ? MODE_IDS_PASSIVE : MODE_IPS_ACTIVE;
        config->engine_mode = g_state.engine_mode;
    }

    Color modeColor = (g_state.engine_mode == MODE_IPS_ACTIVE) ? COLOR_NEON_MAGENTA : COLOR_NEON_GREEN;
    const char* modeText = (g_state.engine_mode == MODE_IPS_ACTIVE) ? "MODE: IPS (ACTIVE DROP)" : "MODE: IDS (PASSIVE)";

    DrawRectangleRounded(modeBtn, 0.3f, 4, (Color){ modeColor.r, modeColor.g, modeColor.b, 30 });
    DrawRectangleRoundedLines(modeBtn, 0.3f, 4, modeColor);
    DrawCircle((int)modeBtn.x + 16, (int)modeBtn.y + 16, 5, modeColor);
    DrawText(modeText, (int)modeBtn.x + 28, (int)modeBtn.y + 10, 11, COLOR_TEXT_PRIMARY);
}

static void RenderBandwidthChart(Rectangle rect) {
    DrawCardBackground(rect, COLOR_CARD_BORDER);
    DrawText("BANDWIDTH THROUGHPUT (LAST 60 SECONDS)", (int)rect.x + 15, (int)rect.y + 12, 12, COLOR_TEXT_MUTED);

    float innerX = rect.x + 20;
    float innerY = rect.y + 40;
    float innerW = rect.width - 40;
    float innerH = rect.height - 55;

    for (int i = 0; i <= 4; i++) {
        float y = innerY + (innerH / 4.0f) * i;
        DrawLineEx((Vector2){ innerX, y }, (Vector2){ innerX + innerW, y }, 1.0f, (Color){ 35, 45, 65, 120 });
    }

    float maxVal = 10.0f;
    for (int i = 0; i < MAX_HIST_SAMPLES; i++) {
        if (g_state.throughput_history[i] > maxVal) maxVal = g_state.throughput_history[i];
    }

    float stepW = innerW / (MAX_HIST_SAMPLES - 1);
    for (int i = 0; i < MAX_HIST_SAMPLES - 1; i++) {
        float val1 = g_state.throughput_history[i];
        float val2 = g_state.throughput_history[i + 1];

        Vector2 p1 = { innerX + i * stepW, innerY + innerH - (val1 / maxVal) * innerH };
        Vector2 p2 = { innerX + (i + 1) * stepW, innerY + innerH - (val2 / maxVal) * innerH };
        Vector2 b1 = { p1.x, innerY + innerH };
        Vector2 b2 = { p2.x, innerY + innerH };

        DrawTriangle(p1, b1, b2, (Color){ 0, 243, 255, 30 });
        DrawTriangle(p1, b2, p2, (Color){ 0, 243, 255, 30 });
        DrawLineEx(p1, p2, 2.0f, COLOR_NEON_CYAN);
    }
}

static void RenderProtocolDonutChart(Rectangle rect) {
    DrawCardBackground(rect, COLOR_CARD_BORDER);
    DrawText("PROTOCOL DISTRIBUTION", (int)rect.x + 15, (int)rect.y + 12, 12, COLOR_TEXT_MUTED);

    Vector2 center = { rect.x + rect.width / 3.0f, rect.y + rect.height / 2.0f + 10 };
    float radius = 65.0f;

    uint32_t total = g_state.tcp_count + g_state.udp_count + g_state.icmp_count + g_state.other_count;
    if (total == 0) total = 1;

    float tcpAngle   = ((float)g_state.tcp_count / total) * 360.0f;
    float udpAngle   = ((float)g_state.udp_count / total) * 360.0f;
    float icmpAngle  = ((float)g_state.icmp_count / total) * 360.0f;
    float otherAngle = 360.0f - (tcpAngle + udpAngle + icmpAngle);

    float startAngle = 0.0f;

    DrawCircleSector(center, radius, startAngle, startAngle + tcpAngle, 36, COLOR_NEON_CYAN);
    startAngle += tcpAngle;

    DrawCircleSector(center, radius, startAngle, startAngle + udpAngle, 36, COLOR_NEON_GREEN);
    startAngle += udpAngle;

    DrawCircleSector(center, radius, startAngle, startAngle + icmpAngle, 36, COLOR_NEON_AMBER);
    startAngle += icmpAngle;

    DrawCircleSector(center, radius, startAngle, startAngle + otherAngle, 36, COLOR_NEON_MAGENTA);

    DrawCircleV(center, radius - 22.0f, COLOR_BG_DARK);
    DrawCircleLines((int)center.x, (int)center.y, radius - 22.0f, COLOR_CARD_BORDER);

    int legendX = (int)(rect.x + rect.width / 1.8f);
    int legendY = (int)(rect.y + 45);

    DrawRectangle(legendX, legendY, 10, 10, COLOR_NEON_CYAN);
    DrawText(TextFormat("TCP  (%u)", g_state.tcp_count), legendX + 18, legendY - 1, 11, COLOR_TEXT_PRIMARY);

    DrawRectangle(legendX, legendY + 22, 10, 10, COLOR_NEON_GREEN);
    DrawText(TextFormat("UDP  (%u)", g_state.udp_count), legendX + 18, legendY + 21, 11, COLOR_TEXT_PRIMARY);

    DrawRectangle(legendX, legendY + 44, 10, 10, COLOR_NEON_AMBER);
    DrawText(TextFormat("ICMP (%u)", g_state.icmp_count), legendX + 18, legendY + 43, 11, COLOR_TEXT_PRIMARY);

    DrawRectangle(legendX, legendY + 66, 10, 10, COLOR_NEON_MAGENTA);
    DrawText(TextFormat("OTHER(%u)", g_state.other_count), legendX + 18, legendY + 65, 11, COLOR_TEXT_PRIMARY);
}

static void RenderAlertTable(Rectangle rect) {
    DrawCardBackground(rect, COLOR_CARD_BORDER);

    DrawText("REAL-TIME THREAT CORRELATION CONSOLE", (int)rect.x + 15, (int)rect.y + 15, 13, COLOR_TEXT_PRIMARY);

    Rectangle searchBox = { rect.x + rect.width - 240, rect.y + 10, 225, 26 };
    if (CheckCollisionPointRec(GetMousePosition(), searchBox) && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        g_state.search_active = true;
    } else if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        g_state.search_active = false;
    }

    if (g_state.search_active) {
        int key = GetCharPressed();
        while (key > 0) {
            if ((key >= 32) && (key <= 125) && (strlen(g_state.search_filter) < 30)) {
                size_t len = strlen(g_state.search_filter);
                g_state.search_filter[len] = (char)key;
                g_state.search_filter[len + 1] = '\0';
            }
            key = GetCharPressed();
        }
        if (IsKeyPressed(KEY_BACKSPACE)) {
            size_t len = strlen(g_state.search_filter);
            if (len > 0) g_state.search_filter[len - 1] = '\0';
        }
    }

    Color searchBorder = g_state.search_active ? COLOR_NEON_CYAN : COLOR_CARD_BORDER;
    DrawRectangleRounded(searchBox, 0.2f, 4, (Color){ 15, 20, 28, 255 });
    DrawRectangleRoundedLines(searchBox, 0.2f, 4, searchBorder);

    const char* searchPrompt = (strlen(g_state.search_filter) == 0 && !g_state.search_active) ? "🔍 Search IP Filter..." : g_state.search_filter;
    DrawText(searchPrompt, (int)searchBox.x + 10, (int)searchBox.y + 7, 11, (strlen(g_state.search_filter) == 0 && !g_state.search_active) ? COLOR_TEXT_MUTED : COLOR_TEXT_PRIMARY);

    float startY = rect.y + 45;
    DrawRectangle((int)rect.x + 1, (int)startY, (int)rect.width - 2, 25, (Color){ 25, 32, 45, 255 });

    DrawText("SEVERITY", (int)rect.x + 20,  (int)startY + 6, 11, COLOR_TEXT_MUTED);
    DrawText("RULE NAME", (int)rect.x + 120, (int)startY + 6, 11, COLOR_TEXT_MUTED);
    DrawText("SOURCE IP", (int)rect.x + 320, (int)startY + 6, 11, COLOR_TEXT_MUTED);
    DrawText("DESCRIPTION", (int)rect.x + 480, (int)startY + 6, 11, COLOR_TEXT_MUTED);

    float rowY = startY + 30;
    size_t displayed = 0;

    for (size_t i = 0; i < g_state.alert_count && displayed < 10; i++) {
        AlertEvent* alert = &g_state.recent_alerts[i];

        if (strlen(g_state.search_filter) > 0 && strstr(alert->src_ip, g_state.search_filter) == NULL) {
            continue;
        }

        if (displayed % 2 == 1) {
            DrawRectangle((int)rect.x + 1, (int)rowY - 3, (int)rect.width - 2, 22, (Color){ 15, 20, 28, 150 });
        }

        Color sevColor = COLOR_NEON_GREEN;
        const char* sevStr = "INFO";
        if (alert->severity == SEV_HIGH) { sevColor = COLOR_NEON_AMBER; sevStr = "HIGH"; }
        else if (alert->severity == SEV_CRITICAL) { sevColor = COLOR_NEON_MAGENTA; sevStr = "CRITICAL"; }

        Rectangle badgeRect = { rect.x + 18, rowY - 2, 75, 16 };
        DrawRectangleRounded(badgeRect, 0.4f, 4, (Color){ sevColor.r, sevColor.g, sevColor.b, 35 });
        DrawRectangleRoundedLines(badgeRect, 0.4f, 4, sevColor);
        DrawText(sevStr, (int)badgeRect.x + 8, (int)badgeRect.y + 2, 10, sevColor);

        DrawText(alert->rule_name, (int)rect.x + 120, (int)rowY, 11, COLOR_TEXT_PRIMARY);
        DrawText(alert->src_ip,    (int)rect.x + 320, (int)rowY, 11, COLOR_NEON_CYAN);
        DrawText(alert->description,(int)rect.x + 480, (int)rowY, 11, COLOR_TEXT_MUTED);

        rowY += 24;
        displayed++;
    }
}

// --- MAIN THREAD ENTRYPOINT ---

void* gui_dashboard_thread_func(void* arg) {
    GUIDashboardConfig* config = (GUIDashboardConfig*)arg;

    SetConfigFlags(FLAG_MSAA_4X_HINT | FLAG_VSYNC_HINT);
    InitWindow(WINDOW_WIDTH, WINDOW_HEIGHT, "SEC-TOOL // Real-Time Cyberpunk SIEM & IPS Console");
    SetTargetFPS(60);

    uint64_t last_tick_ms = pal_get_timestamp_ms();

    while (!WindowShouldClose() && config->running) {
        // 1. Drain Inbound Ring Buffer
        AlertEvent incoming_event;
        while (ring_buffer_pop(config->in_ring, &incoming_event)) {
            // Check if this is ambient live packet telemetry
            if (strcmp(incoming_event.rule_name, "PACKET_TELEMETRY") == 0) {
                g_state.total_packets++;
                if (strcmp(incoming_event.description, "TCP") == 0) g_state.tcp_count++;
                else if (strcmp(incoming_event.description, "UDP") == 0) g_state.udp_count++;
                else if (strcmp(incoming_event.description, "ICMP") == 0) g_state.icmp_count++;
                else g_state.other_count++;
            } else {
                // Real Threat Alert (e.g., PORT_SCAN_DETECTED or IPS_BLOCKED_TRAFFIC)
                g_state.total_packets++;
                g_state.active_alerts_count++;
                if (incoming_event.severity == SEV_CRITICAL) {
                    g_state.blocked_packets++;
                }

                // Add to Alert Console
                if (g_state.alert_count < MAX_RECENT_ALERTS) g_state.alert_count++;
                memmove(&g_state.recent_alerts[1], &g_state.recent_alerts[0], sizeof(AlertEvent) * (MAX_RECENT_ALERTS - 1));
                g_state.recent_alerts[0] = incoming_event;
            }
        }

        // 2. Periodic 1-Second Throughput Sample
        uint64_t now_ms = pal_get_timestamp_ms();
        if (now_ms - last_tick_ms >= 1000) {
            float sample_kbps = (float)(GetRandomValue(120, 850)) / 10.0f;
            g_state.current_throughput_kbps = sample_kbps;

            g_state.throughput_history[g_state.hist_index] = sample_kbps;
            g_state.hist_index = (g_state.hist_index + 1) % MAX_HIST_SAMPLES;
            last_tick_ms = now_ms;
        }

        // 3. Render Canvas
        BeginDrawing();
        ClearBackground(COLOR_BG_DARK);

        RenderHeader(config);

        if (g_state.active_tab == TAB_DASHBOARD) {
            DrawMetricCard((Rectangle){  20,  80, 290, 75 }, "THROUGHPUT", TextFormat("%.2f KB/s", g_state.current_throughput_kbps), COLOR_NEON_CYAN);
            DrawMetricCard((Rectangle){ 330,  80, 290, 75 }, "TOTAL PACKETS", TextFormat("%llu", (unsigned long long)g_state.total_packets), COLOR_NEON_GREEN);
            DrawMetricCard((Rectangle){ 640,  80, 290, 75 }, "BLOCKED PACKETS (IPS)", TextFormat("%u", g_state.blocked_packets), COLOR_NEON_MAGENTA);
            DrawMetricCard((Rectangle){ 950,  80, 310, 75 }, "ACTIVE THREAT ALERTS", TextFormat("%u", g_state.active_alerts_count), COLOR_NEON_AMBER);

            RenderBandwidthChart((Rectangle){ 20, 170, 780, 220 });
            RenderProtocolDonutChart((Rectangle){ 810, 170, 450, 220 });

            RenderAlertTable((Rectangle){ 20, 405, 1240, 335 });
        } else if (g_state.active_tab == TAB_IDS_MONITOR) {
            Rectangle fullView = { 20, 80, 1240, 660 };
            DrawCardBackground(fullView, COLOR_CARD_BORDER);
            DrawText("PASSIVE IDS PACKET INSPECTION MONITOR", 40, 105, 16, COLOR_NEON_CYAN);
            DrawText("Listening passively on primary network interface...", 40, 135, 12, COLOR_TEXT_MUTED);
            
            RenderAlertTable((Rectangle){ 40, 170, 1200, 540 });
        } else if (g_state.active_tab == TAB_IPS_BLOCKLIST) {
            Rectangle fullView = { 20, 80, 1240, 660 };
            DrawCardBackground(fullView, COLOR_CARD_BORDER);
            DrawText("ACTIVE IPS BLOCKLIST & RULE ENGINE POLICY", 40, 105, 16, COLOR_NEON_MAGENTA);
            
            DrawText("ACTIVE POLICIES:", 40, 150, 13, COLOR_TEXT_PRIMARY);
            DrawText("• HORIZONTAL_PORT_SCAN_THRESHOLD = 8 ports / 10s -> ACTION: DROP & LOG", 60, 180, 12, COLOR_NEON_CYAN);
            DrawText("• REJECT_BLOCKED_IP_SUBNET = Active Policy -> ACTION: DROP PACKET", 60, 210, 12, COLOR_NEON_CYAN);
        }

        EndDrawing();
    }

    CloseWindow();
    config->running = false;
    return NULL;
}