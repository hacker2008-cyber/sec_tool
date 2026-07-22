#include <stdio.h>
#include <stdbool.h>
#include "common.h"
#include "pal.h"
#include "ring_buffer.h"
#include "ips_engine.h"
#include "siem_engine.h"
#include "gui_dashboard.h"

int main(int argc, char* argv[]) {
    (void)argc;
    (void)argv;

    printf("[*] Initializing SecTool Security Operations Center...\n");

    // 1. Initialize Inter-Thread Ring Buffers with explicit capacity and element size
    RingBuffer ips_to_siem_ring;
    RingBuffer siem_to_gui_ring;

    // ips_to_siem_ring holds PacketEvent structs
    if (!ring_buffer_init(&ips_to_siem_ring, 1024, sizeof(PacketEvent))) {
        fprintf(stderr, "[-] Failed to allocate memory for IPS->SIEM ring buffer.\n");
        return 1;
    }

    // siem_to_gui_ring holds AlertEvent structs
    if (!ring_buffer_init(&siem_to_gui_ring, 1024, sizeof(AlertEvent))) {
        fprintf(stderr, "[-] Failed to allocate memory for SIEM->GUI ring buffer.\n");
        ring_buffer_free(&ips_to_siem_ring);
        return 1;
    }

    // 2. Configure Engine Threads
    IPSEngineConfig ips_config = {
        .device_name = "eth0",
        .out_ring = &ips_to_siem_ring,
        .running = true,
        .blocked_ip_count = 0
    };

    SIEMEngineConfig siem_config = {
        .db_path = "sec_tool.db",
        .in_ring = &ips_to_siem_ring,
        .out_ring = &siem_to_gui_ring,
        .running = true,
        .db = NULL
    };

    if (!siem_init_db(&siem_config)) {
        fprintf(stderr, "[-] Failed to initialize SQLite database.\n");
        ring_buffer_free(&ips_to_siem_ring);
        ring_buffer_free(&siem_to_gui_ring);
        return 1;
    }

    // 3. Configure GUI Dashboard
    GUIDashboardConfig gui_config = {
        .in_ring = &siem_to_gui_ring,
        .running = true,
        .engine_mode = MODE_IPS_ACTIVE
    };

    // 4. Spawn Background Processing Threads (IPS & SIEM)
    thread_t ips_thread, siem_thread;

    if (!pal_thread_create(&ips_thread, ips_thread_func, &ips_config) ||
        !pal_thread_create(&siem_thread, siem_thread_func, &siem_config)) {
        fprintf(stderr, "[-] Failed to spawn worker threads.\n");
        ring_buffer_free(&ips_to_siem_ring);
        ring_buffer_free(&siem_to_gui_ring);
        return 1;
    }

    printf("[+] Engines initialized. Launching Cyberpunk GUI Dashboard...\n");

    // 5. Run GUI Dashboard on Main Thread (Raylib rendering loop)
    gui_dashboard_thread_func(&gui_config);

    // 6. Graceful Shutdown Procedure when GUI Window closes
    printf("[*] Shutting down SecTool security engines...\n");
    ips_config.running = false;
    siem_config.running = false;

    pal_thread_join(ips_thread);
    pal_thread_join(siem_thread);

    // Clean up dynamic memory
    ring_buffer_free(&ips_to_siem_ring);
    ring_buffer_free(&siem_to_gui_ring);

    printf("[+] SecTool shutdown complete.\n");
    return 0;
}