#include "siem_engine.h"
#include "common.h"
#include "pal.h"
#include "sqlite3.h"
#include "ips_response.h"  // <--- Integrated Active Response
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TRACKER_SIZE 64

typedef struct {
    char src_ip[IP_STR_LEN];
    uint16_t visited_ports[32];
    size_t port_count;
    uint64_t last_seen_ms;
} ScanTracker;

static ScanTracker trackers[TRACKER_SIZE];

bool siem_init_db(SIEMEngineConfig* config) {
    if (!config || !config->db_path) return false;

    if (sqlite3_open(config->db_path, &config->db) != SQLITE_OK) {
        return false;
    }

    const char* sql_packets = 
        "CREATE TABLE IF NOT EXISTS raw_packets ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp INTEGER, src_ip TEXT, dst_ip TEXT, "
        "src_port INTEGER, dst_port INTEGER, protocol INTEGER, size INTEGER, blocked INTEGER);";

    const char* sql_alerts = 
        "CREATE TABLE IF NOT EXISTS alerts ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp INTEGER, severity INTEGER, "
        "rule_name TEXT, src_ip TEXT, description TEXT);";

    char* err_msg = NULL;
    if (sqlite3_exec(config->db, sql_packets, NULL, NULL, &err_msg) != SQLITE_OK ||
        sqlite3_exec(config->db, sql_alerts, NULL, NULL, &err_msg) != SQLITE_OK) {
        if (err_msg) sqlite3_free(err_msg);
        return false;
    }

    return true;
}

static void correlate_and_store(SIEMEngineConfig* config, PacketEvent* pkt) {
    if (!config || !config->db || !pkt) return;

    // 1. Log Raw Packet to SQLite
    sqlite3_stmt* stmt = NULL;
    const char* insert_pkt = "INSERT INTO raw_packets (timestamp, src_ip, dst_ip, src_port, dst_port, protocol, size, blocked) VALUES (?,?,?,?,?,?,?,?);";
    if (sqlite3_prepare_v2(config->db, insert_pkt, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, (sqlite3_int64)pkt->timestamp_ms);
        sqlite3_bind_text(stmt, 2, pkt->src_ip, -1, SQLITE_STATIC);
        sqlite3_bind_text(stmt, 3, pkt->dst_ip, -1, SQLITE_STATIC);
        sqlite3_bind_int(stmt, 4, (int)pkt->src_port);
        sqlite3_bind_int(stmt, 5, (int)pkt->dst_port);
        sqlite3_bind_int(stmt, 6, (int)pkt->protocol);
        sqlite3_bind_int(stmt, 7, (int)pkt->packet_size);
        sqlite3_bind_int(stmt, 8, pkt->blocked ? 1 : 0);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }

    // 2. Forward Telemetry Event to GUI
    AlertEvent telemetry = {0};
    telemetry.timestamp_ms = pkt->timestamp_ms;
    telemetry.severity = SEV_INFO;
    snprintf(telemetry.rule_name, sizeof(telemetry.rule_name), "%s", "PACKET_TELEMETRY");
    snprintf(telemetry.src_ip, sizeof(telemetry.src_ip), "%s", pkt->src_ip);
    
    if (pkt->protocol == PROTO_TCP) snprintf(telemetry.description, sizeof(telemetry.description), "TCP");
    else if (pkt->protocol == PROTO_UDP) snprintf(telemetry.description, sizeof(telemetry.description), "UDP");
    else if (pkt->protocol == PROTO_ICMP) snprintf(telemetry.description, sizeof(telemetry.description), "ICMP");
    else snprintf(telemetry.description, sizeof(telemetry.description), "OTHER");

    ring_buffer_push(config->out_ring, &telemetry);

    // 3. Port Scan Correlation & Active Defense
    ScanTracker* tracker = NULL;
    for (int i = 0; i < TRACKER_SIZE; i++) {
        if (strcmp(trackers[i].src_ip, pkt->src_ip) == 0) {
            tracker = &trackers[i];
            break;
        }
    }

    if (!tracker) {
        for (int i = 0; i < TRACKER_SIZE; i++) {
            if (trackers[i].src_ip[0] == '\0' || (pkt->timestamp_ms - trackers[i].last_seen_ms) > 10000) {
                tracker = &trackers[i];
                memset(tracker, 0, sizeof(ScanTracker));
                snprintf(tracker->src_ip, sizeof(tracker->src_ip), "%s", pkt->src_ip);
                break;
            }
        }
    }

    if (tracker) {
        tracker->last_seen_ms = pkt->timestamp_ms;
        bool port_exists = false;
        for (size_t p = 0; p < tracker->port_count; p++) {
            if (tracker->visited_ports[p] == pkt->dst_port) {
                port_exists = true;
                break;
            }
        }
        if (!port_exists && tracker->port_count < 32) {
            tracker->visited_ports[tracker->port_count++] = pkt->dst_port;
        }

        // Trigger Alert and Active Response if source probes >= 8 distinct ports
        if (tracker->port_count >= 8) {
            AlertEvent alert = {0};
            alert.timestamp_ms = pkt->timestamp_ms;
            alert.severity = SEV_HIGH;
            snprintf(alert.rule_name, sizeof(alert.rule_name), "%s", "PORT_SCAN_DETECTED");
            snprintf(alert.src_ip, sizeof(alert.src_ip), "%s", pkt->src_ip);
            snprintf(alert.description, sizeof(alert.description), "Horizontal port scan: %2u ports probed. Kernel block rule applied.", (unsigned int)tracker->port_count);

            // Execute Kernel Firewall Drop
            ips_add_kernel_block_rule(pkt->src_ip);

            // Log Alert to Database
            const char* insert_alt = "INSERT INTO alerts (timestamp, severity, rule_name, src_ip, description) VALUES (?,?,?,?,?);";
            if (sqlite3_prepare_v2(config->db, insert_alt, -1, &stmt, NULL) == SQLITE_OK) {
                sqlite3_bind_int64(stmt, 1, (sqlite3_int64)alert.timestamp_ms);
                sqlite3_bind_int(stmt, 2, (int)alert.severity);
                sqlite3_bind_text(stmt, 3, alert.rule_name, -1, SQLITE_STATIC);
                sqlite3_bind_text(stmt, 4, alert.src_ip, -1, SQLITE_STATIC);
                sqlite3_bind_text(stmt, 5, alert.description, -1, SQLITE_STATIC);
                sqlite3_step(stmt);
                sqlite3_finalize(stmt);
            }

            ring_buffer_push(config->out_ring, &alert);
            tracker->port_count = 0;
        }
    }
}

void* siem_thread_func(void* arg) {
    if (!arg) return NULL;
    SIEMEngineConfig* config = (SIEMEngineConfig*)arg;

    while (config->running) {
        PacketEvent pkt;
        if (ring_buffer_pop(config->in_ring, &pkt)) {
            correlate_and_store(config, &pkt);
        } else {
            pal_sleep_ms(5);
        }
    }

    if (config->db) {
        sqlite3_close(config->db);
        config->db = NULL;
    }
    return NULL;
}