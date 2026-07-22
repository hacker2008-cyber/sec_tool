#ifndef COMMON_H
#define COMMON_H

#include <stdint.h>
#include <stdbool.h>

#define IP_STR_LEN 16
#define MAX_RULE_NAME 64
#define MAX_ALERT_DESC 256
#define MAX_BLOCKED_IPS 128

typedef enum {
    SEV_INFO = 0,
    SEV_LOW,
    SEV_MEDIUM,
    SEV_HIGH,
    SEV_CRITICAL
} SeverityLevel;

typedef enum {
    PROTO_TCP = 0,
    PROTO_UDP,
    PROTO_ICMP,
    PROTO_OTHER
} ProtocolType;

typedef struct {
    uint64_t timestamp_ms;
    char src_ip[IP_STR_LEN];
    char dst_ip[IP_STR_LEN];
    uint16_t src_port;
    uint16_t dst_port;
    ProtocolType protocol;
    uint32_t packet_size;
    bool blocked;
} PacketEvent;

typedef struct {
    uint64_t timestamp_ms;
    SeverityLevel severity;
    char rule_name[MAX_RULE_NAME];
    char src_ip[IP_STR_LEN];
    char description[MAX_ALERT_DESC];
} AlertEvent;

#endif // COMMON_H