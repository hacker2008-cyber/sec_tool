#ifndef IPS_ENGINE_H
#define IPS_ENGINE_H

#include <stdbool.h>
#include "common.h"       // Supplies IP_STR_LEN
#include "ring_buffer.h"

#define MAX_BLOCKED_IPS 128

typedef struct {
    char device_name[128];
    RingBuffer* out_ring;
    volatile bool running;
    char blocked_ips[MAX_BLOCKED_IPS][IP_STR_LEN];
    size_t blocked_ip_count;
} IPSEngineConfig;

void ips_add_blocked_ip(IPSEngineConfig* config, const char* ip);
void* ips_thread_func(void* arg);

#endif // IPS_ENGINE_H