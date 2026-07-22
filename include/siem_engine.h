#ifndef SIEM_ENGINE_H
#define SIEM_ENGINE_H

#include <stdbool.h>
#include "common.h"
#include "ring_buffer.h"
#include "sqlite3.h"

typedef struct {
    const char* db_path;
    RingBuffer* in_ring;
    RingBuffer* out_ring;
    volatile bool running;
    sqlite3* db;
} SIEMEngineConfig;

bool siem_init_db(SIEMEngineConfig* config);
void* siem_thread_func(void* arg);

#endif // SIEM_ENGINE_H