#ifndef RING_BUFFER_H
#define RING_BUFFER_H

#include <stdbool.h>
#include <stddef.h>
#include "pal.h"

typedef struct {
    void* buffer;
    size_t element_size;
    size_t capacity;
    size_t head;
    size_t tail;
    size_t count;
    mutex_t lock;
} RingBuffer;

bool ring_buffer_init(RingBuffer* rb, size_t capacity, size_t element_size);
bool ring_buffer_push(RingBuffer* rb, const void* item);
bool ring_buffer_pop(RingBuffer* rb, void* item);
size_t ring_buffer_count(RingBuffer* rb);
void ring_buffer_free(RingBuffer* rb);

#endif // RING_BUFFER_H