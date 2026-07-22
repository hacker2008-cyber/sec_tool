#include "ring_buffer.h"
#include <stdlib.h>
#include <string.h>

bool ring_buffer_init(RingBuffer* rb, size_t capacity, size_t element_size) {
    rb->buffer = malloc(capacity * element_size);
    if (!rb->buffer) return false;

    rb->capacity = capacity;
    rb->element_size = element_size;
    rb->head = 0;
    rb->tail = 0;
    rb->count = 0;
    pal_mutex_init(&rb->lock);
    return true;
}

bool ring_buffer_push(RingBuffer* rb, const void* item) {
    pal_mutex_lock(&rb->lock);

    if (rb->count >= rb->capacity) {
        pal_mutex_unlock(&rb->lock);
        return false; // Buffer full
    }

    char* dest = (char*)rb->buffer + (rb->head * rb->element_size);
    memcpy(dest, item, rb->element_size);

    rb->head = (rb->head + 1) % rb->capacity;
    rb->count++;

    pal_mutex_unlock(&rb->lock);
    return true;
}

bool ring_buffer_pop(RingBuffer* rb, void* item) {
    pal_mutex_lock(&rb->lock);

    if (rb->count == 0) {
        pal_mutex_unlock(&rb->lock);
        return false; // Buffer empty
    }

    char* src = (char*)rb->buffer + (rb->tail * rb->element_size);
    memcpy(item, src, rb->element_size);

    rb->tail = (rb->tail + 1) % rb->capacity;
    rb->count--;

    pal_mutex_unlock(&rb->lock);
    return true;
}

size_t ring_buffer_count(RingBuffer* rb) {
    pal_mutex_lock(&rb->lock);
    size_t count = rb->count;
    pal_mutex_unlock(&rb->lock);
    return count;
}

void ring_buffer_free(RingBuffer* rb) {
    if (rb->buffer) {
        free(rb->buffer);
        rb->buffer = NULL;
    }
    pal_mutex_destroy(&rb->lock);
}