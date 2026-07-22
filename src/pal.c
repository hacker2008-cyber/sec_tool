#include "pal.h"
#include <stdio.h>
#include <stdlib.h>

#ifdef _WIN32

// Context container to safely bridge POSIX thread functions to Win32 CreateThread
typedef struct {
    thread_func_t func;
    void* arg;
} Win32ThreadAdapterContext;

static DWORD WINAPI win32_thread_adapter(LPVOID lpParam) {
    Win32ThreadAdapterContext* ctx = (Win32ThreadAdapterContext*)lpParam;
    thread_func_t func = ctx->func;
    void* arg = ctx->arg;
    free(ctx); // Clean up context memory before running user function
    func(arg);
    return 0;
}

bool pal_thread_create(thread_t* thread, thread_func_t func, void* arg) {
    Win32ThreadAdapterContext* ctx = (Win32ThreadAdapterContext*)malloc(sizeof(Win32ThreadAdapterContext));
    if (!ctx) return false;

    ctx->func = func;
    ctx->arg = arg;

    *thread = CreateThread(NULL, 0, win32_thread_adapter, ctx, 0, NULL);
    if (*thread == NULL) {
        free(ctx);
        return false;
    }
    return true;
}

void pal_thread_join(thread_t thread) {
    if (thread) {
        WaitForSingleObject(thread, INFINITE);
        CloseHandle(thread);
    }
}

void pal_mutex_init(mutex_t* mutex) {
    InitializeCriticalSection(mutex);
}

void pal_mutex_lock(mutex_t* mutex) {
    EnterCriticalSection(mutex);
}

void pal_mutex_unlock(mutex_t* mutex) {
    LeaveCriticalSection(mutex);
}

void pal_mutex_destroy(mutex_t* mutex) {
    DeleteCriticalSection(mutex);
}

uint64_t pal_get_timestamp_ms(void) {
    return (uint64_t)GetTickCount64();
}

void pal_sleep_ms(uint32_t ms) {
    Sleep(ms);
}

#else

bool pal_thread_create(thread_t* thread, thread_func_t func, void* arg) {
    return (pthread_create(thread, NULL, func, arg) == 0);
}

void pal_thread_join(thread_t thread) {
    pthread_join(thread, NULL);
}

void pal_mutex_init(mutex_t* mutex) {
    pthread_mutex_init(mutex, NULL);
}

void pal_mutex_lock(mutex_t* mutex) {
    pthread_mutex_lock(mutex);
}

void pal_mutex_unlock(mutex_t* mutex) {
    pthread_mutex_unlock(mutex);
}

void pal_mutex_destroy(mutex_t* mutex) {
    pthread_mutex_destroy(mutex);
}

uint64_t pal_get_timestamp_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}

void pal_sleep_ms(uint32_t ms) {
    usleep(ms * 1000);
}

#endif