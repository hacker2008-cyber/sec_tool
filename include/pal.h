#ifndef PAL_H
#define PAL_H

#include <stdbool.h>
#include <stdint.h>

#ifdef _WIN32
    // Suppress unused Windows subsystems to prevent symbol collisions with Raylib
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #ifndef NOGDI
        #define NOGDI
    #endif
    #ifndef NOUSER
        #define NOUSER
    #endif
    #ifndef NOWINMM
        #define NOWINMM
    #endif

    #include <windows.h>

    // Undefine legacy Windows API macros pulled transitively
    #undef CloseWindow
    #undef ShowCursor
    #undef LoadImage
    #undef DrawText
    #undef DrawTextEx
    #undef PlaySound
    #undef Rectangle

    typedef HANDLE thread_t;
    typedef CRITICAL_SECTION mutex_t;
#else
    #include <pthread.h>
    #include <unistd.h>
    typedef pthread_t thread_t;
    typedef pthread_mutex_t mutex_t;
#endif

// Unified thread function signature across POSIX and Win32
typedef void* (*thread_func_t)(void*);

bool pal_thread_create(thread_t* thread, thread_func_t func, void* arg);
void pal_thread_join(thread_t thread);
void pal_mutex_init(mutex_t* mutex);
void pal_mutex_lock(mutex_t* mutex);
void pal_mutex_unlock(mutex_t* mutex);
void pal_mutex_destroy(mutex_t* mutex);
uint64_t pal_get_timestamp_ms(void);
void pal_sleep_ms(uint32_t ms);

#endif // PAL_H