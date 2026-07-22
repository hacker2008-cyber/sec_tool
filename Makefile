CC = C:\msys64\ucrt64\bin\gcc.exe
CFLAGS = -Wall -Wextra -O2 -std=c11 -D__USE_MINGW_ANSI_STDIO=1 -Iinclude -Isrc -IC:\msys64\ucrt64\include
LDFLAGS = -LC:\msys64\ucrt64\lib -lpcap -lraylib -lws2_32 -lwinmm -lgdi32

SRCS = src/main.c src/pal.c src/ring_buffer.c src/ips_engine.c src/ips_response.c src/siem_engine.c src/gui_dashboard.c
OBJS = $(SRCS:.c=.o) src/sqlite3.o

TARGET = sec_tool.exe

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(OBJS) -o $(TARGET) $(LDFLAGS)

src/sqlite3.o: src/sqlite3.c
	$(CC) -O1 -w -std=c11 -Iinclude -Isrc -IC:\msys64\ucrt64\include -c $< -o $@

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	if exist src\*.o del /Q /F src\*.o 2>NUL
	if exist $(TARGET) del /Q /F $(TARGET) 2>NUL