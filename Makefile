
# ==========================================
# SecTool - Windows SIEM Build Configuration
# Compiler: MinGW-w64 GCC
# ==========================================

CC := gcc
TARGET := sec_tool.exe

# ==========================================
# Directories
# ==========================================

SRC_DIR := src
INC_DIR := include

NPCAP_SDK := third_party/npcap
RAYLIB_DIR := third_party/raylib

# ==========================================
# Compiler Flags
# ==========================================

CFLAGS := -O2 -Wall -Wextra -std=c11 -D__USE_MINGW_ANSI_STDIO=1

CPPFLAGS := -I$(INC_DIR) \
            -I$(SRC_DIR) \
            -I"$(NPCAP_SDK)/Include" \
            -I"$(RAYLIB_DIR)/include"

# ==========================================
# Npcap Configuration
# ==========================================

PCAP_LIBS := -L"$(NPCAP_SDK)/Lib/x64" -lwpcap -lPacket

# ==========================================
# Raylib Configuration
# ==========================================

RAYLIB_LIBS := -L"$(RAYLIB_DIR)/lib" -lraylib

# ==========================================
# Windows System Libraries
# ==========================================

WINDOWS_LIBS := -lws2_32 -lwinmm -lgdi32 -lopengl32

# ==========================================
# SQLite
# ==========================================

SQLITE_SOURCE := $(SRC_DIR)/sqlite3.c

# ==========================================
# Source Files
# ==========================================

SOURCES := \
    $(SRC_DIR)/main.c \
    $(SRC_DIR)/pal.c \
    $(SRC_DIR)/ring_buffer.c \
    $(SRC_DIR)/ips_engine.c \
    $(SRC_DIR)/ips_response.c \
    $(SRC_DIR)/siem_engine.c \
    $(SRC_DIR)/gui_dashboard.c \
    $(SQLITE_SOURCE)

OBJECTS := $(SOURCES:.c=.o)

# ==========================================
# Linker Flags
# ==========================================

LDLIBS := $(PCAP_LIBS) \
          $(RAYLIB_LIBS) \
          $(WINDOWS_LIBS)

# ==========================================
# Build Target
# ==========================================

all: check-deps $(TARGET)

$(TARGET): $(OBJECTS)
	$(CC) $(OBJECTS) -o $@ $(LDLIBS)

# ==========================================
# Compile C Files
# ==========================================

$(SRC_DIR)/%.o: $(SRC_DIR)/%.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

# ==========================================
# Dependency Check
# ==========================================

check-deps:
	@echo Checking compiler:
	@$(CC) --version
	@echo.
	@echo Npcap SDK: $(NPCAP_SDK)
	@if not exist "$(NPCAP_SDK)/Include/pcap.h" (echo ERROR: Npcap pcap.h missing & exit 1)
	@echo Raylib directory: $(RAYLIB_DIR)
	@if not exist "$(RAYLIB_DIR)/include/raylib.h" (echo ERROR: Raylib raylib.h missing & exit 1)

# ==========================================
# Clean
# ==========================================

clean:
	-del /Q $(SRC_DIR)\*.o $(TARGET) 2>NUL

# ==========================================
# Phony Targets
# ==========================================

.PHONY: all clean check-deps
