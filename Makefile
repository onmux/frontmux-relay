ifeq ($(origin CC),default)
CC := gcc
endif

UNAME_S := $(shell uname -s 2>/dev/null)

CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -ffunction-sections -fdata-sections
ifneq ($(OS),Windows_NT)
	CFLAGS += -D_POSIX_C_SOURCE=200809L
endif

ifeq ($(UNAME_S),Darwin)
	LDFLAGS ?= -Wl,-dead_strip
else
	LDFLAGS ?= -s -Wl,--gc-sections
endif

INCLUDES := -Iinclude -Ithird_party/cjson

SRCS := \
	src/core/base.c \
	src/core/config.c \
	src/core/menu.c \
	src/net/socket.c \
	src/net/scanner.c \
	src/crypto/ca.c \
	src/tunnel/ws_relay.c \
	src/tunnel/http_relay.c \
	src/proxy/proxy.c \
	src/app/main.c \
	third_party/cjson/cJSON.c

ifeq ($(OS),Windows_NT)
	BIN_EXT := .exe
	LIBS := -lssl -lcrypto -lws2_32 -lcrypt32 -lbcrypt -ladvapi32 -pthread
else
	BIN_EXT :=
	LIBS := -lssl -lcrypto -pthread
endif

TARGET := frontmux-relay$(BIN_EXT)

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) $(INCLUDES) $^ -o $@ $(LDFLAGS) $(LIBS)

clean:
ifeq ($(OS),Windows_NT)
	-cmd /c del /Q /F $(TARGET) 2>nul
else
	rm -f $(TARGET)
endif
