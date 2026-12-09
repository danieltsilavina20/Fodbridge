CXX ?= g++
CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -O2 -Isrc

NDK ?= $(ANDROID_NDK_HOME)
API ?= 34
TARGET_TRIPLE := aarch64-linux-android$(API)
NDK_BIN := $(NDK)/toolchains/llvm/prebuilt/linux-x86_64/bin
NDK_CXX := $(NDK_BIN)/$(TARGET_TRIPLE)-clang++
NDK_STRIP := $(NDK_BIN)/llvm-strip

HOST_BUILD := build/host
ARM64_BUILD := build/arm64-v8a

.PHONY: all test android-arm64 clean

all: test

test: $(HOST_BUILD)/test_fod_logic
	./$(HOST_BUILD)/test_fod_logic

$(HOST_BUILD)/test_fod_logic: src/fod_logic.cpp src/fod_logic.hpp tests/test_fod_logic.cpp
	@mkdir -p $(HOST_BUILD)
	$(CXX) $(CXXFLAGS) src/fod_logic.cpp tests/test_fod_logic.cpp -o $@

android-arm64:
	@if [ -z "$(NDK)" ] || [ ! -x "$(NDK_CXX)" ]; then \
		echo "ERROR: Set NDK=/path/to/android-ndk (compiler not found at $(NDK_CXX))"; \
		exit 1; \
	fi
	@mkdir -p $(ARM64_BUILD)
	$(NDK_CXX) $(CXXFLAGS) -static-libstdc++ -Wl,-z,max-page-size=16384 \
		src/main.cpp src/fod_logic.cpp src/hwbinder_client.cpp src/sysfs_io.cpp \
		-llog -o $(ARM64_BUILD)/fodbridged
	$(NDK_STRIP) --strip-unneeded $(ARM64_BUILD)/fodbridged

clean:
	rm -rf build
