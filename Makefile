# Build custom i茅台 tweak for iOS 12+/arm64 (TrollFools injection)
SDKROOT ?= $(shell xcrun --sdk iphoneos --show-sdk-path)
CFLAGS = -arch arm64 -isysroot $(SDKROOT) -miphoneos-version-min=12.0 -fobjc-arc -O2 -Wall
LDFLAGS = -arch arm64 -isysroot $(SDKROOT) -miphoneos-version-min=12.0 -dynamiclib -framework Foundation -framework UIKit -install_name @executable_path/libMTExt3.dylib -Xlinker -no_fixup_chains
DYLIB = PrivacyHook.dylib
SRC = XyProbe.m
.PHONY: all clean
all: $(DYLIB)
$(DYLIB): $(SRC)
	clang $(CFLAGS) $(LDFLAGS) -o $@ $^
	@file $@
	@otool -l $@ | grep -A4 LC_BUILD_VERSION || true
clean:
	rm -f $(DYLIB)
