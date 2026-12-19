# iOS 12 构建：XyProbe.dylib（输出名 PrivacyHook.dylib 匹配 workflow 产物）
SDKROOT ?= $(shell xcrun --sdk iphoneos --show-sdk-path)

CFLAGS  = -arch arm64 -isysroot $(SDKROOT) -miphoneos-version-min=12.0 -fobjc-arc -Wall

LDFLAGS = -arch arm64 -isysroot $(SDKROOT) -miphoneos-version-min=12.0 \
          -dynamiclib -framework Foundation -framework Security -framework UIKit \
          -framework WebKit -framework AVFoundation \
          -install_name @executable_path/XyProbe.dylib \
          -Xlinker -no_fixup_chains

DYLIB = PrivacyHook.dylib
SRC   = XyProbe.m

# 美团 MRNNetwork 只读抓包 probe（独立产物，不覆盖 XyProbe）
MT_DYLIB = MtMrnProbe.dylib
MT_SRC   = MtMrnProbe.m
MT_LDFLAGS = -arch arm64 -isysroot $(SDKROOT) -miphoneos-version-min=12.0 \
          -dynamiclib -framework Foundation -framework Security \
          -install_name @executable_path/MtMrnProbe.dylib \
          -Xlinker -no_fixup_chains

.PHONY: all clean mt

all: $(DYLIB) $(MT_DYLIB)

mt: $(MT_DYLIB)

$(DYLIB): $(SRC)
	clang $(CFLAGS) $(LDFLAGS) -o $@ $^
	@file $@
	@otool -l $@ | grep -A4 LC_BUILD_VERSION || true
	@otool -l $@ | grep minos || true

$(MT_DYLIB): $(MT_SRC)
	clang $(CFLAGS) $(MT_LDFLAGS) -o $@ $^
	@file $@
	@otool -L $@ | head -20

clean:
	rm -f $(DYLIB) $(MT_DYLIB)
