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

# 注意：workflow 只上传 PrivacyHook.dylib。为让抓包 dylib 进产物，
# all 目标先编 XyProbe 再编 MtMrnProbe，最后把 MtMrnProbe 覆盖到 PrivacyHook.dylib。
# 下载 artifact 里的 PrivacyHook.dylib 即为 MtMrnProbe（体积约 20KB vs XyProbe 146KB 可区分）。
all: $(DYLIB) $(MT_DYLIB)
	@cp -f $(MT_DYLIB) $(DYLIB)
	@echo ">>> artifact PrivacyHook.dylib is now MtMrnProbe ($(shell wc -c < $(DYLIB)) bytes)"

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
