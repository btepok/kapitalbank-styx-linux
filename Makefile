# builds the four helper DLLs with mingw-w64
CC      = x86_64-w64-mingw32-gcc
CFLAGS  = -std=gnu17 -O2 -Wall -Wno-incompatible-pointer-types
LDFLAGS = -shared -Wl,--kill-at
OUT     = build

# Wine's own crypt32.dll, crypt3x forwards everything it does not implement to it
WINE_CRYPT32 ?= $(firstword $(wildcard /usr/lib64/wine*/wine/x86_64-windows/crypt32.dll \
                 /usr/lib64/wine/x86_64-windows/crypt32.dll /usr/lib/wine/x86_64-windows/crypt32.dll \
                 /usr/lib/x86_64-linux-gnu/wine/x86_64-windows/crypt32.dll \
                 /opt/wine-*/lib/wine/x86_64-windows/crypt32.dll /opt/wine-*/lib64/wine/x86_64-windows/crypt32.dll))

all: $(OUT)/WinSCshm.dll $(OUT)/bcrypx.dll $(OUT)/ncrypx.dll $(OUT)/crypt3x.dll

$(OUT):
	mkdir -p $(OUT)

$(OUT)/WinSCshm.dll: src/winscard-shim/shim.c src/winscard-shim/shim.def | $(OUT)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

$(OUT)/bcrypx.dll: src/cng-router/bcrypx.c src/cng-router/bcrypx.def | $(OUT)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

$(OUT)/ncrypx.dll: src/cng-router/ncrypx.c src/cng-router/ncrypx.def | $(OUT)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

$(OUT)/crypt3x.def: src/crypt-shim/gen-def.sh src/crypt-shim/own-exports.txt | $(OUT)
	@test -n "$(WINE_CRYPT32)" || { echo "cannot find wine's crypt32.dll, pass WINE_CRYPT32=/path/to/x86_64-windows/crypt32.dll"; exit 1; }
	src/crypt-shim/gen-def.sh "$(WINE_CRYPT32)" > $@

$(OUT)/crypt3x.dll: src/crypt-shim/crypt3x.c $(OUT)/crypt3x.def
	$(CC) $(CFLAGS) -Wno-attributes $(LDFLAGS) -o $@ $^ -lcrypt32 -lbcrypt

clean:
	rm -rf $(OUT)

.PHONY: all clean
