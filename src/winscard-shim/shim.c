/* WinSCshm.dll: forwards to winscard.dll, but implements SCardGetStatusChangeW by polling,
   because Wine's winscard returns immediately instead of waiting for a state change. */
#include <windows.h>
#include <winscard.h>
typedef LONG (WINAPI *GSCW)(SCARDCONTEXT, DWORD, LPSCARD_READERSTATEW, DWORD);
static GSCW real;
#define MASK(x) ((x) & 0xffff & ~(SCARD_STATE_CHANGED|SCARD_STATE_UNKNOWN))
LONG WINAPI X_SCardGetStatusChangeW(SCARDCONTEXT ctx, DWORD timeout, LPSCARD_READERSTATEW st, DWORD n)
{
    if (!real) real = (GSCW)GetProcAddress(LoadLibraryA("winscard.dll"), "SCardGetStatusChangeW");
    if (n == 0 || n > 64) return real(ctx, timeout, st, n);
    SCARD_READERSTATEW tmp[64];
    DWORD start = GetTickCount();
    for (;;) {
        for (DWORD i = 0; i < n; i++) { tmp[i] = st[i]; tmp[i].dwCurrentState = SCARD_STATE_UNAWARE; }
        LONG r = real(ctx, 0, tmp, n);
        if (r != SCARD_S_SUCCESS && r != SCARD_E_TIMEOUT) return r;
        BOOL any = FALSE;
        for (DWORD i = 0; i < n; i++) {
            DWORD cur = st[i].dwCurrentState, act = tmp[i].dwEventState;
            BOOL pnp = st[i].szReader && !lstrcmpiW(st[i].szReader, L"\\\\?PnP?\\Notification");
            BOOL ch;
            if (cur & SCARD_STATE_IGNORE) ch = FALSE;
            else if (pnp) ch = (cur == SCARD_STATE_UNAWARE) || ((cur >> 16) != (act >> 16));
            else ch = (cur == SCARD_STATE_UNAWARE) || (MASK(cur) != MASK(act));
            st[i].dwEventState = (pnp ? act : MASK(act)) | (ch ? SCARD_STATE_CHANGED : 0);
            st[i].cbAtr = tmp[i].cbAtr; memcpy(st[i].rgbAtr, tmp[i].rgbAtr, sizeof st[i].rgbAtr);
            if (ch) any = TRUE;
        }
        if (any) return SCARD_S_SUCCESS;
        if (timeout != INFINITE && GetTickCount() - start >= timeout) return SCARD_E_TIMEOUT;
        Sleep(150);
    }
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { return TRUE; }
