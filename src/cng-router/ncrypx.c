/* ncrypx.dll - minimal NCrypt router for Wine: "Styx ..." key storage providers go to
 * StyxCpN.dll (GetKeyStorageInterface), everything else to Wine's ncrypt.dll. */
#include <windows.h>
#include <ncrypt.h>
#include <stdio.h>

typedef SECURITY_STATUS (WINAPI *FN)();
static void dbg(const char *fmt, ...)
{
    char b[512]; va_list a; va_start(a, fmt); vsnprintf(b, sizeof b, fmt, a); va_end(a);
    OutputDebugStringA(b);
}
typedef struct { USHORT maj, min; } IFVER;
typedef struct {
    IFVER v;
    FN OpenProvider, OpenKey, CreatePersistedKey, GetProviderProperty, GetKeyProperty,
       SetProviderProperty, SetKeyProperty, FinalizeKey, DeleteKey, FreeProvider, FreeKey,
       FreeBuffer, Encrypt, Decrypt, IsAlgSupported, EnumAlgorithms, EnumKeys, ImportKey,
       ExportKey, SignHash, VerifySignature, PromptUser, NotifyChangeKey, SecretAgreement,
       DeriveKey, FreeSecret;
} KSP;

enum { O_PROV = 1, O_KEY, O_SECRET };
#define MAGIC 0x4E595453
typedef struct obj { DWORD magic; int type; KSP *t; ULONG_PTR h; struct obj *prov, *next; } OBJ;
static CRITICAL_SECTION cs; static OBJ *objs; static HMODULE real, provdll;

static FN R(const char *n) { if (!real) real = LoadLibraryA("ncrypt.dll"); return (FN)GetProcAddress(real, n); }
static OBJ *find(ULONG_PTR h)
{
    OBJ *o; if (!h) return NULL;
    EnterCriticalSection(&cs); for (o = objs; o; o = o->next) if ((ULONG_PTR)o == h) break; LeaveCriticalSection(&cs);
    return (o && o->magic == MAGIC) ? o : NULL;
}
static OBJ *wrap(int type, OBJ *prov, KSP *t, ULONG_PTR h)
{
    OBJ *o = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *o);
    o->magic = MAGIC; o->type = type; o->t = t; o->h = h; o->prov = prov ? prov : o;
    EnterCriticalSection(&cs); o->next = objs; objs = o; LeaveCriticalSection(&cs);
    return o;
}
static void drop(OBJ *o)
{
    OBJ **p; EnterCriticalSection(&cs);
    for (p = &objs; *p; p = &(*p)->next) if (*p == o) { *p = o->next; break; }
    LeaveCriticalSection(&cs); o->magic = 0; HeapFree(GetProcessHeap(), 0, o);
}
static ULONG_PTR U(ULONG_PTR h) { OBJ *o = find(h); return o ? o->h : h; }

SECURITY_STATUS WINAPI NCryptOpenStorageProvider(NCRYPT_PROV_HANDLE *ph, LPCWSTR name, DWORD f)
{
    if (name && !_wcsnicmp(name, L"Styx", 4)) {
        if (!provdll) provdll = LoadLibraryA("StyxCpN.dll");
        if (!provdll) { dbg("ncrypx: cannot load StyxCpN.dll (%lu)\n", GetLastError()); return NTE_PROV_DLL_NOT_FOUND; }
        SECURITY_STATUS (WINAPI *get)(LPCWSTR, KSP **, DWORD) = (void *)GetProcAddress(provdll, "GetKeyStorageInterface");
        KSP *t = NULL; ULONG_PTR h = 0;
        SECURITY_STATUS st = get ? get(name, &t, 0) : NTE_PROV_DLL_NOT_FOUND;
        if (!st) st = t->OpenProvider(&h, name, f);
        dbg("ncrypx: open provider %ls -> %08lx\n", name, st);
        if (!st) *ph = (NCRYPT_PROV_HANDLE)wrap(O_PROV, NULL, t, h);
        return st;
    }
    return R("NCryptOpenStorageProvider")(ph, name, f);
}
SECURITY_STATUS WINAPI NCryptOpenKey(NCRYPT_PROV_HANDLE hp, NCRYPT_KEY_HANDLE *phk, LPCWSTR name, DWORD spec, DWORD f)
{
    OBJ *p = find(hp); ULONG_PTR h = 0;
    if (!p) return R("NCryptOpenKey")(hp, phk, name, spec, f);
    SECURITY_STATUS st = p->t->OpenKey(p->h, &h, name, spec, f);
    dbg("ncrypx: open key %ls -> %08lx\n", name ? name : L"(null)", st);
    if (!st) *phk = (NCRYPT_KEY_HANDLE)wrap(O_KEY, p, p->t, h);
    return st;
}
SECURITY_STATUS WINAPI NCryptSignHash(NCRYPT_KEY_HANDLE hk, VOID *pad, PBYTE hash, DWORD cbh, PBYTE sig, DWORD cbs, DWORD *res, DWORD f)
{
    OBJ *k = find(hk);
    if (!k) return R("NCryptSignHash")(hk, pad, hash, cbh, sig, cbs, res, f);
    SECURITY_STATUS st = k->t->SignHash(k->prov->h, k->h, pad, hash, cbh, sig, cbs, res, f);
    dbg("ncrypx: sign hash cb=%lu -> %08lx\n", cbh, st);
    return st;
}
SECURITY_STATUS WINAPI NCryptVerifySignature(NCRYPT_KEY_HANDLE hk, VOID *pad, PBYTE hash, DWORD cbh, PBYTE sig, DWORD cbs, DWORD f)
{
    OBJ *k = find(hk);
    if (!k) return R("NCryptVerifySignature")(hk, pad, hash, cbh, sig, cbs, f);
    return k->t->VerifySignature(k->prov->h, k->h, pad, hash, cbh, sig, cbs, f);
}
SECURITY_STATUS WINAPI NCryptGetProperty(NCRYPT_HANDLE h, LPCWSTR prop, PBYTE out, DWORD cb, DWORD *res, DWORD f)
{
    OBJ *o = find(h);
    if (!o) return R("NCryptGetProperty")(h, prop, out, cb, res, f);
    if (o->type == O_PROV) return o->t->GetProviderProperty(o->h, prop, out, cb, res, f);
    return o->t->GetKeyProperty(o->prov->h, o->h, prop, out, cb, res, f);
}
SECURITY_STATUS WINAPI NCryptSetProperty(NCRYPT_HANDLE h, LPCWSTR prop, PBYTE in, DWORD cb, DWORD f)
{
    OBJ *o = find(h);
    if (!o) return R("NCryptSetProperty")(h, prop, in, cb, f);
    if (o->type == O_PROV) return o->t->SetProviderProperty(o->h, prop, in, cb, f);
    return o->t->SetKeyProperty(o->prov->h, o->h, prop, in, cb, f);
}
BOOL WINAPI NCryptIsKeyHandle(NCRYPT_KEY_HANDLE h)
{
    OBJ *o = find(h);
    if (!o) return R("NCryptIsKeyHandle")(h);
    return o->type == O_KEY;
}
SECURITY_STATUS WINAPI NCryptFreeObject(NCRYPT_HANDLE h)
{
    OBJ *o = find(h); SECURITY_STATUS st;
    if (!o) return R("NCryptFreeObject")(h);
    if (o->type == O_PROV) st = o->t->FreeProvider(o->h);
    else if (o->type == O_KEY) st = o->t->FreeKey(o->prov->h, o->h);
    else st = o->t->FreeSecret(o->prov->h, o->h);
    drop(o); return st;
}
SECURITY_STATUS WINAPI NCryptDeleteKey(NCRYPT_KEY_HANDLE hk, DWORD f)
{
    OBJ *k = find(hk);
    if (!k) return R("NCryptDeleteKey")(hk, f);
    SECURITY_STATUS st = k->t->DeleteKey(k->prov->h, k->h, f); if (!st) drop(k); return st;
}
SECURITY_STATUS WINAPI NCryptImportKey(NCRYPT_PROV_HANDLE hp, NCRYPT_KEY_HANDLE hik, LPCWSTR type, NCryptBufferDesc *params, NCRYPT_KEY_HANDLE *phk, PBYTE in, DWORD cb, DWORD f)
{
    OBJ *p = find(hp); ULONG_PTR h = 0;
    if (!p) return R("NCryptImportKey")(hp, hik, type, params, phk, in, cb, f);
    SECURITY_STATUS st = p->t->ImportKey(p->h, U(hik), type, params, &h, in, cb, f);
    if (!st) *phk = (NCRYPT_KEY_HANDLE)wrap(O_KEY, p, p->t, h);
    return st;
}
SECURITY_STATUS WINAPI NCryptExportKey(NCRYPT_KEY_HANDLE hk, NCRYPT_KEY_HANDLE hek, LPCWSTR type, NCryptBufferDesc *params, PBYTE out, DWORD cb, DWORD *res, DWORD f)
{
    OBJ *k = find(hk);
    if (!k) return R("NCryptExportKey")(hk, hek, type, params, out, cb, res, f);
    return k->t->ExportKey(k->prov->h, k->h, U(hek), type, params, out, cb, res, f);
}
SECURITY_STATUS WINAPI NCryptSecretAgreement(NCRYPT_KEY_HANDLE hpriv, NCRYPT_KEY_HANDLE hpub, NCRYPT_SECRET_HANDLE *ph, DWORD f)
{
    OBJ *k = find(hpriv); ULONG_PTR h = 0;
    if (!k) return R("NCryptSecretAgreement")(hpriv, hpub, ph, f);
    SECURITY_STATUS st = k->t->SecretAgreement(k->prov->h, k->h, U(hpub), &h, f);
    if (!st) *ph = (NCRYPT_SECRET_HANDLE)wrap(O_SECRET, k->prov, k->t, h);
    return st;
}
SECURITY_STATUS WINAPI NCryptDeriveKey(NCRYPT_SECRET_HANDLE hs, LPCWSTR kdf, NCryptBufferDesc *params, PBYTE out, DWORD cb, DWORD *res, ULONG f)
{
    OBJ *s = find(hs);
    if (!s) return R("NCryptDeriveKey")(hs, kdf, params, out, cb, res, f);
    return s->t->DeriveKey(s->prov->h, s->h, kdf, params, out, cb, res, f);
}
SECURITY_STATUS WINAPI NCryptFreeBuffer(PVOID p) { return R("NCryptFreeBuffer")(p); }

BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p)
{
    if (r == DLL_PROCESS_ATTACH) { InitializeCriticalSection(&cs); DisableThreadLibraryCalls(h); }
    return TRUE;
}
SECURITY_STATUS WINAPI NCryptFinalizeKey(NCRYPT_KEY_HANDLE hk, DWORD f)
{
    OBJ *k = find(hk);
    if (!k) return R("NCryptFinalizeKey")(hk, f);
    return k->t->FinalizeKey(k->prov->h, k->h, f);
}
