/* bcrypx.dll - minimal CNG router for Wine.
 * Wine's bcrypt cannot load third-party CNG providers. Algorithms of "Styx Crypto Provider"
 * (StyxCpB.dll: GOST_R_34.11-94, OZDST_*) are dispatched to the provider's function tables,
 * everything else goes to Wine's bcrypt.dll. */
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>

#ifndef STATUS_NOT_FOUND
#define STATUS_NOT_FOUND ((NTSTATUS)0xC0000225)
#endif
#define STATUS_INVALID_HANDLE_ ((NTSTATUS)0xC0000008)
#define STATUS_NOT_SUPPORTED_ ((NTSTATUS)0xC00000BB)
typedef NTSTATUS (WINAPI *FN)();
static const WCHAR STYX[] = L"Styx Crypto Provider";

static void dbg(const char *fmt, ...)
{
    char b[512]; va_list a; va_start(a, fmt); vsnprintf(b, sizeof b, fmt, a); va_end(a);
    OutputDebugStringA(b);
}

/* ---- provider function tables (bcrypt_provider.h layout) ---- */
typedef struct { USHORT maj, min; } IFVER;
typedef struct { IFVER v; FN Open, GetPrp, SetPrp, Close; } T_COMMON;
typedef struct { IFVER v; FN Open, GetPrp, SetPrp, Close, CreateHash, HashData, FinishHash, DuplicateHash, DestroyHash; } T_HASH;
typedef struct { IFVER v; FN Open, GetPrp, SetPrp, Close, GenerateKey, Encrypt, Decrypt, ImportKey, ExportKey, DuplicateKey, DestroyKey; } T_CIPHER;
typedef struct { IFVER v; FN Open, GetPrp, SetPrp, Close, GenerateKeyPair, FinalizeKeyPair, Encrypt, Decrypt, ImportKeyPair, ExportKey, DestroyKey, SignHash, VerifySignature; } T_ASYM;
typedef struct { IFVER v; FN Open, GetPrp, SetPrp, Close, SecretAgreement, DeriveKey, DestroySecret; } T_SECRET;
/* order as in bcrypt_provider.h BCRYPT_SIGNATURE_FUNCTION_TABLE (checked against StyxCpB) */
typedef struct { IFVER v; FN Open, GetPrp, SetPrp, Close, GenerateKeyPair, FinalizeKeyPair, SignHash, VerifySignature, ImportKeyPair, ExportKey, DestroyKey, DuplicateKey; } T_SIG;
typedef struct { IFVER v; FN Open, GetPrp, SetPrp, Close, GenRandom; } T_RNG;

enum { K_HASH, K_SIG, K_ASYM, K_CIPHER, K_SECRET, K_RNG };
enum { O_ALG = 1, O_HASH, O_KEY, O_SECRET };
#define MAGIC 0x58595453 /* 'STYX' */

typedef struct obj {
    DWORD magic; int otype; int kind; void *tbl; void *h; struct obj *alg; struct obj *next; void *tbls[6];
} OBJ;

static CRITICAL_SECTION cs; static OBJ *objs; static HMODULE real, prov;

static FN R(const char *n)
{
    if (!real) real = LoadLibraryA("bcrypt.dll");
    return (FN)GetProcAddress(real, n);
}
static OBJ *find(void *h)
{
    OBJ *o; if (!h) return NULL;
    EnterCriticalSection(&cs);
    for (o = objs; o; o = o->next) if (o == h) break;
    LeaveCriticalSection(&cs);
    return (o && o->magic == MAGIC) ? o : NULL;
}
static OBJ *wrap(int otype, OBJ *alg, int kind, void *tbl, void *h)
{
    OBJ *o = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *o);
    o->magic = MAGIC; o->otype = otype; o->kind = kind; o->tbl = tbl; o->h = h; o->alg = alg ? alg : o;
    EnterCriticalSection(&cs); o->next = objs; objs = o; LeaveCriticalSection(&cs);
    return o;
}
static void unwrap_free(OBJ *o)
{
    OBJ **p;
    EnterCriticalSection(&cs);
    for (p = &objs; *p; p = &(*p)->next) if (*p == o) { *p = o->next; break; }
    LeaveCriticalSection(&cs);
    o->magic = 0; HeapFree(GetProcessHeap(), 0, o);
}
static void *U(void *h) { OBJ *o = find(h); return o ? o->h : h; }

static NTSTATUS styx_open(BCRYPT_ALG_HANDLE *ph, LPCWSTR alg_in, ULONG flags)
{
    /* providers may write into / keep the alg id string: give them a private heap copy */
    int n = lstrlenW(alg_in) + 1;
    WCHAR *alg = HeapAlloc(GetProcessHeap(), 0, n * sizeof(WCHAR));
    memcpy(alg, alg_in, n * sizeof(WCHAR));
    static WCHAR styxname[64]; if (!styxname[0]) lstrcpyW(styxname, STYX);
    static const char *getters[] = { "GetHashInterface", "GetSignatureInterface",
        "GetAsymmetricEncryptionInterface", "GetCipherInterface", "GetSecretAgreementInterface", "GetRngInterface" };
    if (!prov) {
        prov = LoadLibraryA("StyxCpB.dll");
        if (!prov) { dbg("bcrypx: cannot load StyxCpB.dll (%lu)\n", GetLastError()); return STATUS_NOT_FOUND; }
    }
    for (int k = 0; k < 6; k++) {
        NTSTATUS (WINAPI *get)(LPCWSTR, LPCWSTR, void **, ULONG) = (void *)GetProcAddress(prov, getters[k]);
        void *tbl = NULL;
        if (!get || get(styxname, alg, &tbl, 0) != 0 || !tbl) continue;
        void *h = NULL;
        NTSTATUS st = ((T_COMMON *)tbl)->Open(&h, alg, flags);
        dbg("bcrypx: open %ls via %s -> %08lx\n", alg, getters[k], st);
        if (st) { HeapFree(GetProcessHeap(), 0, alg); return st; }
        OBJ *a = wrap(O_ALG, NULL, k, tbl, h);
        for (int j = 0; j < 6; j++) {
            NTSTATUS (WINAPI *g2)(LPCWSTR, LPCWSTR, void **, ULONG) = (void *)GetProcAddress(prov, getters[j]);
            void *t2 = NULL; if (g2 && g2(styxname, alg, &t2, 0) == 0) a->tbls[j] = t2;
        }
        *ph = a;
        return 0;
    }
    HeapFree(GetProcessHeap(), 0, alg);
    return STATUS_NOT_FOUND;
}

NTSTATUS WINAPI BCryptOpenAlgorithmProvider(BCRYPT_ALG_HANDLE *ph, LPCWSTR alg, LPCWSTR impl, ULONG flags)
{
    if (impl && !lstrcmpiW(impl, STYX)) return styx_open(ph, alg, flags);
    NTSTATUS st = R("BCryptOpenAlgorithmProvider")(ph, alg, impl, flags);
    if (st && !impl && alg) { NTSTATUS s2 = styx_open(ph, alg, flags); if (!s2) return 0; }
    return st;
}
NTSTATUS WINAPI BCryptCloseAlgorithmProvider(BCRYPT_ALG_HANDLE h, ULONG f)
{
    OBJ *o = find(h);
    if (!o) return R("BCryptCloseAlgorithmProvider")(h, f);
    NTSTATUS st = ((T_COMMON *)o->tbl)->Close(o->h, f); unwrap_free(o); return st;
}
NTSTATUS WINAPI BCryptGetProperty(BCRYPT_HANDLE h, LPCWSTR p, PUCHAR out, ULONG cb, ULONG *res, ULONG f)
{
    OBJ *o = find(h);
    if (!o) return R("BCryptGetProperty")(h, p, out, cb, res, f);
    return ((T_COMMON *)o->alg->tbl)->GetPrp(o->h, p, out, cb, res, f);
}
NTSTATUS WINAPI BCryptSetProperty(BCRYPT_HANDLE h, LPCWSTR p, PUCHAR in, ULONG cb, ULONG f)
{
    OBJ *o = find(h);
    if (!o) return R("BCryptSetProperty")(h, p, in, cb, f);
    return ((T_COMMON *)o->alg->tbl)->SetPrp(o->h, p, in, cb, f);
}
/* ---- hash ---- */
NTSTATUS WINAPI BCryptCreateHash(BCRYPT_ALG_HANDLE ha, BCRYPT_HASH_HANDLE *ph, PUCHAR obj, ULONG cbo, PUCHAR sec, ULONG cbs, ULONG f)
{
    OBJ *a = find(ha); void *h = NULL;
    if (!a) return R("BCryptCreateHash")(ha, ph, obj, cbo, sec, cbs, f);
    if (a->kind != K_HASH) return STATUS_NOT_SUPPORTED_;
    NTSTATUS st = ((T_HASH *)a->tbl)->CreateHash(a->h, &h, obj, cbo, sec, cbs, f);
    if (!st) *ph = wrap(O_HASH, a, a->kind, a->tbl, h);
    return st;
}
NTSTATUS WINAPI BCryptHashData(BCRYPT_HASH_HANDLE hh, PUCHAR in, ULONG cb, ULONG f)
{
    OBJ *o = find(hh);
    if (!o) return R("BCryptHashData")(hh, in, cb, f);
    return ((T_HASH *)o->alg->tbl)->HashData(o->h, in, cb, f);
}
NTSTATUS WINAPI BCryptFinishHash(BCRYPT_HASH_HANDLE hh, PUCHAR out, ULONG cb, ULONG f)
{
    OBJ *o = find(hh);
    if (!o) return R("BCryptFinishHash")(hh, out, cb, f);
    return ((T_HASH *)o->alg->tbl)->FinishHash(o->h, out, cb, f);
}
NTSTATUS WINAPI BCryptDuplicateHash(BCRYPT_HASH_HANDLE hh, BCRYPT_HASH_HANDLE *pn, PUCHAR obj, ULONG cbo, ULONG f)
{
    OBJ *o = find(hh); void *h = NULL;
    if (!o) return R("BCryptDuplicateHash")(hh, pn, obj, cbo, f);
    NTSTATUS st = ((T_HASH *)o->alg->tbl)->DuplicateHash(o->h, &h, obj, cbo, f);
    if (!st) *pn = wrap(O_HASH, o->alg, o->kind, o->tbl, h);
    return st;
}
NTSTATUS WINAPI BCryptDestroyHash(BCRYPT_HASH_HANDLE hh)
{
    OBJ *o = find(hh);
    if (!o) return R("BCryptDestroyHash")(hh);
    NTSTATUS st = ((T_HASH *)o->alg->tbl)->DestroyHash(o->h); unwrap_free(o); return st;
}
/* ---- keys ---- */
#define KT(o) ((o)->alg->kind)
NTSTATUS WINAPI BCryptGenerateKeyPair(BCRYPT_ALG_HANDLE ha, BCRYPT_KEY_HANDLE *ph, ULONG len, ULONG f)
{
    OBJ *a = find(ha); void *h = NULL; NTSTATUS st;
    if (!a) return R("BCryptGenerateKeyPair")(ha, ph, len, f);
    if (a->kind == K_SIG) st = ((T_SIG *)a->tbl)->GenerateKeyPair(a->h, &h, len, f);
    else if (a->kind == K_ASYM) st = ((T_ASYM *)a->tbl)->GenerateKeyPair(a->h, &h, len, f);
    else return STATUS_NOT_SUPPORTED_;
    if (!st) *ph = wrap(O_KEY, a, a->kind, a->tbl, h);
    return st;
}
NTSTATUS WINAPI BCryptFinalizeKeyPair(BCRYPT_KEY_HANDLE hk, ULONG f)
{
    OBJ *o = find(hk);
    if (!o) return R("BCryptFinalizeKeyPair")(hk, f);
    if (KT(o) == K_SIG) return ((T_SIG *)o->alg->tbl)->FinalizeKeyPair(o->h, f);
    if (KT(o) == K_ASYM) return ((T_ASYM *)o->alg->tbl)->FinalizeKeyPair(o->h, f);
    return STATUS_NOT_SUPPORTED_;
}
NTSTATUS WINAPI BCryptImportKeyPair(BCRYPT_ALG_HANDLE ha, BCRYPT_KEY_HANDLE hi, LPCWSTR type, BCRYPT_KEY_HANDLE *ph, PUCHAR in, ULONG cb, ULONG f)
{
    OBJ *a = find(ha); void *h = NULL; NTSTATUS st;
    if (!a) return R("BCryptImportKeyPair")(ha, hi, type, ph, in, cb, f);
    if (a->kind == K_SIG) st = ((T_SIG *)a->tbl)->ImportKeyPair(a->h, U(hi), type, &h, in, cb, f);
    else if (a->kind == K_ASYM) st = ((T_ASYM *)a->tbl)->ImportKeyPair(a->h, U(hi), type, &h, in, cb, f);
    else return STATUS_NOT_SUPPORTED_;
    dbg("bcrypx: ImportKeyPair %ls -> %08lx\n", type, st);
    if (!st) *ph = wrap(O_KEY, a, a->kind, a->tbl, h);
    return st;
}
NTSTATUS WINAPI BCryptImportKey(BCRYPT_ALG_HANDLE ha, BCRYPT_KEY_HANDLE hi, LPCWSTR type, BCRYPT_KEY_HANDLE *ph, PUCHAR ko, ULONG cbko, PUCHAR in, ULONG cb, ULONG f)
{
    OBJ *a = find(ha); void *h = NULL;
    if (!a) return R("BCryptImportKey")(ha, hi, type, ph, ko, cbko, in, cb, f);
    if (a->kind != K_CIPHER) return STATUS_NOT_SUPPORTED_;
    NTSTATUS st = ((T_CIPHER *)a->tbl)->ImportKey(a->h, U(hi), type, &h, ko, cbko, in, cb, f);
    if (!st) *ph = wrap(O_KEY, a, a->kind, a->tbl, h);
    return st;
}
NTSTATUS WINAPI BCryptGenerateSymmetricKey(BCRYPT_ALG_HANDLE ha, BCRYPT_KEY_HANDLE *ph, PUCHAR ko, ULONG cbko, PUCHAR sec, ULONG cbs, ULONG f)
{
    OBJ *a = find(ha); void *h = NULL;
    if (!a) return R("BCryptGenerateSymmetricKey")(ha, ph, ko, cbko, sec, cbs, f);
    if (a->kind != K_CIPHER) return STATUS_NOT_SUPPORTED_;
    NTSTATUS st = ((T_CIPHER *)a->tbl)->GenerateKey(a->h, &h, ko, cbko, sec, cbs, f);
    if (!st) *ph = wrap(O_KEY, a, a->kind, a->tbl, h);
    return st;
}
NTSTATUS WINAPI BCryptExportKey(BCRYPT_KEY_HANDLE hk, BCRYPT_KEY_HANDLE he, LPCWSTR type, PUCHAR out, ULONG cb, ULONG *res, ULONG f)
{
    OBJ *o = find(hk);
    if (!o) return R("BCryptExportKey")(hk, U(he), type, out, cb, res, f);
    switch (KT(o)) {
    case K_SIG: return ((T_SIG *)o->alg->tbl)->ExportKey(o->h, U(he), type, out, cb, res, f);
    case K_ASYM: return ((T_ASYM *)o->alg->tbl)->ExportKey(o->h, U(he), type, out, cb, res, f);
    case K_CIPHER: return ((T_CIPHER *)o->alg->tbl)->ExportKey(o->h, U(he), type, out, cb, res, f);
    }
    return STATUS_NOT_SUPPORTED_;
}
NTSTATUS WINAPI BCryptDestroyKey(BCRYPT_KEY_HANDLE hk)
{
    OBJ *o = find(hk); NTSTATUS st = STATUS_NOT_SUPPORTED_;
    if (!o) return R("BCryptDestroyKey")(hk);
    switch (KT(o)) {
    case K_SIG: st = ((T_SIG *)o->alg->tbl)->DestroyKey(o->h); break;
    case K_ASYM: st = ((T_ASYM *)o->alg->tbl)->DestroyKey(o->h); break;
    case K_CIPHER: st = ((T_CIPHER *)o->alg->tbl)->DestroyKey(o->h); break;
    }
    unwrap_free(o); return st;
}
NTSTATUS WINAPI BCryptSignHash(BCRYPT_KEY_HANDLE hk, void *pad, PUCHAR in, ULONG cbin, PUCHAR out, ULONG cbout, ULONG *res, ULONG f)
{
    OBJ *o = find(hk);
    if (!o) return R("BCryptSignHash")(hk, pad, in, cbin, out, cbout, res, f);
    if (KT(o) == K_SIG) return ((T_SIG *)o->alg->tbl)->SignHash(o->h, pad, in, cbin, out, cbout, res, f);
    if (KT(o) == K_ASYM) return ((T_ASYM *)o->alg->tbl)->SignHash(o->h, pad, in, cbin, out, cbout, res, f);
    return STATUS_NOT_SUPPORTED_;
}
NTSTATUS WINAPI BCryptVerifySignature(BCRYPT_KEY_HANDLE hk, void *pad, PUCHAR h, ULONG cbh, PUCHAR s, ULONG cbs, ULONG f)
{
    OBJ *o = find(hk);
    if (!o) return R("BCryptVerifySignature")(hk, pad, h, cbh, s, cbs, f);
    if (KT(o) == K_SIG) return ((T_SIG *)o->alg->tbl)->VerifySignature(o->h, pad, h, cbh, s, cbs, f);
    if (KT(o) == K_ASYM) return ((T_ASYM *)o->alg->tbl)->VerifySignature(o->h, pad, h, cbh, s, cbs, f);
    return STATUS_NOT_SUPPORTED_;
}
NTSTATUS WINAPI BCryptEncrypt(BCRYPT_KEY_HANDLE hk, PUCHAR in, ULONG cbin, void *pad, PUCHAR iv, ULONG cbiv, PUCHAR out, ULONG cbout, ULONG *res, ULONG f)
{
    OBJ *o = find(hk);
    if (!o) return R("BCryptEncrypt")(hk, in, cbin, pad, iv, cbiv, out, cbout, res, f);
    if (KT(o) == K_CIPHER) return ((T_CIPHER *)o->alg->tbl)->Encrypt(o->h, in, cbin, pad, iv, cbiv, out, cbout, res, f);
    if (KT(o) == K_ASYM) return ((T_ASYM *)o->alg->tbl)->Encrypt(o->h, in, cbin, pad, iv, cbiv, out, cbout, res, f);
    return STATUS_NOT_SUPPORTED_;
}
NTSTATUS WINAPI BCryptDecrypt(BCRYPT_KEY_HANDLE hk, PUCHAR in, ULONG cbin, void *pad, PUCHAR iv, ULONG cbiv, PUCHAR out, ULONG cbout, ULONG *res, ULONG f)
{
    OBJ *o = find(hk);
    if (!o) return R("BCryptDecrypt")(hk, in, cbin, pad, iv, cbiv, out, cbout, res, f);
    if (KT(o) == K_CIPHER) return ((T_CIPHER *)o->alg->tbl)->Decrypt(o->h, in, cbin, pad, iv, cbiv, out, cbout, res, f);
    if (KT(o) == K_ASYM) return ((T_ASYM *)o->alg->tbl)->Decrypt(o->h, in, cbin, pad, iv, cbiv, out, cbout, res, f);
    return STATUS_NOT_SUPPORTED_;
}
/* ---- secret agreement ---- */
NTSTATUS WINAPI BCryptSecretAgreement(BCRYPT_KEY_HANDLE hpriv, BCRYPT_KEY_HANDLE hpub, BCRYPT_SECRET_HANDLE *ph, ULONG f)
{
    OBJ *o = find(hpriv); void *h = NULL;
    if (!o) return R("BCryptSecretAgreement")(hpriv, hpub, ph, f);
    T_SECRET *t = o->alg->tbls[K_SECRET];
    if (!t) return STATUS_NOT_SUPPORTED_;
    NTSTATUS st = t->SecretAgreement(o->h, U(hpub), &h, f);
    if (!st) *ph = wrap(O_SECRET, o->alg, K_SECRET, t, h);
    return st;
}
NTSTATUS WINAPI BCryptDeriveKey(BCRYPT_SECRET_HANDLE hs, LPCWSTR kdf, BCryptBufferDesc *params, PUCHAR out, ULONG cb, ULONG *res, ULONG f)
{
    OBJ *o = find(hs);
    if (!o) return R("BCryptDeriveKey")(hs, kdf, params, out, cb, res, f);
    return ((T_SECRET *)o->tbl)->DeriveKey(o->h, kdf, params, out, cb, res, f);
}
NTSTATUS WINAPI BCryptDestroySecret(BCRYPT_SECRET_HANDLE hs)
{
    OBJ *o = find(hs);
    if (!o) return R("BCryptDestroySecret")(hs);
    NTSTATUS st = ((T_SECRET *)o->tbl)->DestroySecret(o->h); unwrap_free(o); return st;
}
NTSTATUS WINAPI BCryptGenRandom(BCRYPT_ALG_HANDLE ha, PUCHAR out, ULONG cb, ULONG f)
{
    OBJ *a = find(ha);
    if (!a) return R("BCryptGenRandom")(ha, out, cb, f);
    if (a->kind == K_RNG) return ((T_RNG *)a->tbl)->GenRandom(a->h, out, cb, f);
    return R("BCryptGenRandom")(NULL, out, cb, f | BCRYPT_USE_SYSTEM_PREFERRED_RNG);
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p)
{
    if (r == DLL_PROCESS_ATTACH) { InitializeCriticalSection(&cs); DisableThreadLibraryCalls(h); }
    return TRUE;
}
