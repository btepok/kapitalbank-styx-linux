/* crypt3x.dll - crypt32 stand-in for styxext.dll under Wine.
 * Wine's PFXImportCertStore/PFXExportCertStore only know RSA keys in MS CSPs and reject the flags Styx
 * uses, so both are implemented here for the Styx container: PKCS#12 (pbeWithSHA1And3-KeyTripleDES-CBC,
 * SHA1 MAC) holding one O'zDSt private key (PKCS#8) that belongs to "Styx Software Key Storage Provider".
 * Import: key -> NCryptImportKey into the Styx KSP (through ncrypx.dll), cert -> memory store with
 * CERT_KEY_PROV_INFO. Export: rebuilds a PKCS#12 from what was imported. Everything else forwards to crypt32. */
#define CMSG_SIGNER_ENCODE_INFO_HAS_CMS_FIELDS
#define CRYPT_OID_INFO_HAS_EXTRA_FIELDS
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <stdio.h>
#include <stdarg.h>

typedef struct { const BYTE *p; DWORD n; } SL;
typedef LONG (WINAPI *FN)();

static HMODULE real, ncx;
static FARPROC R(const char *n) { if (!real) real = LoadLibraryA("crypt32.dll"); return GetProcAddress(real, n); }
static FN N(const char *n) { if (!ncx) ncx = LoadLibraryA("ncrypx.dll"); return (FN)GetProcAddress(ncx, n); }
static void dbg(const char *f, ...)
{
    char b[512]; va_list a; va_start(a, f); vsnprintf(b, sizeof b, f, a); va_end(a); OutputDebugStringA(b);
}
static void *xalloc(DWORD n) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n ? n : 1); }
static SL dup(SL s) { BYTE *p = xalloc(s.n); memcpy(p, s.p, s.n); return (SL){ p, s.n }; }

/* ---- DER ---- */
static BOOL tlv(SL in, DWORD *off, BYTE *tag, SL *val, SL *whole)
{
    DWORD o = *off, l, h = 2;
    if (o + 2 > in.n) return FALSE;
    l = in.p[o + 1];
    if (l & 0x80) {
        DWORD k = l & 0x7f, i; if (!k || k > 4 || o + 2 + k > in.n) return FALSE;
        for (l = 0, i = 0; i < k; i++) l = (l << 8) | in.p[o + 2 + i];
        h += k;
    }
    if (l > in.n || o + h + l > in.n) return FALSE;
    if (tag) *tag = in.p[o];
    if (val) *val = (SL){ in.p + o + h, l };
    if (whole) *whole = (SL){ in.p + o, h + l };
    *off = o + h + l; return TRUE;
}
/* n-th (0-based) element of a constructed value */
static BOOL nth(SL in, int n, BYTE *tag, SL *val, SL *whole)
{
    DWORD o = 0; int i;
    for (i = 0; i <= n; i++) if (!tlv(in, &o, tag, val, whole)) return FALSE;
    return TRUE;
}
static SL cat(int n, ...)
{
    va_list a; int i; DWORD t = 0; BYTE *p, *q;
    va_start(a, n); for (i = 0; i < n; i++) t += va_arg(a, SL).n; va_end(a);
    q = p = xalloc(t);
    va_start(a, n); for (i = 0; i < n; i++) { SL s = va_arg(a, SL); memcpy(q, s.p, s.n); q += s.n; } va_end(a);
    return (SL){ p, t };
}
static SL enc(BYTE tag, SL v)
{
    BYTE h[6]; DWORD k = 0;
    h[k++] = tag;
    if (v.n < 0x80) h[k++] = (BYTE)v.n;
    else if (v.n < 0x100) { h[k++] = 0x81; h[k++] = (BYTE)v.n; }
    else if (v.n < 0x10000) { h[k++] = 0x82; h[k++] = (BYTE)(v.n >> 8); h[k++] = (BYTE)v.n; }
    else { h[k++] = 0x83; h[k++] = (BYTE)(v.n >> 16); h[k++] = (BYTE)(v.n >> 8); h[k++] = (BYTE)v.n; }
    return cat(2, (SL){ h, k }, v);
}
#define LIT(s) ((SL){ (const BYTE *)(s), sizeof(s) - 1 })
#define OID_DATA      LIT("\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01")
#define OID_ENCDATA   LIT("\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x06")
#define OID_PBE3DES   LIT("\x06\x0a\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01\x03")
#define OID_KEYBAG    LIT("\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01\x01")
#define OID_SHROUDED  LIT("\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01\x02")
#define OID_CERTBAG   LIT("\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01\x03")
#define OID_X509CERT  LIT("\x06\x0a\x2a\x86\x48\x86\xf7\x0d\x01\x09\x16\x01")
#define OID_LOCALKEY  LIT("\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x15")
#define OID_FRIENDLY  LIT("\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x14")
#define OID_CSPNAME   LIT("\x06\x09\x2b\x06\x01\x04\x01\x82\x37\x11\x01")
#define ALG_SHA1      LIT("\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00")
static BOOL eq(SL a, SL b) { return a.n == b.n && !memcmp(a.p, b.p, a.n); }

/* ---- crypto (Wine's own bcrypt) ---- */
static void sha1(SL a, SL b, BYTE out[20], SL hmac)
{
    BCRYPT_ALG_HANDLE alg = 0; BCRYPT_HASH_HANDLE h = 0;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, NULL, hmac.p ? BCRYPT_ALG_HANDLE_HMAC_FLAG : 0);
    BCryptCreateHash(alg, &h, NULL, 0, (PUCHAR)hmac.p, hmac.n, 0);
    if (a.n) BCryptHashData(h, (PUCHAR)a.p, a.n, 0);
    if (b.n) BCryptHashData(h, (PUCHAR)b.p, b.n, 0);
    BCryptFinishHash(h, out, 20, 0); BCryptDestroyHash(h); BCryptCloseAlgorithmProvider(alg, 0);
}
/* PKCS#12 appendix B key derivation, SHA1 */
static void p12kdf(LPCWSTR pw, SL salt, DWORD iter, BYTE id, BYTE *out, DWORD n)
{
    BYTE D[64], I[64 * 8], A[20], B[64]; DWORD pl = pw ? (lstrlenW(pw) + 1) * 2 : 0, sl, ql, i, j, done = 0;
    BYTE *P = xalloc(pl);
    for (i = 0; i < pl / 2; i++) { P[2 * i] = (BYTE)(pw[i] >> 8); P[2 * i + 1] = (BYTE)pw[i]; }
    sl = 64 * ((salt.n + 63) / 64); ql = 64 * ((pl + 63) / 64);
    if (sl + ql > sizeof I) { HeapFree(GetProcessHeap(), 0, P); return; }
    memset(D, id, 64);
    for (i = 0; i < sl; i++) I[i] = salt.p[i % salt.n];
    for (i = 0; i < ql; i++) I[sl + i] = P[i % pl];
    while (done < n) {
        sha1((SL){ D, 64 }, (SL){ I, sl + ql }, A, (SL){ 0, 0 });
        for (i = 1; i < iter; i++) sha1((SL){ A, 20 }, (SL){ 0, 0 }, A, (SL){ 0, 0 });
        for (i = 0; i < 20 && done < n; i++) out[done++] = A[i];
        for (i = 0; i < 64; i++) B[i] = A[i % 20];
        for (j = 0; j < sl + ql; j += 64) {
            unsigned c = 1; int k;
            for (k = 63; k >= 0; k--) { c += I[j + k] + B[k]; I[j + k] = (BYTE)c; c >>= 8; }
        }
    }
    SecureZeroMemory(P, pl); HeapFree(GetProcessHeap(), 0, P);
}
static BOOL des3(BOOL encrypt, LPCWSTR pw, SL salt, DWORD iter, SL in, SL *out)
{
    /* advapi32/rsaenh: Wine's bcrypt 3DES goes through gnutls, where the distro crypto policy can disable it */
    struct { BLOBHEADER h; DWORD cb; BYTE key[24]; } kb = { { PLAINTEXTKEYBLOB, CUR_BLOB_VERSION, 0, CALG_3DES }, 24 };
    HCRYPTPROV prov = 0; HCRYPTKEY k = 0; BYTE iv[8]; DWORD res = in.n, mode = CRYPT_MODE_CBC; BOOL ok;
    BYTE *o = xalloc(in.n + 16);
    memcpy(o, in.p, in.n);
    p12kdf(pw, salt, iter, 1, kb.key, 24); p12kdf(pw, salt, iter, 2, iv, 8);
    ok = CryptAcquireContextW(&prov, NULL, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT) &&
         CryptImportKey(prov, (BYTE *)&kb, sizeof kb, 0, 0, &k) &&
         CryptSetKeyParam(k, KP_MODE, (BYTE *)&mode, 0) && CryptSetKeyParam(k, KP_IV, iv, 0) &&
         (encrypt ? CryptEncrypt(k, 0, TRUE, 0, o, &res, in.n + 16) : CryptDecrypt(k, 0, TRUE, 0, o, &res));
    if (!ok) dbg("crypt3x: 3des %s failed %08lx\n", encrypt ? "enc" : "dec", GetLastError());
    if (k) CryptDestroyKey(k);
    if (prov) CryptReleaseContext(prov, 0);
    SecureZeroMemory(&kb, sizeof kb);
    if (!ok) return FALSE;
    *out = (SL){ o, res }; return TRUE;
}
/* AlgorithmIdentifier{pbe3des,{salt,iter}} + data -> plaintext */
static BOOL pbe_dec(SL alg, SL data, LPCWSTR pw, SL *out)
{
    SL oid, par, salt, it; DWORD iter = 0, i;
    if (!nth(alg, 0, NULL, NULL, &oid) || !eq(oid, OID_PBE3DES)) { dbg("crypt3x: unsupported PBE\n"); return FALSE; }
    if (!nth(alg, 1, NULL, &par, NULL) || !nth(par, 0, NULL, &salt, NULL) || !nth(par, 1, NULL, &it, NULL)) return FALSE;
    for (i = 0; i < it.n; i++) iter = (iter << 8) | it.p[i];
    return des3(FALSE, pw, salt, iter, data, out);
}

/* ---- what was imported (needed again for export) ---- */
typedef struct item {
    struct item *next; SL cert, cert_attrs, key, key_attrs, keyid;
    WCHAR prov[128], cont[128]; DWORD keyspec, provflags;
} ITEM;
static ITEM *items; static CRITICAL_SECTION cs;

static void bmp(SL v, WCHAR *out, DWORD cch)
{
    DWORD i, n = v.n / 2; if (n >= cch) n = cch - 1;
    for (i = 0; i < n; i++) out[i] = (WCHAR)((v.p[2 * i] << 8) | v.p[2 * i + 1]);
    out[n] = 0;
}
static void attrs(SL set, ITEM *it, BOOL iskey)
{
    DWORD o = 0; SL a, oid, vals, v;
    while (tlv(set, &o, NULL, &a, NULL)) {
        if (!nth(a, 0, NULL, NULL, &oid) || !nth(a, 1, NULL, &vals, NULL) || !nth(vals, 0, NULL, &v, NULL)) continue;
        if (eq(oid, OID_LOCALKEY)) { if (iskey || !it->keyid.n) it->keyid = dup(v); }
        else if (iskey && eq(oid, OID_FRIENDLY)) bmp(v, it->cont, 128);
        else if (iskey && eq(oid, OID_CSPNAME)) bmp(v, it->prov, 128);
    }
}
typedef struct { SL cert[8], cert_attrs[8], cert_id[8]; int ncert; ITEM key; BOOL haskey; } PARSED;

static BOOL bags(SL safe, LPCWSTR pw, PARSED *r)
{
    DWORD o = 0; SL bag, oid, val, at, body;
    if (!nth(safe, 0, NULL, &body, NULL)) return FALSE;
    while (tlv(body, &o, NULL, &bag, NULL)) {
        if (!nth(bag, 0, NULL, NULL, &oid) || !nth(bag, 1, NULL, &val, NULL)) continue;
        at = (SL){ 0, 0 }; SL atw = { 0, 0 }; nth(bag, 2, NULL, &at, &atw);
        if (eq(oid, OID_SHROUDED) || eq(oid, OID_KEYBAG)) {
            SL e, alg, data, pk;
            if (eq(oid, OID_KEYBAG)) pk = val;
            else if (!nth(val, 0, NULL, &e, NULL) || !nth(e, 0, NULL, &alg, NULL) || !nth(e, 1, NULL, &data, NULL) ||
                     !pbe_dec(alg, data, pw, &pk)) return FALSE;
            r->key.key = dup(pk); r->key.key_attrs = dup(atw); attrs(at, &r->key, TRUE); r->haskey = TRUE;
        } else if (eq(oid, OID_CERTBAG) && r->ncert < 8) {
            SL cb, t, c0, cert; ITEM tmp = { 0 };
            if (!nth(val, 0, NULL, &cb, NULL) || !nth(cb, 0, NULL, NULL, &t) || !eq(t, OID_X509CERT) ||
                !nth(cb, 1, NULL, &c0, NULL) || !nth(c0, 0, NULL, &cert, NULL)) continue;
            attrs(at, &tmp, FALSE);
            r->cert[r->ncert] = dup(cert); r->cert_attrs[r->ncert] = dup(atw); r->cert_id[r->ncert] = tmp.keyid; r->ncert++;
        }
    }
    return TRUE;
}
static BOOL parse_pfx(SL pfx, LPCWSTR pw, PARSED *r)
{
    SL top, ci, c0, auth, list, e; DWORD o = 0; BYTE tag;
    if (!nth(pfx, 0, &tag, &top, NULL) || tag != 0x30) return FALSE;
    if (!nth(top, 1, NULL, &ci, NULL) || !nth(ci, 1, NULL, &c0, NULL) || !nth(c0, 0, NULL, &auth, NULL)) return FALSE;
    if (!nth(auth, 0, NULL, &list, NULL)) return FALSE;
    while (tlv(list, &o, NULL, &e, NULL)) {
        SL oid, c, inner;
        if (!nth(e, 0, NULL, NULL, &oid) || !nth(e, 1, NULL, &c, NULL)) return FALSE;
        if (eq(oid, OID_DATA)) {
            if (!nth(c, 0, NULL, &inner, NULL) || !bags(inner, pw, r)) return FALSE;
        } else if (eq(oid, OID_ENCDATA)) {
            SL ed, eci, alg, data, plain;
            if (!nth(c, 0, NULL, &ed, NULL) || !nth(ed, 1, NULL, &eci, NULL) || !nth(eci, 1, NULL, &alg, NULL) ||
                !nth(eci, 2, NULL, &data, NULL) || !pbe_dec(alg, data, pw, &plain) || !bags(plain, pw, r)) return FALSE;
        } else return FALSE;
    }
    return r->ncert > 0;
}

static LONG import_key(ITEM *k, DWORD fl)
{
    NCRYPT_PROV_HANDLE hp = 0; NCRYPT_KEY_HANDLE hk = 0; LONG st;
    NCryptBuffer b = { (lstrlenW(k->cont) + 1) * sizeof(WCHAR), 45 /* NCRYPTBUFFER_PKCS_KEY_NAME */, k->cont };
    NCryptBufferDesc d = { 0, 1, &b };
    DWORD kf = ((fl & CRYPT_MACHINE_KEYSET) ? NCRYPT_MACHINE_KEY_FLAG : 0) | NCRYPT_OVERWRITE_KEY_FLAG | NCRYPT_SILENT_FLAG;
    st = N("NCryptOpenStorageProvider")(&hp, k->prov, 0);
    if (st) { dbg("crypt3x: open provider %ls -> %08lx\n", k->prov, st); return st; }
    st = N("NCryptImportKey")(hp, (ULONG_PTR)0, L"PKCS8_PRIVATEKEY", &d, &hk, k->key.p, k->key.n, kf | NCRYPT_DO_NOT_FINALIZE_FLAG);
    dbg("crypt3x: import key %ls (no-finalize) -> %08lx\n", k->cont, st);
    if (!st) {
        /* No "Export Policy" property even for CRYPT_EXPORTABLE: the export below does not need the KSP
         * (it re-uses the imported PKCS#8), and Styx imports the same container twice (exportable, then
         * not) - under Wine the KSP rewrites its key file without truncating it, so a shorter second
         * file keeps a stale tail and NCryptOpenKey then fails with NTE_BAD_KEY. Same properties = same size. */
        st = N("NCryptFinalizeKey")(hk, NCRYPT_SILENT_FLAG);
        dbg("crypt3x: finalize -> %08lx\n", st);
    } else {
        st = N("NCryptImportKey")(hp, (ULONG_PTR)0, L"PKCS8_PRIVATEKEY", &d, &hk, k->key.p, k->key.n, kf);
        dbg("crypt3x: import key %ls -> %08lx\n", k->cont, st);
    }
    if (hk) N("NCryptFreeObject")(hk);
    N("NCryptFreeObject")(hp);
    return st;
}

HCERTSTORE WINAPI PFXImportCertStore(CRYPT_DATA_BLOB *pfx, LPCWSTR pw, DWORD fl)
{
    PARSED r; HCERTSTORE s; int i; LONG st = 0;
    memset(&r, 0, sizeof r);
    if (!pfx || !parse_pfx((SL){ pfx->pbData, pfx->cbData }, pw, &r)) {
        dbg("crypt3x: PFX not parsed here, passing to crypt32 (fl=%lx)\n", fl);
        return ((HCERTSTORE (WINAPI *)(CRYPT_DATA_BLOB *, LPCWSTR, DWORD))R("PFXImportCertStore"))(pfx, pw, fl);
    }
    if (r.haskey) {
        if (!r.key.prov[0] || !r.key.cont[0]) { dbg("crypt3x: key bag without provider/container name\n"); SetLastError(NTE_BAD_KEYSET); return NULL; }
        if (r.key.keyid.n == 4) memcpy(&r.key.keyspec, r.key.keyid.p, 4);
        r.key.provflags = fl & CRYPT_MACHINE_KEYSET;
        if ((st = import_key(&r.key, fl))) { SetLastError(st); return NULL; }
    }
    s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    if (!s) return NULL;
    for (i = 0; i < r.ncert; i++) {
        PCCERT_CONTEXT c = NULL;
        BOOL own = r.haskey && (r.ncert == 1 || eq(r.cert_id[i], r.key.keyid));
        if (!CertAddEncodedCertificateToStore(s, X509_ASN_ENCODING, r.cert[i].p, r.cert[i].n, CERT_STORE_ADD_ALWAYS, &c)) {
            dbg("crypt3x: add cert failed %lu\n", GetLastError()); continue;
        }
        if (own) {
            CRYPT_KEY_PROV_INFO pi = { r.key.cont, r.key.prov, 0, r.key.provflags, 0, NULL, r.key.keyspec };
            ITEM *it = xalloc(sizeof *it), **pp;
            if (!CertSetCertificateContextProperty(c, CERT_KEY_PROV_INFO_PROP_ID, 0, &pi)) dbg("crypt3x: set key prov info failed %lu\n", GetLastError());
            *it = r.key; it->cert = r.cert[i]; it->cert_attrs = r.cert_attrs[i];
            EnterCriticalSection(&cs);
            for (pp = &items; *pp; pp = &(*pp)->next) if (eq((*pp)->cert, it->cert)) { *pp = (*pp)->next; break; }
            it->next = items; items = it;
            LeaveCriticalSection(&cs);
        }
        CertFreeCertificateContext(c);
    }
    dbg("crypt3x: PFXImportCertStore fl=%lx certs=%d key=%d -> %p\n", fl, r.ncert, r.haskey, s);
    SetLastError(0);
    return s;
}

static SL rnd(DWORD n) { BYTE *p = xalloc(n); BCryptGenRandom(NULL, p, n, BCRYPT_USE_SYSTEM_PREFERRED_RNG); return (SL){ p, n }; }
static SL certbag(SL cert, SL attrs_tlv)
{
    SL cb = enc(0x30, cat(2, OID_X509CERT, enc(0xa0, enc(0x04, cert))));
    return enc(0x30, cat(3, OID_CERTBAG, enc(0xa0, cb), attrs_tlv));
}
static SL build_pfx(HCERTSTORE s, LPCWSTR pw, DWORD fl)
{
    static const BYTE it2000[] = { 0x02, 0x02, 0x07, 0xd0 };
    SL IT = { it2000, sizeof it2000 }, all = { (const BYTE *)"", 0 }, safe, auth, mac, msalt; PCCERT_CONTEXT c = NULL;
    BYTE mk[20], md[20];
    while ((c = CertEnumCertificatesInStore(s, c))) {
        SL der = { c->pbCertEncoded, c->cbCertEncoded }, none = { (const BYTE *)"", 0 }; ITEM *it;
        EnterCriticalSection(&cs);
        for (it = items; it; it = it->next) if (eq(it->cert, der)) break;
        LeaveCriticalSection(&cs);
        if (it && (fl & EXPORT_PRIVATE_KEYS)) {
            SL salt = rnd(8), ekey;
            if (!des3(TRUE, pw, salt, 2000, it->key, &ekey)) return (SL){ 0, 0 };
            SL epki = enc(0x30, cat(2, enc(0x30, cat(2, OID_PBE3DES, enc(0x30, cat(2, enc(0x04, salt), IT)))), enc(0x04, ekey)));
            all = cat(2, all, enc(0x30, cat(3, OID_SHROUDED, enc(0xa0, epki), it->key_attrs)));
        }
        all = cat(2, all, certbag(der, it ? it->cert_attrs : none));
    }
    safe = enc(0x30, all);
    auth = enc(0x30, enc(0x30, cat(2, OID_DATA, enc(0xa0, enc(0x04, safe)))));
    msalt = rnd(20);
    p12kdf(pw, msalt, 2000, 3, mk, 20);
    sha1(auth, (SL){ 0, 0 }, md, (SL){ mk, 20 });
    mac = enc(0x30, cat(3, enc(0x30, cat(2, ALG_SHA1, enc(0x04, (SL){ md, 20 }))), enc(0x04, msalt), IT));
    return enc(0x30, cat(3, LIT("\x02\x01\x03"), enc(0x30, cat(2, OID_DATA, enc(0xa0, enc(0x04, auth)))), mac));
}
/* salts are random, so the size query and the real call must return the same length: lengths do not
 * depend on the random bytes, only the contents do */
BOOL WINAPI PFXExportCertStoreEx(HCERTSTORE s, CRYPT_DATA_BLOB *pfx, LPCWSTR pw, void *rsv, DWORD fl)
{
    SL out;
    if (!s || !pfx) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    out = build_pfx(s, pw, fl);
    if (!out.p) { SetLastError(NTE_FAIL); return FALSE; }
    if (!pfx->pbData) { pfx->cbData = out.n; dbg("crypt3x: PFXExportCertStore size=%lu\n", out.n); return TRUE; }
    if (pfx->cbData < out.n) { pfx->cbData = out.n; SetLastError(ERROR_MORE_DATA); return FALSE; }
    memcpy(pfx->pbData, out.p, out.n); pfx->cbData = out.n;
    dbg("crypt3x: PFXExportCertStore fl=%lx -> %lu bytes\n", fl, out.n);
    return TRUE;
}
BOOL WINAPI PFXExportCertStore(HCERTSTORE s, CRYPT_DATA_BLOB *pfx, LPCWSTR pw, DWORD fl)
{
    return PFXExportCertStoreEx(s, pfx, pw, NULL, fl);
}

/* ---- CryptDecodeObjectEx: Wine has no PKCS_PRIVATE_KEY_INFO decoder; StyxCpN needs it to import PKCS#8 ---- */
static void oidstr(SL o, char *out, DWORD cch)
{
    DWORD i, k = 0; unsigned long long v = 0; BOOL first = TRUE;
    out[0] = 0;
    for (i = 0; i < o.n; i++) {
        v = (v << 7) | (o.p[i] & 0x7f);
        if (o.p[i] & 0x80) continue;
        if (first) { unsigned a = v < 40 ? 0 : v < 80 ? 1 : 2; k += snprintf(out + k, cch - k, "%u.%llu", a, v - 40 * a); first = FALSE; }
        else k += snprintf(out + k, cch - k, ".%llu", v);
        v = 0; if (k + 24 > cch) break;
    }
}
static BOOL dec_pki(const BYTE *in, DWORD cb, DWORD fl, PCRYPT_DECODE_PARA para, void *out, DWORD *pcb)
{
    SL top, ver, alg, oid, par = { 0, 0 }, key; char oids[128]; DWORD need, ol; BYTE *b; CRYPT_PRIVATE_KEY_INFO *pi;
    if (!nth((SL){ in, cb }, 0, NULL, &top, NULL) || !nth(top, 0, NULL, &ver, NULL) || !nth(top, 1, NULL, &alg, NULL) ||
        !nth(top, 2, NULL, &key, NULL) || !nth(alg, 0, NULL, &oid, NULL)) { SetLastError(CRYPT_E_ASN1_BADTAG); return FALSE; }
    nth(alg, 1, NULL, NULL, &par);
    oidstr(oid, oids, sizeof oids); ol = lstrlenA(oids) + 1;
    need = sizeof *pi + ((ol + 7) & ~7) + ((par.n + 7) & ~7) + key.n;
    if (fl & CRYPT_DECODE_ALLOC_FLAG) {
        b = (para && para->pfnAlloc) ? para->pfnAlloc(need) : LocalAlloc(LPTR, need);
        if (!b) { SetLastError(ERROR_OUTOFMEMORY); return FALSE; }
        *(void **)out = b;
    } else {
        if (!out) { *pcb = need; return TRUE; }
        if (*pcb < need) { *pcb = need; SetLastError(ERROR_MORE_DATA); return FALSE; }
        b = out;
    }
    memset(b, 0, need); pi = (void *)b; b += sizeof *pi;
    pi->Version = ver.n ? ver.p[ver.n - 1] : 0;
    pi->Algorithm.pszObjId = (char *)b; memcpy(b, oids, ol); b += (ol + 7) & ~7;
    pi->Algorithm.Parameters.cbData = par.n; pi->Algorithm.Parameters.pbData = par.n ? b : NULL; memcpy(b, par.p, par.n); b += (par.n + 7) & ~7;
    pi->PrivateKey.cbData = key.n; pi->PrivateKey.pbData = b; memcpy(b, key.p, key.n);
    *pcb = need; return TRUE;
}
BOOL WINAPI CryptDecodeObjectEx(DWORD et, LPCSTR type, const BYTE *in, DWORD cb, DWORD fl, PCRYPT_DECODE_PARA para, void *out, DWORD *pcb)
{
    BOOL r = ((BOOL (WINAPI *)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, PCRYPT_DECODE_PARA, void *, DWORD *))R("CryptDecodeObjectEx"))(et, type, in, cb, fl, para, out, pcb);
    if (!r && type == PKCS_PRIVATE_KEY_INFO) r = dec_pki(in, cb, fl, para, out, pcb);
    if (!r) { DWORD e = GetLastError(); if (IS_INTRESOURCE(type)) dbg("crypt3x: CryptDecodeObjectEx type=%u cb=%lu failed %08lx\n", (unsigned)(ULONG_PTR)type, cb, e); else dbg("crypt3x: CryptDecodeObjectEx type=%s cb=%lu failed %08lx\n", type, cb, e); SetLastError(e); }
    return r;
}
BOOL WINAPI CryptEncodeObjectEx(DWORD et, LPCSTR type, const void *in, DWORD fl, PCRYPT_ENCODE_PARA para, void *out, DWORD *pcb)
{
    BOOL r = ((BOOL (WINAPI *)(DWORD, LPCSTR, const void *, DWORD, PCRYPT_ENCODE_PARA, void *, DWORD *))R("CryptEncodeObjectEx"))(et, type, in, fl, para, out, pcb);
    if (!r) { DWORD e = GetLastError(); if (IS_INTRESOURCE(type)) dbg("crypt3x: CryptEncodeObjectEx type=%u failed %08lx\n", (unsigned)(ULONG_PTR)type, e); else dbg("crypt3x: CryptEncodeObjectEx type=%s failed %08lx\n", type, e); SetLastError(e); }
    return r;
}

/* ---- CMS SignedData with a key in the Styx KSP ----
 * Wine's CryptMsg signs through CryptoAPI providers only. StyxCrypto.dll (SignedCms) passes an NCrypt key
 * of the Styx KSP plus an O'zDSt hash OID, so signed messages for such keys are built here:
 * hash via "Styx Crypto Provider" (bcrypx), signature = raw NCryptSignHash output (what StyxExt's
 * CryptDllSignAndEncodeHash returns), signatureAlgorithm = certificate key OID without parameters
 * (CRYPT_OID_NO_NULL_ALGORITHM_PARA_FLAG in Styx's OID registration). */
#define MSG_MAGIC 0x4D585453
typedef struct msg {
    DWORD magic; LONG ref; struct msg *next; DWORD flags; BOOL final;
    SL hash_oid, sig_oid, issuer, serial, certs, inner_oid; WCHAR hash_alg[64];
    ULONG_PTR key; SL *attrs; DWORD nattrs; SL uattrs; BYTE *data; DWORD ndata; SL out, bare;
} MSG_;
static MSG_ *msgs;
static HMODULE bcx;
static FN B(const char *n) { if (!bcx) bcx = LoadLibraryA("bcrypx.dll"); return (FN)GetProcAddress(bcx, n); }
static MSG_ *findmsg(HCRYPTMSG h)
{
    MSG_ *m; EnterCriticalSection(&cs); for (m = msgs; m; m = m->next) if (m == h) break; LeaveCriticalSection(&cs);
    return (m && m->magic == MSG_MAGIC) ? m : NULL;
}
static SL oidder(const char *s)
{
    BYTE b[64]; DWORD n = 0, k = 0; unsigned long long v[32];
    while (*s && k < 32) { v[k++] = strtoull(s, (char **)&s, 10); if (*s == '.') s++; }
    if (k < 2) return (SL){ 0, 0 };
    v[1] += v[0] * 40;
    for (DWORD i = 1; i < k; i++) {
        BYTE t[10]; int j = 0; unsigned long long x = v[i];
        do { t[j++] = x & 0x7f; x >>= 7; } while (x);
        while (j-- && n < sizeof b) b[n++] = t[j] | (j ? 0x80 : 0);
    }
    return enc(0x06, (SL){ b, n });
}
static int dercmp(const void *a, const void *b)
{
    const SL *x = a, *y = b; DWORD n = x->n < y->n ? x->n : y->n; int c = memcmp(x->p, y->p, n);
    return c ? c : (x->n > y->n) - (x->n < y->n);
}
static SL setof(SL *e, DWORD n, BYTE tag)
{
    SL all = { (const BYTE *)"", 0 };
    qsort(e, n, sizeof *e, dercmp);
    for (DWORD i = 0; i < n; i++) all = cat(2, all, e[i]);
    return enc(tag, all);
}
static SL attr(const CRYPT_ATTRIBUTE *a)
{
    SL *v = xalloc(sizeof(SL) * (a->cValue + 1));
    for (DWORD i = 0; i < a->cValue; i++) v[i] = (SL){ a->rgValue[i].pbData, a->rgValue[i].cbData };
    return enc(0x30, cat(2, oidder(a->pszObjId), setof(v, a->cValue, 0x31)));
}
static BOOL styx_hash(LPCWSTR alg, SL in, BYTE *out, DWORD *cb)
{
    void *h = NULL, *hh = NULL; ULONG len = 0, res = 0; LONG st;
    st = B("BCryptOpenAlgorithmProvider")(&h, alg, L"Styx Crypto Provider", 0);
    if (!st) st = B("BCryptGetProperty")(h, L"HashDigestLength", &len, sizeof len, &res, 0);
    if (!st && len > *cb) st = (LONG)0xC0000023;
    if (!st) st = B("BCryptCreateHash")(h, &hh, NULL, 0, NULL, 0, 0);
    if (!st && in.n) st = B("BCryptHashData")(hh, in.p, in.n, 0);
    if (!st) st = B("BCryptFinishHash")(hh, out, len, 0);
    if (hh) B("BCryptDestroyHash")(hh);
    if (h) B("BCryptCloseAlgorithmProvider")(h, 0);
    if (st) { dbg("crypt3x: hash %ls failed %08lx\n", alg, st); SetLastError(st); return FALSE; }
    *cb = len; return TRUE;
}
static BOOL msg_build(MSG_ *m)
{
    static const BYTE o_ct[] = { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03 };
    static const BYTE o_md[] = { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04 };
    static const BYTE o_sd[] = { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02 };
    SL NUL = LIT("\x05\x00"), V1 = LIT("\x02\x01\x01"), none = { (const BYTE *)"", 0 };
    BYTE h1[64], h2[64], sig[256]; DWORD c1 = sizeof h1, c2 = sizeof h2, cs_ = 0; LONG st;
    SL content = { m->data, m->ndata }, sattrs = none, tosign, halg, salg, si, sd, eci;
    if (m->out.p) return TRUE;
    if (!styx_hash(m->hash_alg, content, h1, &c1)) return FALSE;
    tosign = (SL){ h1, c1 };
    if (m->nattrs) {
        SL *a = xalloc(sizeof(SL) * (m->nattrs + 2)); DWORD n = 0;
        a[n++] = enc(0x30, cat(2, (SL){ o_ct, sizeof o_ct }, enc(0x31, m->inner_oid)));
        a[n++] = enc(0x30, cat(2, (SL){ o_md, sizeof o_md }, enc(0x31, enc(0x04, (SL){ h1, c1 }))));
        for (DWORD i = 0; i < m->nattrs; i++) a[n++] = m->attrs[i];
        SL set = setof(a, n, 0x31);                        /* hashed as SET OF, emitted as [0] IMPLICIT */
        if (!styx_hash(m->hash_alg, set, h2, &c2)) return FALSE;
        tosign = (SL){ h2, c2 };
        BYTE *im = xalloc(set.n); memcpy(im, set.p, set.n); im[0] = 0xa0; sattrs = (SL){ im, set.n };
    }
    st = N("NCryptSignHash")(m->key, NULL, tosign.p, tosign.n, sig, (DWORD)sizeof sig, &cs_, 0);
    dbg("crypt3x: CMS sign (%ls, hash %lu bytes) -> %08lx, sig %lu bytes\n", m->hash_alg, tosign.n, st, cs_);
    if (st) { SetLastError(st); return FALSE; }
    halg = enc(0x30, cat(2, m->hash_oid, NUL));
    salg = enc(0x30, m->sig_oid);
    si = enc(0x30, cat(7, V1, enc(0x30, cat(2, m->issuer, m->serial)), halg, sattrs, salg, enc(0x04, (SL){ sig, cs_ }), m->uattrs));
    eci = enc(0x30, (m->flags & CMSG_DETACHED_FLAG) ? m->inner_oid : cat(2, m->inner_oid, enc(0xa0, enc(0x04, content))));
    sd = enc(0x30, cat(5, V1, enc(0x31, halg), eci, m->certs.n ? enc(0xa0, m->certs) : none, enc(0x31, si)));
    m->bare = sd;
    m->out = enc(0x30, cat(2, (SL){ o_sd, sizeof o_sd }, enc(0xa0, sd)));
    return TRUE;
}
/* ---- decode side ----
 * After signing, StyxCrypto re-opens the message with CryptMsgOpenToDecode. Wine's decoder wants a
 * CryptoAPI hash for the digest OID and fails on O'zDSt/GOST ones, so decode handles are proxied:
 * when Wine cannot take a SignedData message it is kept raw and only the parameters that do not need
 * crypto are answered (type, encoded message, content). */
#define DEC_MAGIC 0x44585453
typedef struct dec { DWORD magic; LONG ref; struct dec *next; HCRYPTMSG real; BOOL raw; SL msg, content; } DEC_;
static DEC_ *decs;
static DEC_ *finddec(HCRYPTMSG h)
{
    DEC_ *d; EnterCriticalSection(&cs); for (d = decs; d; d = d->next) if (d == h) break; LeaveCriticalSection(&cs);
    return (d && d->magic == DEC_MAGIC) ? d : NULL;
}
static HCRYPTMSG realmsg(HCRYPTMSG h) { DEC_ *d = finddec(h); return d ? d->real : h; }
static BOOL is_signed(SL msg, SL *content)
{
    static const BYTE o_sd[] = { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02 };
    SL top, oid, c0, sd, eci, e0, oct; BYTE tag;
    if (!nth(msg, 0, &tag, &top, NULL) || tag != 0x30 || !nth(top, 0, NULL, NULL, &oid) || !eq(oid, (SL){ o_sd, sizeof o_sd })) return FALSE;
    *content = (SL){ (const BYTE *)"", 0 };
    if (nth(top, 1, NULL, &c0, NULL) && nth(c0, 0, NULL, &sd, NULL) && nth(sd, 2, NULL, &eci, NULL) &&
        nth(eci, 1, &tag, &e0, NULL) && tag == 0xa0 && nth(e0, 0, NULL, &oct, NULL)) *content = oct;
    return TRUE;
}
HCRYPTMSG WINAPI CryptMsgOpenToDecode(DWORD et, DWORD fl, DWORD type, HCRYPTPROV_LEGACY prov, PCERT_INFO ri, PCMSG_STREAM_INFO si)
{
    HCRYPTMSG r = ((HCRYPTMSG (WINAPI *)(DWORD, DWORD, DWORD, HCRYPTPROV_LEGACY, PCERT_INFO, PCMSG_STREAM_INFO))R("CryptMsgOpenToDecode"))(et, fl, type, prov, ri, si);
    DEC_ *d;
    if (!r || si) return r;
    d = xalloc(sizeof *d); d->magic = DEC_MAGIC; d->ref = 1; d->real = r;
    EnterCriticalSection(&cs); d->next = decs; decs = d; LeaveCriticalSection(&cs);
    return d;
}
BOOL WINAPI CryptMsgGetAndVerifySigner(HCRYPTMSG h, DWORD n, HCERTSTORE *st, DWORD fl, PCCERT_CONTEXT *signer, DWORD *idx)
{
    return ((BOOL (WINAPI *)(HCRYPTMSG, DWORD, HCERTSTORE *, DWORD, PCCERT_CONTEXT *, DWORD *))R("CryptMsgGetAndVerifySigner"))(realmsg(h), n, st, fl, signer, idx);
}
BOOL WINAPI CryptMsgCountersign(HCRYPTMSG h, DWORD idx, DWORD n, PCMSG_SIGNER_ENCODE_INFO cs_)
{
    return ((BOOL (WINAPI *)(HCRYPTMSG, DWORD, DWORD, PCMSG_SIGNER_ENCODE_INFO))R("CryptMsgCountersign"))(realmsg(h), idx, n, cs_);
}
HCRYPTMSG WINAPI CryptMsgOpenToEncode(DWORD et, DWORD fl, DWORD type, const void *info, LPSTR inner, PCMSG_STREAM_INFO si)
{
    const CMSG_SIGNED_ENCODE_INFO *s = info; const CMSG_SIGNER_ENCODE_INFO *g; MSG_ *m; PCCRYPT_OID_INFO oi;
    BOOL (WINAPI *iskey)(ULONG_PTR) = (void *)N("NCryptIsKeyHandle");
    if (type != CMSG_SIGNED || !s || s->cSigners != 1 || si || !(g = s->rgSigners) || !g->pCertInfo || g->dwKeySpec ||
        !g->hCryptProv || !g->HashAlgorithm.pszObjId || !iskey || !iskey(g->hCryptProv))
        return ((HCRYPTMSG (WINAPI *)(DWORD, DWORD, DWORD, const void *, LPSTR, PCMSG_STREAM_INFO))R("CryptMsgOpenToEncode"))(et, fl, type, info, inner, si);
    m = xalloc(sizeof *m); m->magic = MSG_MAGIC; m->ref = 1; m->flags = fl; m->key = g->hCryptProv;
    m->hash_oid = oidder(g->HashAlgorithm.pszObjId);
    oi = CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, g->HashAlgorithm.pszObjId, CRYPT_HASH_ALG_OID_GROUP_ID);
    if (oi && oi->cbSize >= offsetof(CRYPT_OID_INFO, pwszCNGAlgid) + sizeof(LPCWSTR) && oi->pwszCNGAlgid && oi->pwszCNGAlgid[0]) lstrcpynW(m->hash_alg, oi->pwszCNGAlgid, 64);
    else if (!strcmp(g->HashAlgorithm.pszObjId, "1.2.860.1.7.9")) lstrcpyW(m->hash_alg, L"UZDST_1106-A2");
    else if (!strcmp(g->HashAlgorithm.pszObjId, "1.2.643.2.2.9")) lstrcpyW(m->hash_alg, L"GOST_R_34.11-94");
    else { dbg("crypt3x: no CNG hash for %s\n", g->HashAlgorithm.pszObjId); SetLastError(NTE_BAD_ALGID); return NULL; }
    {
        const char *so = (g->cbSize >= offsetof(CMSG_SIGNER_ENCODE_INFO, pvHashEncryptionAuxInfo) && g->HashEncryptionAlgorithm.pszObjId)
            ? g->HashEncryptionAlgorithm.pszObjId : g->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId;
        m->sig_oid = oidder(so);
        dbg("crypt3x: CMS encode: hash %s (%ls), sig alg %s, attrs %lu, certs %lu, flags %lx\n", g->HashAlgorithm.pszObjId, m->hash_alg, so, g->cAuthAttr, s->cCertEncoded, fl);
    }
    m->issuer = dup((SL){ g->pCertInfo->Issuer.pbData, g->pCertInfo->Issuer.cbData });
    {   /* CRYPT_INTEGER_BLOB is little-endian */
        DWORD n = g->pCertInfo->SerialNumber.cbData, i; BYTE *b = xalloc(n + 1), *q = b;
        while (n > 1 && !g->pCertInfo->SerialNumber.pbData[n - 1]) n--;
        if (n && (g->pCertInfo->SerialNumber.pbData[n - 1] & 0x80)) *q++ = 0;
        for (i = 0; i < n; i++) *q++ = g->pCertInfo->SerialNumber.pbData[n - 1 - i];
        m->serial = enc(0x02, (SL){ b, (DWORD)(q - b) });
    }
    m->inner_oid = oidder(inner ? inner : szOID_RSA_data);
    m->certs = (SL){ (const BYTE *)"", 0 };
    for (DWORD i = 0; i < s->cCertEncoded; i++) m->certs = cat(2, m->certs, (SL){ s->rgCertEncoded[i].pbData, s->rgCertEncoded[i].cbData });
    m->nattrs = g->cAuthAttr; m->attrs = xalloc(sizeof(SL) * (m->nattrs + 1));
    for (DWORD i = 0; i < g->cAuthAttr; i++) m->attrs[i] = attr(&g->rgAuthAttr[i]);
    m->uattrs = (SL){ (const BYTE *)"", 0 };
    if (g->cUnauthAttr) {
        SL *u = xalloc(sizeof(SL) * g->cUnauthAttr);
        for (DWORD i = 0; i < g->cUnauthAttr; i++) u[i] = attr(&g->rgUnauthAttr[i]);
        m->uattrs = setof(u, g->cUnauthAttr, 0xa1);
    }
    EnterCriticalSection(&cs); m->next = msgs; msgs = m; LeaveCriticalSection(&cs);
    return m;
}
BOOL WINAPI CryptMsgUpdate(HCRYPTMSG h, const BYTE *d, DWORD cb, BOOL final)
{
    MSG_ *m = findmsg(h); DEC_ *x = finddec(h);
    if (x) {
        SL content; BOOL r; DWORD e;
        if (x->raw) return TRUE;                                   /* detached content after a raw message */
        r = ((BOOL (WINAPI *)(HCRYPTMSG, const BYTE *, DWORD, BOOL))R("CryptMsgUpdate"))(x->real, d, cb, final);
        if (r || !final) return r;
        e = GetLastError();
        if (!is_signed((SL){ d, cb }, &content)) { SetLastError(e); return FALSE; }
        dbg("crypt3x: Wine cannot decode this SignedData (%08lx), keeping it raw\n", e);
        x->raw = TRUE; x->msg = dup((SL){ d, cb }); is_signed(x->msg, &x->content);
        return TRUE;
    }
    if (!m) return ((BOOL (WINAPI *)(HCRYPTMSG, const BYTE *, DWORD, BOOL))R("CryptMsgUpdate"))(h, d, cb, final);
    if (m->final) { SetLastError(CRYPT_E_MSG_ERROR); return FALSE; }
    if (cb) { BYTE *n = xalloc(m->ndata + cb); if (m->ndata) memcpy(n, m->data, m->ndata); memcpy(n + m->ndata, d, cb); m->data = n; m->ndata += cb; }
    if (final) { m->final = TRUE; return msg_build(m); }
    return TRUE;
}
BOOL WINAPI CryptMsgGetParam(HCRYPTMSG h, DWORD type, DWORD idx, void *out, DWORD *pcb)
{
    MSG_ *m = findmsg(h); SL r; DEC_ *x = finddec(h);
    if (x && x->raw) {
        static const DWORD t_signed = CMSG_SIGNED, one = 1;
        if (type == CMSG_TYPE_PARAM) r = (SL){ (const BYTE *)&t_signed, 4 };
        else if (type == CMSG_SIGNER_COUNT_PARAM) r = (SL){ (const BYTE *)&one, 4 };
        else if (type == CMSG_ENCODED_MESSAGE) r = x->msg;
        else if (type == CMSG_CONTENT_PARAM) r = x->content;
        else { dbg("crypt3x: CryptMsgGetParam type %lu not available for a raw SignedData\n", type); SetLastError(CRYPT_E_INVALID_MSG_TYPE); return FALSE; }
        if (!out) { *pcb = r.n; return TRUE; }
        if (*pcb < r.n) { *pcb = r.n; SetLastError(ERROR_MORE_DATA); return FALSE; }
        memcpy(out, r.p, r.n); *pcb = r.n; return TRUE;
    }
    if (x) h = x->real;
    if (!m) return ((BOOL (WINAPI *)(HCRYPTMSG, DWORD, DWORD, void *, DWORD *))R("CryptMsgGetParam"))(h, type, idx, out, pcb);
    if (!m->final) { m->final = TRUE; if (!msg_build(m)) return FALSE; }   /* empty content, no update call */
    if (!m->out.p) { SetLastError(CRYPT_E_MSG_ERROR); return FALSE; }
    if (type == CMSG_CONTENT_PARAM || type == CMSG_ENCODED_MESSAGE) r = m->out;
    else if (type == CMSG_BARE_CONTENT_PARAM) r = m->bare;
    else { dbg("crypt3x: CryptMsgGetParam type %lu not supported for Styx CMS\n", type); SetLastError(CRYPT_E_INVALID_MSG_TYPE); return FALSE; }
    if (!out) { *pcb = r.n; return TRUE; }
    if (*pcb < r.n) { *pcb = r.n; SetLastError(ERROR_MORE_DATA); return FALSE; }
    memcpy(out, r.p, r.n); *pcb = r.n; return TRUE;
}
BOOL WINAPI CryptMsgControl(HCRYPTMSG h, DWORD fl, DWORD ctrl, const void *para)
{
    DEC_ *x = finddec(h);
    if (findmsg(h) || (x && x->raw)) { dbg("crypt3x: CryptMsgControl %lu not supported for Styx CMS\n", ctrl); SetLastError(CRYPT_E_CONTROL_TYPE); return FALSE; }
    if (x) h = x->real;
    return ((BOOL (WINAPI *)(HCRYPTMSG, DWORD, DWORD, const void *))R("CryptMsgControl"))(h, fl, ctrl, para);
}
HCRYPTMSG WINAPI CryptMsgDuplicate(HCRYPTMSG h)
{
    MSG_ *m = findmsg(h); DEC_ *x = finddec(h);
    if (x) { InterlockedIncrement(&x->ref); return h; }
    if (!m) return ((HCRYPTMSG (WINAPI *)(HCRYPTMSG))R("CryptMsgDuplicate"))(h);
    InterlockedIncrement(&m->ref); return h;
}
BOOL WINAPI CryptMsgClose(HCRYPTMSG h)
{
    MSG_ *m = findmsg(h), **pp; DEC_ *x = finddec(h), **px;
    if (x) {
        BOOL r;
        if (InterlockedDecrement(&x->ref)) return TRUE;
        EnterCriticalSection(&cs); for (px = &decs; *px; px = &(*px)->next) if (*px == x) { *px = x->next; break; } LeaveCriticalSection(&cs);
        r = ((BOOL (WINAPI *)(HCRYPTMSG))R("CryptMsgClose"))(x->real);
        x->magic = 0; HeapFree(GetProcessHeap(), 0, x); return r;
    }
    if (!m) return ((BOOL (WINAPI *)(HCRYPTMSG))R("CryptMsgClose"))(h);
    if (InterlockedDecrement(&m->ref)) return TRUE;
    EnterCriticalSection(&cs); for (pp = &msgs; *pp; pp = &(*pp)->next) if (*pp == m) { *pp = m->next; break; } LeaveCriticalSection(&cs);
    m->magic = 0; return TRUE;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p)
{
    if (r == DLL_PROCESS_ATTACH) { InitializeCriticalSection(&cs); DisableThreadLibraryCalls(h); }
    return TRUE;
}
