"""Sign with certificates the operating system already knows about.

This is how Adobe Acrobat itself reads most tokens: on Windows, the token's
driver (minidriver/CSP) registers the certificate in the user's "Personal"
certificate store; on macOS, tokens with a CryptoTokenKit driver show up in the
keychain. Using the OS store means any token whose driver is installed works,
even if we don't know its PKCS#11 library. The token's own PIN window appears
when signing, exactly as it does with Adobe.
"""
import ctypes
import hashlib
import os
import sys
from ctypes import POINTER, byref, c_size_t, c_ubyte, c_ulong, c_void_p, c_wchar_p, sizeof

from asn1crypto import algos, keys, x509

AVAILABLE = sys.platform.startswith("win") or sys.platform == "darwin"


class StoreError(Exception):
    pass


def _digest(data, alg):
    return hashlib.new(alg, data).digest()


def _ec_raw_to_der(raw):
    half = len(raw) // 2
    return algos.DSASignature({"r": int.from_bytes(raw[:half], "big"),
                               "s": int.from_bytes(raw[half:], "big")}).dump()


# --------------------------------------------------------------------------- Windows
if sys.platform.startswith("win"):
    from ctypes import wintypes

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    ncrypt = ctypes.WinDLL("ncrypt", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    class CERT_CONTEXT(ctypes.Structure):
        _fields_ = [("dwCertEncodingType", wintypes.DWORD), ("pbCertEncoded", POINTER(c_ubyte)),
                    ("cbCertEncoded", wintypes.DWORD), ("pCertInfo", c_void_p), ("hCertStore", c_void_p)]

    PCCERT_CONTEXT = POINTER(CERT_CONTEXT)

    class BCRYPT_PKCS1_PADDING_INFO(ctypes.Structure):
        _fields_ = [("pszAlgId", c_wchar_p)]

    crypt32.CertOpenStore.restype = c_void_p
    crypt32.CertOpenStore.argtypes = [c_void_p, wintypes.DWORD, c_void_p, wintypes.DWORD, c_void_p]
    crypt32.CertEnumCertificatesInStore.restype = PCCERT_CONTEXT
    crypt32.CertEnumCertificatesInStore.argtypes = [c_void_p, PCCERT_CONTEXT]
    crypt32.CertDuplicateCertificateContext.restype = PCCERT_CONTEXT
    crypt32.CertDuplicateCertificateContext.argtypes = [PCCERT_CONTEXT]
    crypt32.CertFreeCertificateContext.argtypes = [PCCERT_CONTEXT]
    crypt32.CertCloseStore.argtypes = [c_void_p, wintypes.DWORD]
    crypt32.CertGetCertificateContextProperty.argtypes = [PCCERT_CONTEXT, wintypes.DWORD, c_void_p,
                                                          POINTER(wintypes.DWORD)]
    crypt32.CryptAcquireCertificatePrivateKey.argtypes = [PCCERT_CONTEXT, wintypes.DWORD, c_void_p,
                                                          POINTER(c_size_t), POINTER(wintypes.DWORD),
                                                          POINTER(wintypes.BOOL)]
    ncrypt.NCryptSignHash.argtypes = [c_size_t, c_void_p, c_void_p, wintypes.DWORD, c_void_p,
                                      wintypes.DWORD, POINTER(wintypes.DWORD), wintypes.DWORD]
    ncrypt.NCryptSignHash.restype = ctypes.c_long
    ncrypt.NCryptFreeObject.argtypes = [c_size_t]
    advapi32.CryptCreateHash.argtypes = [c_size_t, wintypes.DWORD, c_size_t, wintypes.DWORD, POINTER(c_size_t)]
    advapi32.CryptSetHashParam.argtypes = [c_size_t, wintypes.DWORD, c_void_p, wintypes.DWORD]
    advapi32.CryptSignHashW.argtypes = [c_size_t, wintypes.DWORD, c_void_p, wintypes.DWORD, c_void_p,
                                        POINTER(wintypes.DWORD)]
    advapi32.CryptDestroyHash.argtypes = [c_size_t]
    advapi32.CryptReleaseContext.argtypes = [c_size_t, wintypes.DWORD]

    CERT_STORE_PROV_SYSTEM_W = 10
    CERT_SYSTEM_STORE_CURRENT_USER = 1 << 16
    CERT_STORE_READONLY_FLAG = 0x8000
    CERT_KEY_PROV_INFO_PROP_ID = 2
    CERT_NCRYPT_KEY_SPEC = 0xFFFFFFFF
    CRYPT_ACQUIRE_CACHE_FLAG = 0x1
    CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG = 0x10000
    BCRYPT_PAD_PKCS1 = 0x2
    CALG = {"sha1": 0x8004, "sha256": 0x800C, "sha384": 0x800D, "sha512": 0x800E}
    HP_HASHVAL = 2

    def _open_my():
        h = crypt32.CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, None,
                                  CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG, c_wchar_p("MY"))
        if not h:
            raise StoreError("Could not open the Windows certificate store.")
        return h

    def _iter_store():
        store = _open_my()
        try:
            ctx = None
            while True:
                ctx = crypt32.CertEnumCertificatesInStore(store, ctx)
                if not ctx:
                    break
                der = ctypes.string_at(ctx.contents.pbCertEncoded, ctx.contents.cbCertEncoded)
                size = wintypes.DWORD(0)
                has_key = bool(crypt32.CertGetCertificateContextProperty(
                    ctx, CERT_KEY_PROV_INFO_PROP_ID, None, byref(size)))
                yield ctx, der, has_key
        finally:
            crypt32.CertCloseStore(store, 0)

    def _list_der():
        return [der for _, der, has_key in _iter_store() if has_key]

    def _sign_digest(thumb, digest, alg, is_ec):
        for ctx, der, has_key in _iter_store():
            if not has_key or hashlib.sha1(der).hexdigest() != thumb:
                continue
            dup = crypt32.CertDuplicateCertificateContext(ctx)
            try:
                return _sign_with_ctx(dup, digest, alg, is_ec)
            finally:
                crypt32.CertFreeCertificateContext(dup)
        raise StoreError("That certificate is no longer available. Is the token plugged in?")

    def _sign_with_ctx(ctx, digest, alg, is_ec):
        hkey = c_size_t(0)
        spec = wintypes.DWORD(0)
        must_free = wintypes.BOOL(False)
        if not crypt32.CryptAcquireCertificatePrivateKey(
                ctx, CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_CACHE_FLAG, None,
                byref(hkey), byref(spec), byref(must_free)):
            raise StoreError(f"Could not reach the token's key (Windows error {ctypes.get_last_error()}). "
                             "Is the token plugged in?")
        try:
            if spec.value == CERT_NCRYPT_KEY_SPEC:
                return _ncrypt_sign(hkey.value, digest, alg, is_ec)
            return _capi_sign(hkey.value, spec.value, digest, alg)
        finally:
            if must_free.value:
                if spec.value == CERT_NCRYPT_KEY_SPEC:
                    ncrypt.NCryptFreeObject(hkey.value)
                else:
                    advapi32.CryptReleaseContext(hkey.value, 0)

    def _ncrypt_sign(hkey, digest, alg, is_ec):
        dbuf = ctypes.create_string_buffer(digest, len(digest))
        if is_ec:
            pad, flags = None, 0
        else:
            info = BCRYPT_PKCS1_PADDING_INFO(alg.upper())
            pad, flags = byref(info), BCRYPT_PAD_PKCS1
        need = wintypes.DWORD(0)
        st = ncrypt.NCryptSignHash(hkey, pad, dbuf, len(digest), None, 0, byref(need), flags)
        if st != 0:
            raise StoreError(_ncrypt_msg(st))
        out = ctypes.create_string_buffer(need.value)
        st = ncrypt.NCryptSignHash(hkey, pad, dbuf, len(digest), out, need, byref(need), flags)
        if st != 0:
            raise StoreError(_ncrypt_msg(st))
        sig = out.raw[:need.value]
        return _ec_raw_to_der(sig) if is_ec else sig

    def _ncrypt_msg(st):
        st &= 0xFFFFFFFF
        if st == 0x800704C7:  # ERROR_CANCELLED
            return "Signing was cancelled."
        if st in (0x80100069, 0x8010006B, 0x8010006C):
            return "Wrong PIN, or the PIN is locked. Careful: tokens lock after a few wrong tries."
        return f"The token refused to sign (code 0x{st:08X})."

    def _capi_sign(hprov, spec, digest, alg):
        hhash = c_size_t(0)
        if not advapi32.CryptCreateHash(hprov, CALG[alg], 0, 0, byref(hhash)):
            raise StoreError(f"This token's driver can't sign with {alg.upper()} "
                             f"(Windows error {ctypes.get_last_error()}). Install the token's newest driver.")
        try:
            dbuf = ctypes.create_string_buffer(digest, len(digest))
            if not advapi32.CryptSetHashParam(hhash.value, HP_HASHVAL, dbuf, 0):
                raise StoreError(f"Signing failed (Windows error {ctypes.get_last_error()}).")
            need = wintypes.DWORD(0)
            if not advapi32.CryptSignHashW(hhash.value, spec, None, 0, None, byref(need)):
                raise StoreError(f"Signing failed (Windows error {ctypes.get_last_error()}).")
            out = ctypes.create_string_buffer(need.value)
            if not advapi32.CryptSignHashW(hhash.value, spec, None, 0, out, byref(need)):
                err = ctypes.get_last_error()
                if err == 1223:
                    raise StoreError("Signing was cancelled.")
                raise StoreError(f"The token refused to sign (Windows error {err}).")
            return out.raw[:need.value][::-1]  # CryptoAPI returns little-endian
        finally:
            advapi32.CryptDestroyHash(hhash.value)


# --------------------------------------------------------------------------- macOS
elif sys.platform == "darwin":
    _sec = ctypes.cdll.LoadLibrary("/System/Library/Frameworks/Security.framework/Security")
    _cf = ctypes.cdll.LoadLibrary("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")

    def _const(lib, name):
        return c_void_p.in_dll(lib, name)

    _cf.CFDictionaryCreate.restype = c_void_p
    _cf.CFDictionaryCreate.argtypes = [c_void_p, POINTER(c_void_p), POINTER(c_void_p), ctypes.c_long,
                                       c_void_p, c_void_p]
    _cf.CFArrayGetCount.restype = ctypes.c_long
    _cf.CFArrayGetCount.argtypes = [c_void_p]
    _cf.CFArrayGetValueAtIndex.restype = c_void_p
    _cf.CFArrayGetValueAtIndex.argtypes = [c_void_p, ctypes.c_long]
    _cf.CFDataCreate.restype = c_void_p
    _cf.CFDataCreate.argtypes = [c_void_p, ctypes.c_char_p, ctypes.c_long]
    _cf.CFDataGetLength.restype = ctypes.c_long
    _cf.CFDataGetLength.argtypes = [c_void_p]
    _cf.CFDataGetBytePtr.restype = c_void_p
    _cf.CFDataGetBytePtr.argtypes = [c_void_p]
    _cf.CFRelease.argtypes = [c_void_p]
    _cf.CFRetain.argtypes = [c_void_p]
    _cf.CFRetain.restype = c_void_p
    _cf.CFGetTypeID.argtypes = [c_void_p]
    _cf.CFGetTypeID.restype = c_ulong
    _cf.CFArrayGetTypeID.restype = c_ulong
    _cf.CFErrorGetCode.argtypes = [c_void_p]
    _cf.CFErrorGetCode.restype = ctypes.c_long
    _sec.SecItemCopyMatching.argtypes = [c_void_p, POINTER(c_void_p)]
    _sec.SecItemCopyMatching.restype = ctypes.c_int32
    _sec.SecIdentityCopyCertificate.argtypes = [c_void_p, POINTER(c_void_p)]
    _sec.SecIdentityCopyCertificate.restype = ctypes.c_int32
    _sec.SecIdentityCopyPrivateKey.argtypes = [c_void_p, POINTER(c_void_p)]
    _sec.SecIdentityCopyPrivateKey.restype = ctypes.c_int32
    _sec.SecCertificateCopyData.argtypes = [c_void_p]
    _sec.SecCertificateCopyData.restype = c_void_p
    _sec.SecKeyCreateSignature.argtypes = [c_void_p, c_void_p, c_void_p, POINTER(c_void_p)]
    _sec.SecKeyCreateSignature.restype = c_void_p

    _KEYCB = ctypes.addressof(ctypes.c_char.in_dll(_cf, "kCFTypeDictionaryKeyCallBacks"))
    _VALCB = ctypes.addressof(ctypes.c_char.in_dll(_cf, "kCFTypeDictionaryValueCallBacks"))
    _ALGS = {
        ("rsa", "sha1"): "kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA1",
        ("rsa", "sha256"): "kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA256",
        ("rsa", "sha384"): "kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA384",
        ("rsa", "sha512"): "kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA512",
        ("ec", "sha1"): "kSecKeyAlgorithmECDSASignatureDigestX962SHA1",
        ("ec", "sha256"): "kSecKeyAlgorithmECDSASignatureDigestX962SHA256",
        ("ec", "sha384"): "kSecKeyAlgorithmECDSASignatureDigestX962SHA384",
        ("ec", "sha512"): "kSecKeyAlgorithmECDSASignatureDigestX962SHA512",
    }

    def _data_bytes(cfdata):
        return ctypes.string_at(_cf.CFDataGetBytePtr(cfdata), _cf.CFDataGetLength(cfdata))

    def _identities():
        """Yield (identity_ref, der). Caller must CFRelease the returned array."""
        k = [_const(_sec, "kSecClass"), _const(_sec, "kSecMatchLimit"), _const(_sec, "kSecReturnRef")]
        v = [_const(_sec, "kSecClassIdentity"), _const(_sec, "kSecMatchLimitAll"), _const(_cf, "kCFBooleanTrue")]
        if not (os.environ.get("DSCSIGN_KEYCHAIN_ALL") or os.environ.get("TOKENSIGN_KEYCHAIN_ALL")):
            # Only identities that live on a hardware token, not ordinary keychain items.
            k.append(_const(_sec, "kSecAttrAccessGroup"))
            v.append(_const(_sec, "kSecAttrAccessGroupToken"))
        keys_arr = (c_void_p * len(k))(*[x.value for x in k])
        vals_arr = (c_void_p * len(v))(*[x.value for x in v])
        query = _cf.CFDictionaryCreate(None, keys_arr, vals_arr, len(k), _KEYCB, _VALCB)
        result = c_void_p()
        st = _sec.SecItemCopyMatching(query, byref(result))
        _cf.CFRelease(query)
        if st != 0 or not result.value:
            return None, []
        arr = result.value
        items = []
        if _cf.CFGetTypeID(arr) == _cf.CFArrayGetTypeID():
            refs = [_cf.CFArrayGetValueAtIndex(arr, i) for i in range(_cf.CFArrayGetCount(arr))]
        else:
            refs = [arr]
        for ident in refs:
            cert = c_void_p()
            if _sec.SecIdentityCopyCertificate(ident, byref(cert)) != 0:
                continue
            data = _sec.SecCertificateCopyData(cert)
            der = _data_bytes(data)
            _cf.CFRelease(data)
            _cf.CFRelease(cert)
            items.append((ident, der))
        return arr, items

    def _list_der():
        arr, items = _identities()
        try:
            return [der for _, der in items]
        finally:
            if arr:
                _cf.CFRelease(arr)

    def _sign_digest(thumb, digest, alg, is_ec):
        arr, items = _identities()
        try:
            for ident, der in items:
                if hashlib.sha1(der).hexdigest() != thumb:
                    continue
                key = c_void_p()
                if _sec.SecIdentityCopyPrivateKey(ident, byref(key)) != 0:
                    raise StoreError("Could not reach the token's key. Is the token plugged in?")
                try:
                    algo = _const(_sec, _ALGS[("ec" if is_ec else "rsa", alg)])
                    d = _cf.CFDataCreate(None, digest, len(digest))
                    err = c_void_p()
                    sig = _sec.SecKeyCreateSignature(key, algo, d, byref(err))
                    _cf.CFRelease(d)
                    if not sig:
                        code = _cf.CFErrorGetCode(err) if err.value else 0
                        if err.value:
                            _cf.CFRelease(err)
                        if code in (-128, -25293):
                            raise StoreError("Signing was cancelled, or the PIN was wrong.")
                        raise StoreError(f"The token refused to sign (error {code}).")
                    out = _data_bytes(sig)
                    _cf.CFRelease(sig)
                    return out
                finally:
                    _cf.CFRelease(key)
            raise StoreError("That certificate is no longer available. Is the token plugged in?")
        finally:
            if arr:
                _cf.CFRelease(arr)

else:
    def _list_der():
        return []

    def _sign_digest(thumb, digest, alg, is_ec):
        raise StoreError("The system certificate store is only used on Windows and macOS.")


# --------------------------------------------------------------------------- common
def list_identities():
    """Certificates with a private key in the OS store: list of (thumbprint, der)."""
    if not AVAILABLE:
        return []
    try:
        return [(hashlib.sha1(d).hexdigest(), d) for d in _list_der()]
    except StoreError:
        raise
    except Exception:  # noqa: BLE001
        return []


def get_cert(thumb):
    for t, der in list_identities():
        if t == thumb:
            return x509.Certificate.load(der)
    raise StoreError("That certificate is no longer available. Is the token plugged in?")


def make_signer(thumb):
    """A pyHanko signer that asks the OS (and so the token) to sign."""
    from pyhanko.sign.signers.pdf_cms import Signer
    from pyhanko_certvalidator.registry import SimpleCertificateStore

    cert = get_cert(thumb)
    algo = cert.public_key.algorithm  # 'rsa' or 'ec'
    is_ec = algo == "ec"
    key_bytes = (cert.public_key.bit_size + 7) // 8

    class OSStoreSigner(Signer):
        def __init__(self):
            mech = algos.SignedDigestAlgorithm({"algorithm": "sha256_ecdsa" if is_ec else "sha256_rsa"})
            others = [x509.Certificate.load(d) for _, d in list_identities()]
            super().__init__(signing_cert=cert, signature_mechanism=mech,
                             cert_registry=SimpleCertificateStore.from_certs([cert] + others))

        async def async_sign_raw(self, data, digest_algorithm, dry_run=False):
            if dry_run:
                return bytes(key_bytes * 2 + 16 if is_ec else key_bytes)
            return _sign_digest(thumb, _digest(data, digest_algorithm), digest_algorithm, is_ec)

    return OSStoreSigner()


def store_name():
    if sys.platform.startswith("win"):
        return "Windows certificate store"
    if sys.platform == "darwin":
        return "macOS keychain"
    return "system store"
