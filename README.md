# TokenSign

**Sign PDFs with your USB DSC token, for free.** A simple alternative to paying
for Adobe Acrobat just to sign documents with your Class 3 digital signature.
Works on **macOS** (Apple Silicon and Intel), **Windows** and Linux.

**Website & downloads:** [dscsign.vercel.app](https://dscsign.vercel.app) · [latest release](https://github.com/codehamsters/tokensign/releases/latest)

- **Any token, detected automatically.** HyperPKI (HYP2003), ePass2003, ProxKey,
  mToken CryptoID, Trust Key, Watchdata, SafeNet eToken, Gemalto IDPrime, Bit4id,
  Precision Innait, StarKey, Athena, YubiKey, OpenSC cards, and others.
- **Same steps as Adobe.** Open the PDF, click *Digitally sign*, draw the box,
  pick your Digital ID, enter your PIN, save.
- **Valid in Adobe Reader.** Signatures are standard PAdES (ETSI EN 319 142),
  the same format Acrobat produces.
- **Private.** The key never leaves your token, the PIN is never stored, and
  nothing is uploaded: TokenSign runs entirely on your computer.

## How it works with your token

Your token's private key cannot be copied out. To sign, TokenSign computes a
fingerprint (SHA-256 hash) of the PDF, the token signs that fingerprint after
you enter your PIN, and the signature is embedded in the PDF with your
certificate.

TokenSign reaches the token the same two ways Adobe Acrobat does:

1. **The token's PKCS#11 driver.** Every token vendor ships one with its driver
   software (for example `eps2003csp11v2.dll` for HyperPKI, `SignatureP11.dll`
   for ProxKey, `CryptoIDA_pkcs11.dll` for mToken). TokenSign knows the driver
   files of 16 token families, also scans the usual folders for any other
   PKCS#11 driver, loads each one and asks which tokens are plugged in. Whichever
   driver answers is used, and the brand is shown from what the token reports.
2. **The operating system's certificate store.** On Windows, installed token
   drivers register your certificate in the Personal certificate store; on macOS,
   tokens with a CryptoTokenKit driver appear in the keychain. TokenSign lists
   those too, so a token works even if its PKCS#11 driver is unknown. In this
   mode the token's own PIN window appears, just as with Adobe.

**Do I need emSigner, mSigner or similar utilities?** No. Those are browser
bridges that let government portals (GST, MCA, Income Tax) talk to your token.
Adobe doesn't use them, and neither does TokenSign: both talk to the token driver
directly. You only need the token's own driver installed, which you already have
if Adobe or the GST portal can see your token.

## Install

1. Keep your token's driver software installed (from the token vendor or your
   DSC provider).
2. Download TokenSign for your computer from the
   [releases page](https://github.com/codehamsters/tokensign/releases/latest):
   - **Mac with Apple Silicon (M1–M4):** `TokenSign-mac-apple-silicon.dmg`
   - **Mac with Intel, or any Mac whose token driver is Intel-only:** `TokenSign-mac-intel.dmg`
   - **Windows:** `TokenSign-Setup-Windows-x64.exe` (or the portable zip)
   - **Linux:** `TokenSign-linux-x64.tar.gz`
3. **macOS:** open the DMG and drag TokenSign to Applications. The app isn't
   notarized by Apple yet, so the first time, right-click it and choose
   **Open**. On macOS 15 or later, go to System Settings > Privacy & Security
   and click **Open Anyway**.
   **Windows:** run the installer. If SmartScreen warns you, click
   **More info > Run anyway**. No admin rights are needed.

### If your token isn't listed
- Make sure the token is plugged in and its driver is installed, then click **Refresh**.
- On an Apple Silicon Mac, an Intel-only token driver shows an "architecture"
  error. Use the **Mac (Intel)** download, which runs through Rosetta.
- Click **Token not listed?** and paste the path of your token's PKCS#11 library.
  Adobe shows it under Preferences > Signatures > Identities & Trusted
  Certificates > PKCS#11 Modules. To set it permanently, set the environment
  variable `TOKENSIGN_PKCS11_LIB`.

## Known token drivers

| Token | Vendor | Windows | macOS |
|---|---|---|---|
| HyperPKI HYP2003 | Hypersecu | `eps2003csp11v2.dll` | `libcastle_v2.1.0.0.dylib` |
| ePass2003 | Feitian | `eps2003csp11.dll` | `libcastle.1.0.0.dylib` |
| ProxKey | Watchdata | `SignatureP11.dll` | `libwdpkcs_Proxkey.dylib` |
| mToken CryptoID | Longmai | `CryptoIDA_pkcs11.dll` | `libcryptoida_pkcs11.dylib` |
| Trust Key | Trust Key | `TRUSTKEYP11_ND_v34.dll` | |
| Watchdata | Watchdata | `wdpkcs.dll` | `libwdpkcs.dylib` |
| SafeNet eToken | Thales | `eTPKCS11.dll` | `libeTPkcs11.dylib` |
| Gemalto IDPrime | Thales | `IDPrimePKCS11.dll` | `libIDPrimePKCS11.dylib` |
| Bit4id | Bit4id | `bit4xpki.dll` | `libbit4xpki.dylib` |
| Others | | any `*pkcs11*` / `*p11*` driver, plus the Windows store and macOS keychain | |

Know a token that isn't detected? [Open an issue](https://github.com/codehamsters/tokensign/issues)
with the driver file name.

## Command line

```
tokensign                               # open the app
tokensign libs                          # drivers found and tokens plugged in
tokensign list                          # tokens and certificates
tokensign sign contract.pdf             # bottom-right of the last page; asks for the PIN
tokensign sign contract.pdf --page 1 --box 350,60,560,130 --reason "Approved" --location Delhi
tokensign sign contract.pdf --invisible --tsa http://timestamp.digicert.com
tokensign verify contract-signed.pdf
```

## Run from source

```
pip install .
tokensign
```
Or use `./install.sh` (macOS/Linux) or `install.bat` (Windows), which set up a
private Python environment and a launcher.

## Development

Tests use SoftHSM2 as a pretend token (`apt install softhsm2 opensc` or `brew install softhsm opensc`):
```
tests/make_test_token.sh
SOFTHSM2_CONF=tests/.pki/softhsm2.conf pytest tests
```
CI also tests signing through the Windows certificate store (CNG and legacy
CryptoAPI keys) and builds the apps with PyInstaller. To ship a release, bump
`__version__` in `tokensign/__init__.py` on `main`: CI publishes `v<version>`
with all downloads attached. The website in `site/` deploys to Vercel on every push.

## License

MIT
