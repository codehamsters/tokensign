#!/bin/bash
# Builds a fake DSC token in SoftHSM2 (needs softhsm2, opensc, openssl, reportlab).
set -e
D="$(cd "$(dirname "$0")" && pwd)/.pki"; LIB="${SOFTHSM_LIB:-/usr/lib/softhsm/libsofthsm2.so}"
rm -rf "$D"; mkdir -p "$D/tokens"; cd "$D"
echo "directories.tokendir = $D/tokens" > softhsm2.conf; export SOFTHSM2_CONF="$D/softhsm2.conf"
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 3650 -subj "/C=IN/O=Test CA/CN=Test Sub-CA for Class 3" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout user.key -out user.csr -subj "/C=IN/O=Personal/CN=ROHAN TEST" 2>/dev/null
printf "keyUsage=critical,digitalSignature,nonRepudiation\n" > ext.cnf
openssl x509 -req -in user.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out user.crt -days 730 -extfile ext.cnf 2>/dev/null
softhsm2-util --init-token --free --label TESTDSC --pin 1234 --so-pin 5678 >/dev/null
openssl pkcs8 -topk8 -nocrypt -in user.key -outform DER -out user.key.der
openssl x509 -in user.crt -outform DER -out user.der; openssl x509 -in ca.crt -outform DER -out ca.der
pkcs11-tool --module "$LIB" -l --pin 1234 -y privkey -w user.key.der --id 01 --label "ROHAN TEST" >/dev/null
pkcs11-tool --module "$LIB" -l --pin 1234 -y cert -w user.der --id 01 --label "ROHAN TEST" >/dev/null
pkcs11-tool --module "$LIB" -l --pin 1234 -y cert -w ca.der --id 02 --label "Test CA" >/dev/null
python3 -c "
from reportlab.pdfgen import canvas
c = canvas.Canvas('test.pdf')
for i in range(2):
    c.drawString(72, 750, f'Test agreement page {i+1}'); c.showPage()
c.save()"
echo "Test token ready: SOFTHSM2_CONF=$D/softhsm2.conf"
