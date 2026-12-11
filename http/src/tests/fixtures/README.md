# Local TLS test fixture

`tls-root.der` is the test trust anchor. `tls-localhost.der` is a server
certificate for `DNS:localhost` signed by that root. `tls-localhost-key.der`
is its public, test-only PKCS #8 private key. Both certificates are valid
from January 1, 2020 through January 1, 2045 UTC.

To regenerate with OpenSSL 3, run the following from this directory. The
temporary directory also contains the CA key and is removed on exit.

```sh
set -eu
fixtures=$(pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
touch index.txt
echo 1000 > serial
cat > openssl.cnf <<'EOF'
[ca]
default_ca = test_ca

[test_ca]
database = index.txt
serial = serial
new_certs_dir = .
default_md = sha256
policy = test_policy

[test_policy]
commonName = supplied

[root]
basicConstraints = critical,CA:true,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash

[server]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF

openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
    -config openssl.cnf -subj '/CN=Commonware HTTP test root' -keyout root.key -out root.csr
openssl ca -batch -notext -config openssl.cnf -selfsign -keyfile root.key \
    -extensions root -startdate 20200101000000Z -enddate 20450101000000Z \
    -in root.csr -out root.pem
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
    -config openssl.cnf -subj '/CN=localhost' -keyout localhost.key -out localhost.csr
openssl ca -batch -notext -config openssl.cnf -cert root.pem -keyfile root.key \
    -extensions server -startdate 20200101000000Z -enddate 20450101000000Z \
    -in localhost.csr -out localhost.pem
openssl verify -CAfile root.pem -purpose sslserver -verify_hostname localhost localhost.pem
openssl x509 -in root.pem -outform DER -out "$fixtures/tls-root.der"
openssl x509 -in localhost.pem -outform DER -out "$fixtures/tls-localhost.der"
openssl pkcs8 -in localhost.key -topk8 -nocrypt -outform DER -out "$fixtures/tls-localhost-key.der"
chmod 644 "$fixtures/tls-localhost-key.der"
```
