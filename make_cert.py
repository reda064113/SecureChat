# make_cert.py : creates server.crt + server.key (a SELF-SIGNED certificate for the HTTPS server)
# Usage: python make_cert.py            (you can add extra IPs:  python make_cert.py 192.168.43.50)
import datetime, ipaddress, socket, sys
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

# STEP 1: find the IP addresses of this laptop (the phone will use one of them)
ips = {"127.0.0.1"}
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("10.255.255.255", 1))           # nothing is sent, it just tells us our own IP
    ips.add(s.getsockname()[0])
    s.close()
except OSError:
    pass
try:
    ips.update(socket.gethostbyname_ex(socket.gethostname())[2])
except OSError:
    pass
ips.update(sys.argv[1:])

# STEP 2: create a private key (elliptic curve P-256)
key = ec.generate_private_key(ec.SECP256R1())

# STEP 3: create the certificate: name, validity (30 days), and the IPs it is valid for
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
names = [x509.DNSName("localhost")] + [x509.IPAddress(ipaddress.ip_address(ip)) for ip in sorted(ips)]
now = datetime.datetime.now(datetime.timezone.utc)
cert = (x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)          # self-signed: issuer = subject
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .sign(key, hashes.SHA256()))

# STEP 4: save both files
open("server.key", "wb").write(key.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
open("server.crt", "wb").write(cert.public_bytes(serialization.Encoding.PEM))

print("Created server.crt and server.key (valid 30 days)")
print("Open on the phone one of:")
for ip in sorted(ips):
    if ip != "127.0.0.1":
        print(f"  https://{ip}:8443")
