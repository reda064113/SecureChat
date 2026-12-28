# server.py : HTTPS chat server
#   network  : TLS 1.3
#   message  : our own AES (ECB / CBC / CBC+CMAC / GCM), 128/192/256-bit key chosen on the page
#   keys     : a NEW AES key for every message, locked with RSA-2048
import json, os, ssl, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from gcm_lib import gcm_encrypt, gcm_decrypt
from modes_lib import ecb_encrypt, ecb_decrypt, cbc_encrypt, cbc_decrypt
from CMAC import aes_cmac, verify_cmac
from rsa_lib import make_keys, rsa_wrap, rsa_unwrap

PORT = 8443
HEADER = b"secure-chat-v2"                    # protected by the tag (CBC+CMAC and GCM) but not encrypted
MODES = ("ECB", "CBC", "CBC+CMAC", "GCM")
AUTHENTICATED = ("CBC+CMAC", "GCM")           # these modes can detect a modified message

# SECURITY POLICY: the SERVER decides the mode and key size, not the user (a user could pick the weakest one).
# Only the person who starts the server can switch on lab mode:   python server.py --lab
LAB_MODE = "--lab" in sys.argv
POLICY_MODE, POLICY_BITS = "GCM", 256

print("Generating the RSA-2048 key pair (a few seconds)...")
N, E, D = make_keys(2048)                     # N, E = public key | D = private key
messages = []


def encrypt_message(text, mode, bits):
    aes_key = os.urandom(bits // 8)           # a NEW AES key for every message
    cmac_key = os.urandom(16)                 # a second, separate key (only used by CBC+CMAC)
    wrapped = rsa_wrap(aes_key + cmac_key, N, E)         # both keys locked with the RSA public key
    data, iv, tag = text.encode(), b"", b""

    if mode == "ECB":
        ciphertext = ecb_encrypt(data, aes_key)
    elif mode == "CBC":
        iv = os.urandom(16)
        ciphertext = cbc_encrypt(data, aes_key, iv)
    elif mode == "CBC+CMAC":                  # encrypt first, then authenticate IV + ciphertext
        iv = os.urandom(16)
        ciphertext = cbc_encrypt(data, aes_key, iv)
        tag = aes_cmac(HEADER + bytes([len(aes_key)]) + iv + ciphertext, cmac_key)
    else:                                     # GCM
        iv = os.urandom(12)
        ciphertext, tag = gcm_encrypt(aes_key, iv, data, HEADER)
    return {"mode": mode, "bits": bits, "wrapped": wrapped, "iv": iv, "ciphertext": ciphertext, "tag": tag}


def decrypt_message(m):
    bundle = rsa_unwrap(m["wrapped"], N, D)              # unlock the keys with the RSA private key
    aes_key, cmac_key = bundle[:m["bits"] // 8], bundle[m["bits"] // 8:]
    mode, iv, ciphertext, tag = m["mode"], m["iv"], m["ciphertext"], m["tag"]

    if mode == "ECB":
        return ecb_decrypt(ciphertext, aes_key)
    if mode == "CBC":
        return cbc_decrypt(ciphertext, aes_key, iv)
    if mode == "CBC+CMAC":                               # check the tag BEFORE decrypting
        if not verify_cmac(HEADER + bytes([len(aes_key)]) + iv + ciphertext, cmac_key, tag):
            raise ValueError("tag mismatch")
        return cbc_decrypt(ciphertext, aes_key, iv)
    return gcm_decrypt(aes_key, iv, ciphertext, tag, HEADER)    # GCM raises ValueError if the tag is wrong


def describe(i, m):                           # what the web page receives for message number i
    try:
        text = decrypt_message(m).decode(errors="replace")
    except ValueError:
        text = "TAG MISMATCH - this message was modified!"
    return {"id": i, "sender": m["sender"], "mode": m["mode"], "bits": m["bits"],
            "authenticated": m["mode"] in AUTHENTICATED, "text": text,
            "wrapped": m["wrapped"][:16].hex(), "wrapped_len": len(m["wrapped"]),
            "iv": m["iv"].hex(), "ciphertext": m["ciphertext"].hex(), "tag": m["tag"].hex()}


class Handler(BaseHTTPRequestHandler):
    def reply(self, body, content_type="application/json", code=200):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":                                    # the web page
            self.reply(open("page.html", "rb").read(), "text/html; charset=utf-8")
        elif self.path == "/config":                            # tells the page which security rules apply
            self.reply(json.dumps({"lab": LAB_MODE, "mode": POLICY_MODE, "bits": POLICY_BITS}))
        elif self.path == "/messages":                          # the list of messages
            self.reply(json.dumps([describe(i, m) for i, m in enumerate(messages)]))
        else:
            self.reply("not found", "text/plain", 404)

    def do_POST(self):
        size = min(int(self.headers.get("Content-Length", 0)), 10000)
        data = json.loads(self.rfile.read(size))

        if self.path == "/send":
            text = str(data.get("text", ""))[:500]
            mode, bits = (data.get("mode"), data.get("bits")) if LAB_MODE else (POLICY_MODE, POLICY_BITS)
            if not text or mode not in MODES or bits not in (128, 192, 256):
                return self.reply("bad request", "text/plain", 400)
            m = encrypt_message(text, mode, bits)
            m["sender"] = str(data.get("sender", "?"))[:20]
            messages.append(m)
            print(f"[{m['sender']}] {mode} AES-{bits} ciphertext={m['ciphertext'].hex()}")
            self.reply("{}")

        elif self.path == "/tamper":                            # an attacker flips ONE bit
            i = int(data.get("id", -1))
            if not 0 <= i < len(messages):
                return self.reply("no such message", "text/plain", 404)
            c = messages[i]["ciphertext"]
            messages[i]["ciphertext"] = bytes([c[0] ^ 1]) + c[1:]
            print(f"!! message {i} tampered: one bit flipped")
            self.reply("{}")
        else:
            self.reply("not found", "text/plain", 404)


class QuietServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):            # short text for refused/failed TLS connections
        print("connection refused or failed from", client_address[0], "(certificate or TLS problem)")


# TLS 1.3 only. The handshake happens in each connection's own thread, so a slow client cannot block the others.
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.load_cert_chain("server.crt", "server.key")

server = QuietServer(("0.0.0.0", PORT), Handler)
server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
if LAB_MODE:
    print("LAB MODE ON: the page lets you choose the mode and key size (for demos only).")
else:
    print(f"Security policy: every message uses {POLICY_MODE} with AES-{POLICY_BITS} (the user cannot change it).")
print(f"Server running: https://localhost:{PORT}  (TLS 1.3 only). Press Ctrl+C to stop.")
server.serve_forever()
