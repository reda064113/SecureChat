# 🔐 SecureChat

![Python](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)
![TLS](https://img.shields.io/badge/TLS-1.3%20only-2ea44f)
![AES](https://img.shields.io/badge/AES-128%20%7C%20192%20%7C%20256-blue)
![RSA](https://img.shields.io/badge/RSA-2048-orange)

An encrypted chat between a laptop and a phone, with **AES, CBC, GCM, CMAC and RSA implemented from scratch in Python**. Every message shows its ciphertext, IV, tag and locked key, so you can see what the encryption does.

School project, Telecommunications and Network Systems (GSTR), ENSA Tétouan.

> ⚠️ **Educational project.** Do not use this cryptography to protect real data. See [Limits](#limits).

<p align="center">
  <img src="docs/screenshot.png" width="600" alt="SecureChat in lab mode: a GCM message, a CBC message without a tag, and a modified message that is detected">
</p>

*Lab mode: one bit of the last message was flipped, and GCM detected it.*

## Features

- **Two layers of encryption:** TLS 1.3 protects the network, and the server also encrypts each stored message with the project's own AES.
- **A new AES key for every message**, locked with RSA-2048.
- **The server sets the security level:** AES-256-GCM by default, so a user cannot pick a weaker option.
- **Lab mode** to compare ECB, CBC, CBC+CMAC and GCM with 128, 192 or 256-bit keys.
- **Tamper button** that flips one bit, to show which modes detect a modified message.

## How it works

```mermaid
flowchart LR
    P[Phone or laptop browser] -- "TLS 1.3" --> S[Python server]
    S --> K[New AES key]
    K --> A[AES encrypts the message]
    K --> R[RSA-2048 locks the AES key]
    A --> M[(Stored message:<br/>ciphertext, IV, tag, locked key)]
    R --> M
```

To display a message, the server unlocks the AES key with its RSA private key, checks the tag, then decrypts.

| Mode | Hides the content | Hides repeated blocks | Detects changes |
|---|:---:|:---:|:---:|
| ECB | ✅ | ❌ | ❌ |
| CBC | ✅ | ✅ | ❌ |
| CBC + CMAC | ✅ | ✅ | ✅ |
| **GCM** (default) | ✅ | ✅ | ✅ |

## Run it

You need Python 3.

```bash
git clone https://github.com/reda064113/SecureChat.git
cd SecureChat
pip install -r requirements.txt
python make_cert.py        # creates your own certificate and private key
python server.py           # or: python server.py --lab
```

Open **https://localhost:8443** on the laptop.

**On the phone:** connect both devices to the same network (the phone's hotspot works), then open the address printed by `make_cert.py`. Run `make_cert.py` again if the laptop's IP address changes.

The browser shows a warning because the certificate is self-signed. This is expected for a local demo.

## Tests

```bash
python -m unittest discover tests -v
```

The tests compare the code with the official AES (FIPS-197) and CMAC (RFC 4493) vectors, and with Python's `cryptography` library for ECB, CBC, GCM and CMAC at all three key sizes.

## Project structure

| File | Role |
|---|---|
| `server.py` | HTTPS server, security policy, message encryption |
| `page.html` | Chat page for the laptop and the phone |
| `AES_KeySizes.py` | AES block cipher: 128, 192 and 256 bits |
| `modes_lib.py` | ECB and CBC modes, PKCS#7 padding |
| `gcm_lib.py` | GCM mode: encryption and authentication |
| `CMAC.py` | AES-CMAC authentication tag |
| `rsa_lib.py` | RSA key generation (Miller-Rabin) and key wrapping |
| `make_cert.py` | Self-signed TLS certificate |
| `tests/` | Automatic tests |

## Limits

- **Not end-to-end encrypted:** the server holds the RSA private key and can read every message.
- **No login:** anyone on the same network can open the chat and use the tamper button.
- **Not hardened:** the hand-written AES and RSA are not protected against side-channel attacks, and RSA uses the older PKCS#1 v1.5 style padding instead of OAEP.
- **Nothing is saved:** messages and RSA keys disappear when the server stops.

TLS and the certificate use Python's `ssl` module and the `cryptography` library, not hand-written code.
