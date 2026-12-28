# modes_lib.py : ECB and CBC (same logic as ECB.py and CBC.py, written as functions)
from AES_KeySizes import encrypt_block, decrypt_block

def pad(data):                        # PKCS7: fill the last block up to 16 bytes
    n = 16 - len(data) % 16
    return data + bytes([n]) * n

def unpad(data):
    n = data[-1]
    return data[:-n] if 1 <= n <= 16 else data      # garbage padding (modified data): keep as it is

def blocks(data):                     # cut into blocks of 16 bytes
    return [data[i:i + 16] for i in range(0, len(data), 16)]

def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def ecb_encrypt(data, key):           # every block alone
    bits = len(key) * 8
    return b"".join(encrypt_block(b, key, bits) for b in blocks(pad(data)))

def ecb_decrypt(data, key):
    bits = len(key) * 8
    return unpad(b"".join(decrypt_block(b, key, bits) for b in blocks(data)))

def cbc_encrypt(data, key, iv):       # every block is mixed with the previous ciphertext
    bits = len(key) * 8
    out, previous = b"", iv
    for b in blocks(pad(data)):
        previous = encrypt_block(xor_bytes(b, previous), key, bits)    # XOR, then AES
        out += previous
    return out

def cbc_decrypt(data, key, iv):
    bits = len(key) * 8
    out, previous = b"", iv
    for c in blocks(data):
        out += xor_bytes(decrypt_block(c, key, bits), previous)        # AES backwards, then XOR
        previous = c
    return unpad(out)
