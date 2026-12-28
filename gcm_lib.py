# GCM library (same code as GCM.py, without the demo) - used by server.py
# It does 2 things at once:
#   1) ENCRYPTS the data  (counter mode: AES encrypts a counter, the result is XORed with the data)
#   2) AUTHENTICATES it   (produces a TAG: if someone changes the message, the tag no longer matches)

from AES_KeySizes import encrypt_block

def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def pad16(data):                     # fill with zeros up to a multiple of 16
    return data + bytes(-len(data) % 16)

def gf_mult(x, y):                   # multiplication of two 128-bit numbers used by GCM
    R = 0xE1 << 120
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ R
        else:
            v = v >> 1
    return z

def ghash(h, data):                  # mixes all the blocks into one 16-byte value
    y = 0
    for i in range(0, len(data), 16):
        y = gf_mult(y ^ int.from_bytes(data[i:i + 16], "big"), h)
    return y

def ctr_crypt(key, iv, data):            # counter mode: encrypting and decrypting are the SAME operation
    bits = len(key) * 8
    result = b""
    for i in range(0, len(data), 16):
        counter = iv + (2 + i // 16).to_bytes(4, "big")              # IV + counter 2, 3, 4...
        keystream = encrypt_block(counter, key, bits)                # AES encrypts the counter
        result += xor_bytes(data[i:i + 16], keystream)               # XOR with the data
    return result

def make_tag(key, iv, ciphertext, aad):  # the authentication tag
    bits = len(key) * 8
    h = int.from_bytes(encrypt_block(bytes(16), key, bits), "big")   # hash key = AES(0)
    lengths = (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    s = ghash(h, pad16(aad) + pad16(ciphertext) + lengths)
    j0 = encrypt_block(iv + (1).to_bytes(4, "big"), key, bits)       # AES(IV + counter 1)
    return xor_bytes(j0, s.to_bytes(16, "big"))

def gcm_encrypt(key, iv, plaintext, aad=b""):
    ciphertext = ctr_crypt(key, iv, plaintext)           # 1) encrypt
    tag = make_tag(key, iv, ciphertext, aad)             # 2) authenticate
    return ciphertext, tag

def gcm_decrypt(key, iv, ciphertext, tag, aad=b""):
    if make_tag(key, iv, ciphertext, aad) != tag:        # check the tag FIRST
        raise ValueError("TAG MISMATCH: the message was modified!")
    return ctr_crypt(key, iv, ciphertext)                # then decrypt
