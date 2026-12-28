# CMAC.py : AES-CMAC = a 16-byte "fingerprint" (tag) of a message.
# It proves the message was not modified. It does NOT encrypt anything.
import hmac
from AES_KeySizes import encrypt_block

def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def double_block(block):              # "doubling": shift left by 1 bit, XOR 0x87 if a bit overflows
    value = int.from_bytes(block, "big")
    overflow = value >> 127
    value = (value << 1) & ((1 << 128) - 1)
    if overflow:
        value ^= 0x87
    return value.to_bytes(16, "big")

def aes_cmac(message, key):
    bits = len(key) * 8

    # STEP 1: two helper keys K1 and K2, made from the key
    L = encrypt_block(bytes(16), key, bits)       # AES of 16 zero bytes
    K1 = double_block(L)
    K2 = double_block(K1)

    # STEP 2: prepare the last block (complete -> XOR K1, incomplete -> pad then XOR K2)
    n = max(1, (len(message) + 15) // 16)         # number of blocks
    last = message[(n - 1) * 16:]
    if len(message) > 0 and len(message) % 16 == 0:
        last = xor_bytes(last, K1)
    else:
        last = last + b"\x80" + bytes(15 - len(last))
        last = xor_bytes(last, K2)

    # STEP 3: chain all blocks except the last one (like CBC)
    state = bytes(16)
    for i in range(n - 1):
        state = encrypt_block(xor_bytes(state, message[i * 16:(i + 1) * 16]), key, bits)

    # STEP 4: the last block gives the tag
    return encrypt_block(xor_bytes(state, last), key, bits)

def verify_cmac(message, key, tag):
    return hmac.compare_digest(aes_cmac(message, key), tag)   # compare without leaking timing


if __name__ == "__main__":
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    message = b"CMAC provides integrity, not encryption."
    tag = aes_cmac(message, key)
    print("Tag               :", tag.hex().upper())
    print("Original accepted :", verify_cmac(message, key, tag))
    print("Modified accepted :", verify_cmac(message + b"!", key, tag))

    # official test (NIST): empty message -> BB1D6929E95937287FA37D129B756746
    print("Official test ok  :", aes_cmac(b"", key).hex().upper() == "BB1D6929E95937287FA37D129B756746")
