# rsa_lib.py : RSA at real size (2048 bits), from scratch. Same idea as RSA.py, with huge random primes.
import secrets

def is_prime(n, rounds=40):           # Miller-Rabin test: "is n probably prime?"
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def random_prime(bits):
    while True:
        p = secrets.randbits(bits) | (3 << (bits - 2)) | 1      # right size and odd
        if is_prime(p):
            return p

def make_keys(bits=2048):             # returns n, e (public key = n, e) and d (private key = n, d)
    e = 65537
    while True:
        p, q = random_prime(bits // 2), random_prime(bits // 2)
        phi = (p - 1) * (q - 1)
        if p != q and phi % e != 0:
            return p * q, e, pow(e, -1, phi)

def rsa_wrap(data, n, e):             # lock a small secret (the AES keys) with the PUBLIC key
    size = (n.bit_length() + 7) // 8
    padding = bytes(secrets.randbelow(255) + 1 for _ in range(size - len(data) - 3))   # random, never 0
    block = b"\x00\x02" + padding + b"\x00" + data              # padding makes every lock different
    return pow(int.from_bytes(block, "big"), e, n).to_bytes(size, "big")

def rsa_unwrap(blob, n, d):           # unlock with the PRIVATE key
    size = (n.bit_length() + 7) // 8
    block = pow(int.from_bytes(blob, "big"), d, n).to_bytes(size, "big")
    if block[:2] != b"\x00\x02":
        raise ValueError("bad RSA padding")
    return block[block.index(b"\x00", 2) + 1:]
