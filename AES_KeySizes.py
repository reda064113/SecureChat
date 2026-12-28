# Full AES with the 3 key sizes : 128, 192 and 256 bits
# It reuses the 4 steps of the project: AddRoundKey (XOR), SubBytes, ShiftRows, MixColumns
# The ONLY differences between the 3 sizes: the key length and the number of rounds.

SBOX = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
]

RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]

# key size in bits -> (Nk = number of 32-bit words in the key, Nr = number of rounds)
KEY_SIZES = {128: (4, 10),
             192: (6, 12),
             256: (8, 14)}


# ---------- The 4 steps (same as the other files of the project) ----------

def add_round_key(state, round_key):                 # XOR.py
    return [[state[r][c] ^ round_key[r][c] for c in range(4)] for r in range(4)]

def sub_bytes(state):                                # SubBytes.py
    return [[SBOX[state[r][c]] for c in range(4)] for r in range(4)]

def shift_rows(state):                               # ShiftRows.py
    return [state[r][r:] + state[r][:r] for r in range(4)]

def mult_by_2(x):                                    # MixColumns.py
    shifted = (x << 1) & 0xFF
    if x & 0x80:
        shifted ^= 0x1B
    return shifted

def mult_by_3(x):
    return mult_by_2(x) ^ x

def mix_columns(state):
    new = [[0] * 4 for _ in range(4)]
    for c in range(4):
        a0, a1, a2, a3 = state[0][c], state[1][c], state[2][c], state[3][c]
        new[0][c] = mult_by_2(a0) ^ mult_by_3(a1) ^ a2 ^ a3
        new[1][c] = a0 ^ mult_by_2(a1) ^ mult_by_3(a2) ^ a3
        new[2][c] = a0 ^ a1 ^ mult_by_2(a2) ^ mult_by_3(a3)
        new[3][c] = mult_by_3(a0) ^ a1 ^ a2 ^ mult_by_2(a3)
    return new


# ---------- Key expansion: makes one round key per round from the main key ----------

def expand_key(key, key_bits):
    nk, nr = KEY_SIZES[key_bits]
    # start with the key itself, cut into words of 4 bytes
    words = [list(key[4 * i: 4 * i + 4]) for i in range(nk)]

    for i in range(nk, 4 * (nr + 1)):
        temp = words[i - 1][:]
        if i % nk == 0:
            temp = temp[1:] + temp[:1]                    # rotate the word
            temp = [SBOX[b] for b in temp]                # SubBytes on the word
            temp[0] ^= RCON[i // nk - 1]                  # add the round constant
        elif nk > 6 and i % nk == 4:                      # extra step ONLY for 256-bit keys
            temp = [SBOX[b] for b in temp]
        words.append([words[i - nk][j] ^ temp[j] for j in range(4)])

    # group the words by 4: each group is one 4x4 round key
    round_keys = []
    for r in range(nr + 1):
        group = words[4 * r: 4 * r + 4]
        round_keys.append([[group[c][row] for c in range(4)] for row in range(4)])
    return round_keys


# ---------- Encrypt one 16-byte block ----------

def encrypt_block(block, key, key_bits):
    nk, nr = KEY_SIZES[key_bits]
    round_keys = expand_key(key, key_bits)

    # put the 16 bytes in a 4x4 matrix (filled column by column)
    state = [[block[row + 4 * col] for col in range(4)] for row in range(4)]

    state = add_round_key(state, round_keys[0])           # initial XOR
    for r in range(1, nr):                                # the repeated rounds
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[r])
    state = sub_bytes(state)                              # last round: no MixColumns
    state = shift_rows(state)
    state = add_round_key(state, round_keys[nr])

    return bytes(state[row][col] for col in range(4) for row in range(4))


# ---------- Decryption: the same steps, but reversed ----------

INV_SBOX = [0] * 256                 # the S-Box table read backwards
for i in range(256):
    INV_SBOX[SBOX[i]] = i

def inv_sub_bytes(state):
    return [[INV_SBOX[state[r][c]] for c in range(4)] for r in range(4)]

def inv_shift_rows(state):           # row r is shifted r positions to the RIGHT
    return [state[r][4 - r:] + state[r][:4 - r] for r in range(4)]

def mult(x, n):                      # x * n in GF(2^8), using only mult_by_2 and XOR
    result = 0
    while n > 0:
        if n & 1:
            result ^= x
        x = mult_by_2(x)
        n >>= 1
    return result

def inv_mix_columns(state):          # same idea as MixColumns, with 14, 11, 13, 9
    new = [[0] * 4 for _ in range(4)]
    for c in range(4):
        a0, a1, a2, a3 = state[0][c], state[1][c], state[2][c], state[3][c]
        new[0][c] = mult(a0, 14) ^ mult(a1, 11) ^ mult(a2, 13) ^ mult(a3, 9)
        new[1][c] = mult(a0, 9) ^ mult(a1, 14) ^ mult(a2, 11) ^ mult(a3, 13)
        new[2][c] = mult(a0, 13) ^ mult(a1, 9) ^ mult(a2, 14) ^ mult(a3, 11)
        new[3][c] = mult(a0, 11) ^ mult(a1, 13) ^ mult(a2, 9) ^ mult(a3, 14)
    return new

def decrypt_block(block, key, key_bits):
    nk, nr = KEY_SIZES[key_bits]
    round_keys = expand_key(key, key_bits)

    state = [[block[row + 4 * col] for col in range(4)] for row in range(4)]

    state = add_round_key(state, round_keys[nr])          # undo the last round
    state = inv_shift_rows(state)
    state = inv_sub_bytes(state)
    for r in range(nr - 1, 0, -1):                        # undo the other rounds
        state = add_round_key(state, round_keys[r])
        state = inv_mix_columns(state)
        state = inv_shift_rows(state)
        state = inv_sub_bytes(state)
    state = add_round_key(state, round_keys[0])           # undo the initial XOR

    return bytes(state[row][col] for col in range(4) for row in range(4))


# ---------- Test with the 3 key sizes (runs only if you run THIS file) ----------

if __name__ == "__main__":
    plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
    master_key = bytes(range(32))        # 00 01 02 03 ... 1f

    print("Plaintext:", plaintext.hex().upper())
    print()

    for bits in (128, 192, 256):
        key = master_key[: bits // 8]    # 16, 24 or 32 bytes
        nk, nr = KEY_SIZES[bits]
        cipher = encrypt_block(plaintext, key, bits)
        back = decrypt_block(cipher, key, bits)

        print(f"AES-{bits}")
        print("  Key       :", key.hex().upper())
        print("  Key words :", nk, " | Rounds:", nr, " | Round keys:", nr + 1)
        print("  Ciphertext:", cipher.hex().upper())
        print("  Decrypted :", back.hex().upper(), "(same as plaintext)" if back == plaintext else "(ERROR)")
        print()
