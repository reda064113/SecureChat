# Checks the hand-written crypto against official test vectors and the "cryptography" library.
# Run from the project folder:   python -m unittest discover tests -v
import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from cryptography.hazmat.primitives import cmac, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from AES_KeySizes import encrypt_block, decrypt_block
from CMAC import aes_cmac, verify_cmac
from gcm_lib import gcm_encrypt, gcm_decrypt
from modes_lib import ecb_encrypt, ecb_decrypt, cbc_encrypt, cbc_decrypt
from rsa_lib import make_keys, rsa_wrap, rsa_unwrap

KEY_BITS = (128, 192, 256)
LENGTHS = (1, 15, 16, 17, 100)


def library_encrypt(data, key, mode):
    padder = padding.PKCS7(128).padder()
    enc = Cipher(algorithms.AES(key), mode).encryptor()
    return enc.update(padder.update(data) + padder.finalize()) + enc.finalize()


class TestCrypto(unittest.TestCase):
    def test_aes_official_vectors(self):            # FIPS-197, appendix C
        block = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected = {128: "69c4e0d86a7b0430d8cdb78070b4c55a",
                    192: "dda97ca4864cdfe06eaf70a0ec0d7191",
                    256: "8ea2b7ca516745bfeafc49904b496089"}
        for bits, answer in expected.items():
            key = bytes(range(bits // 8))
            self.assertEqual(encrypt_block(block, key, bits).hex(), answer)
            self.assertEqual(decrypt_block(bytes.fromhex(answer), key, bits), block)

    def test_cmac_official_vectors(self):           # RFC 4493
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        block = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
        self.assertEqual(aes_cmac(b"", key).hex(), "bb1d6929e95937287fa37d129b756746")
        self.assertEqual(aes_cmac(block, key).hex(), "070a16b46b4d4144f79bdd9dd04a287c")

    def test_same_results_as_library(self):
        for bits in KEY_BITS:
            for length in LENGTHS:
                with self.subTest(bits=bits, length=length):
                    key, data = os.urandom(bits // 8), os.urandom(length)
                    iv, nonce, aad = os.urandom(16), os.urandom(12), b"header"

                    ecb = ecb_encrypt(data, key)
                    self.assertEqual(ecb, library_encrypt(data, key, modes.ECB()))
                    self.assertEqual(ecb_decrypt(ecb, key), data)

                    cbc = cbc_encrypt(data, key, iv)
                    self.assertEqual(cbc, library_encrypt(data, key, modes.CBC(iv)))
                    self.assertEqual(cbc_decrypt(cbc, key, iv), data)

                    ciphertext, tag = gcm_encrypt(key, nonce, data, aad)
                    self.assertEqual(ciphertext + tag, AESGCM(key).encrypt(nonce, data, aad))
                    self.assertEqual(gcm_decrypt(key, nonce, ciphertext, tag, aad), data)

                    c = cmac.CMAC(algorithms.AES(key))
                    c.update(data)
                    self.assertEqual(aes_cmac(data, key), c.finalize())

    def test_gcm_detects_one_flipped_bit(self):
        key, nonce = os.urandom(32), os.urandom(12)
        ciphertext, tag = gcm_encrypt(key, nonce, b"hello", b"header")
        modified = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
        with self.assertRaises(ValueError):
            gcm_decrypt(key, nonce, modified, tag, b"header")

    def test_cmac_detects_change(self):
        key = os.urandom(16)
        self.assertFalse(verify_cmac(b"hellp", key, aes_cmac(b"hello", key)))

    def test_rsa_wraps_keys(self):
        n, e, d = make_keys(2048)
        secret = os.urandom(48)
        locked = rsa_wrap(secret, n, e)
        self.assertEqual(len(locked), 256)
        self.assertEqual(rsa_unwrap(locked, n, d), secret)
        self.assertNotEqual(locked, rsa_wrap(secret, n, e))      # random padding: never the same twice


if __name__ == "__main__":
    unittest.main()
