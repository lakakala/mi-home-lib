#!/usr/bin/env python3
"""Generate wire-format test vectors using python-miio's Utils (reference).

Usage: python3 gen_vectors.py > vectors.json
"""
import hashlib
import json

from miio.protocol import Utils

md5 = Utils.md5


def build_datagram(did: int, stamp: int, token: bytes, plaintext: bytes) -> bytes:
    """Build a full miio datagram: 16-byte head + md5 checksum + AES-CBC payload.

    Mirrors python-miio's construct Message: magic(2)=0x2131, length(2),
    unknown(4)=0, device_id(4), ts(4), checksum(16)=md5(head||token||payload).
    """
    payload = Utils.encrypt(plaintext, token)
    head = bytes.fromhex("2131")
    head += (32 + len(payload)).to_bytes(2, "big")
    head += (0).to_bytes(4, "big")
    head += did.to_bytes(4, "big")
    head += stamp.to_bytes(4, "big")
    checksum = md5(head + token + payload)
    return head + checksum + payload


vectors = []

# ---- basic encrypt ----
token = bytes.fromhex("00000000000000000000000000000001")
did = 0x12345678
stamp = 0xAB12CDEF
payload = b'{"id":1,"method":"miIO.info","params":[]}'
full = build_datagram(did, stamp, token, payload)
key, iv = Utils.key_iv(token)
vectors.append({
    "name": "encrypt_basic",
    "token": token.hex(), "did": did, "stamp": stamp,
    "plaintext": payload.decode(), "datagram": full.hex(),
    "key": key.hex(), "iv": iv.hex(),
    "ciphertext": full[32:].hex(),
})

# ---- empty payload (PKCS7 pads to a single block) ----
token_ff = bytes.fromhex("ffffffffffffffffffffffffffffffff")
empty = build_datagram(0xFFFFFFFF, 0xFFFFFFFF, token_ff, b"")
vectors.append({
    "name": "encrypt_empty_payload",
    "token": token_ff.hex(), "did": 0xFFFFFFFF, "stamp": 0xFFFFFFFF,
    "plaintext": "", "datagram": empty.hex(),
})

# ---- decrypt: parse the basic datagram back ----
parsed = Utils.decrypt(full[32:], token)
vectors.append({
    "name": "decrypt_basic",
    "token": token.hex(), "datagram": full.hex(),
    "expected_plaintext": parsed.decode(),
    "expected_did": did, "expected_stamp": stamp,
})

# ---- 16-byte-payload that is exactly one block (no extra padding ambiguity) ----
exact_block = build_datagram(did, stamp, token, b"A" * 16)
vectors.append({
    "name": "encrypt_one_block",
    "token": token.hex(), "did": did, "stamp": stamp,
    "plaintext": "A" * 16, "datagram": exact_block.hex(),
    "ciphertext": exact_block[32:].hex(),
})

# ---- large payload spanning several blocks ----
large = build_datagram(did, stamp, token, b"x" * 300)
vectors.append({
    "name": "encrypt_large",
    "token": token.hex(), "did": did, "stamp": stamp,
    "plaintext": "x" * 300, "datagram": large.hex(),
})

# ---- MD5 reference vectors (RFC 1321 appendix A.5) ----
rfc_md5 = [
    (b"", "d41d8cd98f00b204e9800998ecf8427e"),
    (b"a", "0cc175b9c0f1b6a831c399e269772661"),
    (b"abc", "900150983cd24fb0d6963f7d28e17f72"),
    (b"message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
    (b"abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"),
    (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
     "d174ab98d277d9f5a5611c2c9f419d9f"),
    (b"1234567890" * 8, "57edf4a22be3c955ac49da2e2107b67a"),
]
for data, want in rfc_md5:
    assert md5(data).hex() == want, data
    vectors.append({"name": "md5_rfc_" + str(len(data)), "data": data.hex(), "digest": want})

# ---- AES-128 known-answer test (NIST SP 800-38A F.2.1 CBC-AES128.Encrypt) ----
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
nist_key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
nist_iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
nist_pt = bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")
padder = sym_padding.PKCS7(128).padder()
nist_padded = padder.update(nist_pt) + padder.finalize()
nist_ct = Cipher(algorithms.AES(nist_key), modes.CBC(nist_iv)).encryptor().update(nist_padded)
vectors.append({
    "name": "aes128cbc_nist", "key": nist_key.hex(), "iv": nist_iv.hex(),
    "plaintext": nist_pt.hex(), "padded_plaintext": nist_padded.hex(),
    "ciphertext": nist_ct.hex(),
})

print(json.dumps(vectors, indent=1))
