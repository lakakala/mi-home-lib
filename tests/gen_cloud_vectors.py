#!/usr/bin/env python3
"""Generate ENCRYPT-RC4 signing vectors with micloud (independent reference).

Monkeypatches random/time for deterministic output.
Usage: python3 gen_cloud_vectors.py > cloud_vectors.json
"""
import base64
import hashlib
import json
import random
import time

import micloud.miutils as mu

# deterministic nonce inputs
random.getrandbits = lambda n: 0x1122334455667788
time.time = lambda: 1700000000.0

vectors = []

ssecurity = base64.b64encode(b"ssecurity-reference-value-0123456789abcdef").decode()
nonce = mu.gen_nonce()
signed = mu.signed_nonce(ssecurity, nonce)

vectors.append({
    "name": "nonce",
    "nonce": nonce,
    "ssecurity": ssecurity,
    "signed_nonce": signed,
    "nonce_minutes_hex": (1700000000 // 60).to_bytes(4, "big").hex(),
})

params = {"data": '{"did":"123456789","siid":2,"piid":1,"value":true}',
          "key2": "value2"}
url = "https://api.io.mi.com/app/miotspec/prop/set"

rc4_hash = mu.gen_enc_signature(url, "POST", signed, params)
enc_params = mu.generate_enc_params(url, "POST", signed, nonce, dict(params), ssecurity)

vectors.append({
    "name": "signing",
    "url": url,
    "ssecurity": ssecurity,
    "nonce": nonce,
    "signed_nonce": signed,
    "params": params,
    "rc4_hash__": rc4_hash,
    "enc_params": enc_params,
    "signature": enc_params["signature"],
})

# rc4 decrypt of an encrypted value must round-trip
plain = enc_params["data"]
dec = mu.decrypt_rc4(signed, plain)
vectors.append({
    "name": "rc4_roundtrip",
    "signed_nonce": signed,
    "cipher_b64": plain,
    "plaintext": dec.decode(),
})

# primitive test vectors
vectors.append({
    "name": "sha1_abc",
    "data": "abc", "digest": hashlib.sha1(b"abc").hexdigest(),
})
vectors.append({
    "name": "sha256_abc",
    "data": "abc", "digest": hashlib.sha256(b"abc").hexdigest(),
})
vectors.append({
    "name": "sha256_empty",
    "data": "", "digest": hashlib.sha256(b"").hexdigest(),
})
vectors.append({
    "name": "base64_hello",
    "data": "Hello, miio!".encode().hex(),
    "encoded": base64.b64encode(b"Hello, miio!").decode(),
})

# RFC 6229 RC4 test vector (key=0x01..0x20, first 64 keystream bytes with 1536 drop)
key = bytes(range(1, 33))
from Crypto.Cipher import ARC4  # pycryptodome ships with micloud's deps? use it if present
try:
    from Crypto.Cipher import ARC4
    c = ARC4.new(key)
    c.encrypt(bytes(1536))  # drop
    keystream = c.encrypt(bytes(64))
    vectors.append({"name": "rc4_rfc6229", "key": key.hex(), "drop": 1536,
                    "keystream": keystream.hex()})
except ImportError:
    pass

print(json.dumps(vectors, indent=1))
