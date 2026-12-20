#!/usr/bin/env python3
"""Reference implementation of kv4p HT encryption, used to generate test vectors.

The firmware (C++) and Android app (Java) tests assert these exact bytes, so all
three implementations are checked against each other. Requires the
`cryptography` package:  python3 -m pip install cryptography

Link encryption (phone <-> radio over USB / Bluetooth):
  keys    = HKDF-SHA256(ikm=link_key, salt=host_nonce||device_nonce,
                        info="kv4p link v1", L=96)
            -> host_to_device(32) | device_to_host(32) | confirm(32)
  confirm = HMAC-SHA256(confirm_key, "kv4p device confirm v1")[:16]
  frame   = seq(u64 LE) || AES-256-GCM(key, nonce=00000000||seq(u64 LE), aad="")

Bluetooth pairing (sets the link key without USB; see docs/link-pairing.md):
  window   = 2 min after power-on, or 2 min after holding a radio button 5 s
             while no phone is connected
  host     -> PAIR COMMIT  commit = SHA-256("kv4p pair commit v1" || host_pub)
  device   -> PAIR KEY     device_pub            (P-256, uncompressed, 65 bytes)
  host     -> PAIR REVEAL  host_pub              (device checks the commitment)
  shared   = ECDH(P-256) x-coordinate (32 bytes)
  keys     = HKDF-SHA256(ikm=shared, salt=host_pub||device_pub, info="kv4p pair v1", L=96)
             -> link_key(32) | sas_key(32) | confirm_key(32)
  colours  = HMAC-SHA256(sas_key, "kv4p pair sas v1")[0:2] as big-endian u16, mod 1296,
             as 4 base-6 digits, most significant first:
             0 red, 1 green, 2 blue, 3 yellow, 4 purple, 5 white
  confirm  = HMAC-SHA256(confirm_key, "kv4p pair host confirm v1")[:16]
"""
import hashlib
import hmac

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

def hkdf(ikm, salt, info, length):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def link_session(link_key, host_nonce, device_nonce):
    okm = hkdf(link_key, host_nonce + device_nonce, b"kv4p link v1", 96)
    h2d, d2h, conf = okm[:32], okm[32:64], okm[64:]
    confirm = hmac.new(conf, b"kv4p device confirm v1", hashlib.sha256).digest()[:16]
    return h2d, d2h, confirm


def link_seal(key, seq, plaintext):
    nonce = bytes(4) + seq.to_bytes(8, "little")
    return seq.to_bytes(8, "little") + AESGCM(key).encrypt(nonce, plaintext, b"")


COLOURS = ["red", "green", "blue", "yellow", "purple", "white"]


def p256_public(priv):
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization
    key = ec.derive_private_key(int.from_bytes(priv, "big"), ec.SECP256R1())
    return key.public_key().public_bytes(serialization.Encoding.X962,
                                         serialization.PublicFormat.UncompressedPoint)


def p256_shared(priv, peer_pub):
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.derive_private_key(int.from_bytes(priv, "big"), ec.SECP256R1())
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), peer_pub)
    return key.exchange(ec.ECDH(), peer)


def pair_commit(host_pub):
    return hashlib.sha256(b"kv4p pair commit v1" + host_pub).digest()


def pair_keys(shared, host_pub, device_pub):
    okm = hkdf(shared, host_pub + device_pub, b"kv4p pair v1", 96)
    return okm[:32], okm[32:64], okm[64:]


def pair_colours(sas_key):
    mac = hmac.new(sas_key, b"kv4p pair sas v1", hashlib.sha256).digest()
    n = int.from_bytes(mac[:2], "big") % 1296
    digits = [(n // 216) % 6, (n // 36) % 6, (n // 6) % 6, n % 6]
    return digits


def pair_confirm(confirm_key):
    return hmac.new(confirm_key, b"kv4p pair host confirm v1", hashlib.sha256).digest()[:16]


def hx(b):
    return b.hex()


if __name__ == "__main__":
    link_key = bytes(range(32))
    host_nonce = bytes(range(0x40, 0x50))
    device_nonce = bytes(range(0x80, 0x90))
    h2d, d2h, confirm = link_session(link_key, host_nonce, device_nonce)
    print("link.h2d =", hx(h2d))
    print("link.d2h =", hx(d2h))
    print("link.confirm =", hx(confirm))
    # Inner frame: KISS DATA with a short AX.25-like payload.
    inner = bytes([0x00]) + b"TEST-AX25"
    print("link.inner =", hx(inner))
    print("link.h2d_seq1 =", hx(link_seal(h2d, 1, inner)))
    print("link.d2h_seq7 =", hx(link_seal(d2h, 7, inner)))

    host_priv = bytes(range(1, 33))
    device_priv = bytes(range(0x21, 0x41))
    host_pub = p256_public(host_priv)
    device_pub = p256_public(device_priv)
    print("pair.host_pub =", hx(host_pub))
    print("pair.device_pub =", hx(device_pub))
    print("pair.commit =", hx(pair_commit(host_pub)))
    shared = p256_shared(host_priv, device_pub)
    assert shared == p256_shared(device_priv, host_pub)
    print("pair.shared =", hx(shared))
    link, sas, conf = pair_keys(shared, host_pub, device_pub)
    print("pair.link_key =", hx(link))
    print("pair.sas_key =", hx(sas))
    print("pair.confirm_key =", hx(conf))
    print("pair.colours =", pair_colours(sas), [COLOURS[d] for d in pair_colours(sas)])
    print("pair.confirm =", hx(pair_confirm(conf)))
