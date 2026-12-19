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

On-air encryption (digital modes only):
  group key  = 32 bytes: base64url text of 32 bytes, else
               PBKDF2-HMAC-SHA256(passphrase, "kv4p-air-v1", 600000, 32)
  msg keys   = HKDF-SHA256(ikm=group, salt=None, info="kv4p air msg v1", L=64)
               -> enc(32) | mac(32)
  message    = "#E1" + base64url_nopad(nonce8 || AES-256-CTR(enc, nonce8||0^8)
               || HMAC-SHA256(mac, "kv4p air msg v1"||nonce8||ct)[:8])
  voice key  = HKDF-SHA256(ikm=group, salt=None, info="kv4p air voice v1", L=32)
  voice      = ct = (pt & MASK) ^ (AES-256-ECB(voice, "KV4Pv1"||00 00||prev_ct||00)[:7] & MASK)
               MASK = ff ff ff ff ff ff f0 (FreeDV 2400B carries 52 bits)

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
import base64
import hashlib
import hmac

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MASK = bytes([0xFF] * 6 + [0xF0])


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


def air_keys(group):
    m = hkdf(group, None, b"kv4p air msg v1", 64)
    return m[:32], m[32:], hkdf(group, None, b"kv4p air voice v1", 32)


def air_message(enc, mac, nonce, text):
    pt = text.encode("utf-8")
    enc_ctx = Cipher(algorithms.AES(enc), modes.CTR(nonce + bytes(8))).encryptor()
    ct = enc_ctx.update(pt) + enc_ctx.finalize()
    tag = hmac.new(mac, b"kv4p air msg v1" + nonce + ct, hashlib.sha256).digest()[:8]
    return "#E1" + base64.urlsafe_b64encode(nonce + ct + tag).decode().rstrip("=")


def voice_keystream(voice_key, prev):
    block = b"KV4Pv1" + bytes(2) + bytes(p & m for p, m in zip(prev, MASK)) + bytes(1)
    enc = Cipher(algorithms.AES(voice_key), modes.ECB()).encryptor()
    ks = enc.update(block) + enc.finalize()
    return bytes(k & m for k, m in zip(ks[:7], MASK))


def voice_encrypt(voice_key, prev, frame):
    ks = voice_keystream(voice_key, prev)
    return bytes((f & m) ^ k for f, m, k in zip(frame, MASK, ks))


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


def fingerprint(key):
    d = hmac.new(key, b"kv4p key fingerprint", hashlib.sha256).digest()[:4].hex().upper()
    return d[:4] + "-" + d[4:]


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

    group = hashlib.pbkdf2_hmac("sha256", b"correct horse battery staple", b"kv4p-air-v1", 600000, 32)
    print("air.pbkdf2 =", hx(group))
    raw = bytes(range(0xA0, 0xC0))
    print("air.raw_b64 =", base64.urlsafe_b64encode(raw).decode().rstrip("="))
    enc, mac, voice = air_keys(raw)
    print("air.enc =", hx(enc))
    print("air.mac =", hx(mac))
    print("air.voice =", hx(voice))
    print("air.msg =", air_message(enc, mac, bytes(range(1, 9)), "Meet at 5"))
    frame = bytes([0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xD0])
    lead = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x70])
    c1 = voice_encrypt(voice, lead, frame)
    c2 = voice_encrypt(voice, c1, frame)
    print("voice.c1 =", hx(c1))
    print("voice.c2 =", hx(c2))
    print("air.fingerprint =", fingerprint(raw))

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
