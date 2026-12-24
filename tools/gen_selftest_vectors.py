#!/usr/bin/env python3
"""Prints the known-answer strings hard-coded in src/wt_bof.c (wt_selftest).

Run it after changing any encoder it covers; the selftest only proves
something if its expected values come from outside the code under test.
"""
import base64
import hashlib
import hmac
import json

KEY = bytes(range(16))


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def jwt(payload, key: bytes) -> str:
    head = b64(b'{"typ":"JWT","alg":"HS256"}')
    body = b64(json.dumps(payload, separators=(",", ":")).encode())
    sig = b64(hmac.new(key, f"{head}.{body}".encode(), hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"


def main() -> None:
    print("hmac  ", hmac.new(b"key", b"The quick brown fox jumps over the lazy dog", hashlib.sha256).hexdigest())
    print("cookie", jwt({"p": {"Udp": {"timeout": {"secs": 45, "nanos": 123}}}, "r": "[2001:db8::1]", "rp": 5353}, KEY))
    print("token ", jwt({"id": "0190a5e0-1234-7abc-8def-0123456789ab",
                         "p": {"ReverseSocks5": {"timeout": {"secs": 30, "nanos": 0}, "credentials": None}},
                         "r": "0.0.0.0", "rp": 1080}, KEY))


if __name__ == "__main__":
    main()
