"""Round-trip and edge-case tests for the PKCS#1 v1.5 helpers."""

import os
import pytest

from attacker_scripts import pkcs1


def test_i2osp_os2ip_roundtrip():
    for x in [0, 1, 255, 256, 65535, 1 << 1024]:
        length = max(1, (x.bit_length() + 7) // 8)
        assert pkcs1.os2ip(pkcs1.i2osp(x, length)) == x


def test_i2osp_rejects_oversized_integer():
    with pytest.raises(ValueError):
        pkcs1.i2osp(256, 1)


def test_encode_pkcs1_v15_starts_with_marker():
    em = pkcs1.encode_pkcs1_v15(b"hello", k=128)
    assert em[0] == 0x00
    assert em[1] == 0x02
    assert len(em) == 128


def test_encode_pkcs1_v15_padding_is_nonzero():
    em = pkcs1.encode_pkcs1_v15(b"x", k=64)
    # PS lives in em[2:-2] (separator at em[-len(M)-1] which here is em[-2]).
    ps = em[2:-2]
    assert all(b != 0 for b in ps)


def test_encode_pkcs1_v15_rejects_long_message():
    # k=64 leaves k - 11 = 53 bytes for the message.
    with pytest.raises(ValueError):
        pkcs1.encode_pkcs1_v15(b"a" * 54, k=64)


def test_is_pkcs1_v15_conforming_marker():
    assert pkcs1.is_pkcs1_v15_conforming(b"\x00\x02" + b"\x00" * 200)
    assert not pkcs1.is_pkcs1_v15_conforming(b"\x00\x01" + b"\x00" * 200)
    assert not pkcs1.is_pkcs1_v15_conforming(b"\x01\x02" + b"\x00" * 200)
    assert not pkcs1.is_pkcs1_v15_conforming(b"")
