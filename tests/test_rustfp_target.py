"""rustfp.py: a PE with no msvc or gnu marker is a guess; a PE with one is evidence.

    .venv/bin/python -m pytest tests/test_rustfp_target.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import rustfp  # noqa: E402

RUST = b"__rust_begin_short_backtrace\0"


def pe_x64(extra: bytes) -> bytes:
    """Minimal x64 PE: MZ, e_lfanew=0x80, PE\\0\\0, Machine=x86_64, then the extra bytes."""
    head = bytearray(0x200)
    head[0:2] = b"MZ"
    head[0x3C:0x40] = (0x80).to_bytes(4, "little")
    head[0x80:0x84] = b"PE\0\0"
    head[0x84:0x86] = (0x8664).to_bytes(2, "little")
    return bytes(head) + extra


def fingerprint(data: bytes) -> rustfp.Fingerprint:
    return rustfp.fingerprint_data(data, "sample.exe", rustfp.RustcHashDb(path=None))


def test_unmarked_pe_target_is_a_guess():
    fp = fingerprint(pe_x64(RUST))
    assert fp.target_triple == "x86_64-pc-windows-msvc"
    assert fp.target_guessed is True


def test_gnu_marker_is_evidence_not_a_guess():
    fp = fingerprint(pe_x64(RUST + b"libwinpthread-1.dll\0"))
    assert fp.target_triple == "x86_64-pc-windows-gnu"
    assert fp.target_guessed is False


def test_msvc_marker_is_evidence_not_a_guess():
    fp = fingerprint(pe_x64(RUST + b"VCRUNTIME140.dll\0"))
    assert fp.target_triple == "x86_64-pc-windows-msvc"
    assert fp.target_guessed is False
