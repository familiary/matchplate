"""MATCHPLATE_PROBE_FUNCLETS: funclets are dropped from the profile probes unless =keep."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "consumers" / "smda_mcrit"))
import funclets  # noqa: E402


def test_default_drops(monkeypatch):
    monkeypatch.delenv("MATCHPLATE_PROBE_FUNCLETS", raising=False)
    assert funclets.probe_drop_enabled()


def test_keep_opts_out(monkeypatch):
    monkeypatch.setenv("MATCHPLATE_PROBE_FUNCLETS", "keep")
    assert not funclets.probe_drop_enabled()


def test_drop_explicit(monkeypatch):
    monkeypatch.setenv("MATCHPLATE_PROBE_FUNCLETS", "drop")
    assert funclets.probe_drop_enabled()
