"""score_donors.donor_cells: one binary per profile cell, nothing else."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "profile"))
import score_donors  # noqa: E402


def test_cells_only(tmp_path):
    for cell, files in {
        "opt3_ltooff": ["donor.exe.smda.gz", "donor.pdb", "donor.exe"],
        "optz_ltofat": ["donor"],                      # linux donor, no extension
        "opt2_ltothin": ["donor.pdb"],                 # no binary: skipped
        "build_logs": ["opt3_ltooff.log", "opt2_ltofat.log"],
        "notacell": ["donor.exe"],
    }.items():
        (tmp_path / cell).mkdir()
        for f in files:
            (tmp_path / cell / f).write_bytes(b"x")
    (tmp_path / "opt3_ltofat").write_bytes(b"x")       # a file, not a cell dir
    got = [(c, Path(p).name) for c, p in score_donors.donor_cells(str(tmp_path))]
    assert got == [("opt3_ltooff", "donor.exe"), ("optz_ltofat", "donor")]
