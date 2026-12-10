"""Let `pytest tests` run the script-style test files.

Most files here are plain scripts: they run their checks at import time and end with
sys.exit(), so pytest cannot import them as modules. Each of those is collected as a single
item that runs the file with the current interpreter and passes on exit code 0. Files with
regular test_* functions (test_mcrit_wait.py) are collected normally. Every file can still be
run on its own with `.venv/bin/python tests/<dir>/<file>.py`.
"""
import subprocess
import sys

import pytest

SCRIPT_STYLE = {
    "test_msrv_pin.py",
    "test_prune_devdeps.py",
    "test_export_labels.py",
    "test_pdb_backends.py",
    "test_provenance.py",
    "test_smda_cache_version.py",
}


class ScriptFailed(Exception):
    pass


class ScriptItem(pytest.Item):
    def runtest(self):
        r = subprocess.run([sys.executable, str(self.path)], capture_output=True, text=True)
        self.add_report_section("call", "stdout", r.stdout)
        if r.returncode != 0:
            raise ScriptFailed(f"exit {r.returncode}\n{r.stdout[-4000:]}\n{r.stderr[-4000:]}")

    def repr_failure(self, excinfo):
        if isinstance(excinfo.value, ScriptFailed):
            return f"{self.path.name} failed: {excinfo.value}"
        return super().repr_failure(excinfo)

    def reportinfo(self):
        return self.path, 0, f"script {self.path.name}"


class ScriptFile(pytest.File):
    def collect(self):
        yield ScriptItem.from_parent(self, name=self.path.stem)


def pytest_pycollect_makemodule(module_path, parent):
    if module_path.name in SCRIPT_STYLE:
        return ScriptFile.from_parent(parent, path=module_path)
    return None
