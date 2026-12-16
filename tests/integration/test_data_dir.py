import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from password_manager.cli import main
from password_manager.constants import ensure_data_dir

PROJECT_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.integration
def test_ensure_data_dir_creates_data_dir_with_0700_permissions(monkeypatch, tmp_path):
    monkeypatch.setenv("PM_DATA_DIR", str(tmp_path / "pm"))
    ensure_data_dir()
    assert stat.S_IMODE(os.stat(tmp_path / "pm").st_mode) == 0o700


@pytest.mark.integration
def test_ensure_data_dir_tightens_existing_data_dir_to_0700(monkeypatch, tmp_path):
    (tmp_path / "pm").mkdir()
    os.chmod(tmp_path / "pm", 0o755)
    monkeypatch.setenv("PM_DATA_DIR", str(tmp_path / "pm"))
    ensure_data_dir()
    assert stat.S_IMODE(os.stat(tmp_path / "pm").st_mode) == 0o700


@pytest.mark.integration
def test_register_login_set_get_round_trip_in_pm_data_dir(set_test_env, monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("VAULT_FILE")
    monkeypatch.delenv("USERS_FILE")
    monkeypatch.setenv("PM_DATA_DIR", str(tmp_path / "pm"))
    # A real pm process creates the data dir when it imports the logger; this test runs in-process
    ensure_data_dir()

    main(["register", "--username", "alice", "--password", "alice_wonderland"])
    main(["login", "--username", "alice", "--password", "alice_wonderland"])
    main(["set", "github", "--password", "test-only-pass-1"])
    main(["get", "github", "--show"])

    assert "Password: test-only-pass-1" in capsys.readouterr().out
    assert sorted(path.name for path in (tmp_path / "pm").iterdir()) == ["users.json", "vault.json"]


# logger.py creates the data dir and opens vault.log as soon as the package is imported, so a conftest.py that imports
# it before PM_DATA_DIR points at a throwaway folder sends every test's log lines to the developer's own vault.log.
# A separate pytest run, started the way a plain shell starts it (no PM_* or XDG_DATA_HOME set), with a temp dir as its
# home: the default data dir there must never appear.
@pytest.mark.integration
def test_a_pytest_run_never_opens_the_real_data_dirs_vault_log(tmp_path):
    run = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests/unit/test_constants.py"],
        cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=60,
        env={**{name: value for name, value in os.environ.items()
                if not name.startswith(("PM_", "COVERAGE_")) and name != "XDG_DATA_HOME"},
             "HOME": str(tmp_path)},
    )

    assert run.returncode == 0, run.stdout + run.stderr
    assert not (tmp_path / ".local" / "share" / "password_manager").exists()
