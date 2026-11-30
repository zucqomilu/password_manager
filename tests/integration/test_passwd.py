import builtins
import getpass
import os

import pytest

from password_manager import postgres_storage, storage
from password_manager.cli import main
from password_manager.passwd import PasswordChangeAborted, change_master_password
from password_manager.user import authenticate_user


# alice, registered through the CLI on the JSON backend, with one entry. The passwords are test placeholders.
def build_vault(monkeypatch):
    monkeypatch.setattr(builtins, "input", lambda prompt: "y")
    main(["register", "--username", "alice", "--password", "alice_wonderland"])
    main(["login", "--username", "alice", "--password", "alice_wonderland"])
    main(["set", "github", "--password", "test-only-pass-1"])


# save_users() returns without writing when a record fails validation, so without a read-back pm passwd would report a
# change that never happened and the user would start typing a new password that opens nothing. Here validation
# refuses every change to alice's record: the change stops with the reason, users.json is byte for byte as it was,
# the current password still opens the vault and the new one does not.
@pytest.mark.integration
def test_change_master_password_keeps_the_old_password_when_the_save_did_not_take_effect(set_test_env, monkeypatch):
    build_vault(monkeypatch)
    users_file, alice = open(os.path.join(set_test_env, "users.json"), "rb").read(), storage.load_users()["alice"]
    key = authenticate_user("alice", "alice_wonderland")
    real_validate_users = storage.validate_users
    monkeypatch.setattr(storage, "validate_users", lambda users: users["alice"] == alice and real_validate_users(users))

    with pytest.raises(PasswordChangeAborted,
                       match="^users.json did not take the new password; the current password still works$"):
        change_master_password("alice", "alice_wonderland", "new-made-up-password")

    assert open(os.path.join(set_test_env, "users.json"), "rb").read() == users_file
    assert authenticate_user("alice", "alice_wonderland") == key
    with pytest.raises(ValueError, match="^Incorrect password.$"):
        authenticate_user("alice", "new-made-up-password")


# The whole change through the real files and the CLI: after it, logging in with the old password fails like any wrong
# password, logging in with the new one succeeds, and the entry saved before the change still reads back, since the
# vault stays under the same data key. A logout first, so the logins are checked from a locked agent.
@pytest.mark.integration
def test_login_works_with_the_new_password_and_fails_with_the_old_one_after_a_change(set_test_env, monkeypatch, capsys):
    build_vault(monkeypatch)
    change_master_password("alice", "alice_wonderland", "new-made-up-password")
    main(["logout"])
    capsys.readouterr()

    main(["login", "--username", "alice", "--password", "alice_wonderland"])
    assert "Login failed: Incorrect password." in capsys.readouterr().out
    main(["login", "--username", "alice", "--password", "new-made-up-password"])
    assert "Login successful. Welcome, alice!" in capsys.readouterr().out
    main(["get", "github", "--show"])
    assert "Password: test-only-pass-1" in capsys.readouterr().out


# pm passwd as it is run by hand, logged in: the current password, then the new one twice, at prompts that never echo.
# A confirmation that differs (a typo in either) would wrap the key under a password no one knows, so it ends with the
# reason before anything is checked, backed up or written: users.json is byte for byte as it was, no backup appears,
# and the current password still logs in.
@pytest.mark.integration
def test_main_passwd_refuses_a_mismatched_confirmation_and_changes_nothing(set_test_env, monkeypatch, capsys):
    build_vault(monkeypatch)
    users_file, names = open(os.path.join(set_test_env, "users.json"), "rb").read(), sorted(os.listdir(set_test_env))
    answers = iter(["alice_wonderland", "new-made-up-password", "new-made-up-passwort"])
    monkeypatch.setattr(getpass, "getpass", lambda prompt: next(answers))
    capsys.readouterr()

    main(["passwd"])

    assert capsys.readouterr().out == "The new passwords do not match; nothing was changed.\n"
    assert open(os.path.join(set_test_env, "users.json"), "rb").read() == users_file
    assert sorted(os.listdir(set_test_env)) == names
    main(["login", "--username", "alice", "--password", "alice_wonderland"])
    assert "Login successful. Welcome, alice!" in capsys.readouterr().out


# The data key does not change, so the agent's copy stays the right one: after pm passwd, pm get still works with no
# new login and the agent holds the same key. The output names the users.json backup (which still opens with the old
# password) and the change, and never either password.
@pytest.mark.integration
def test_main_passwd_keeps_the_active_session_working(set_test_env, fake_agent, monkeypatch, capsys):
    build_vault(monkeypatch)
    agent_key = bytes(fake_agent["state"].key)
    answers = iter(["alice_wonderland", "new-made-up-password", "new-made-up-password"])
    monkeypatch.setattr(getpass, "getpass", lambda prompt: next(answers))
    capsys.readouterr()

    main(["passwd"])

    output = capsys.readouterr().out
    assert [line.split(": ")[0] for line in output.splitlines()] == ["Created backup", "Master password changed"]
    assert output.endswith("Master password changed: log in with the new one from now on.\n")
    assert "alice_wonderland" not in output and "new-made-up-password" not in output
    assert bytes(fake_agent["state"].key) == agent_key
    main(["get", "github", "--show"])
    assert "Password: test-only-pass-1" in capsys.readouterr().out


# A mistyped current password at the pm passwd prompt ends with the same words login uses, not a traceback: users.json
# and the directory stay as they were (no backup either), the agent keeps its key, pm get still works, and the current
# password still logs in while the new one does not
@pytest.mark.integration
def test_main_passwd_reports_a_wrong_current_password_and_changes_nothing(set_test_env, fake_agent, monkeypatch, capsys):
    build_vault(monkeypatch)
    users_file, names = open(os.path.join(set_test_env, "users.json"), "rb").read(), sorted(os.listdir(set_test_env))
    agent_key = bytes(fake_agent["state"].key)
    answers = iter(["new-made-up-password", "new-made-up-password"])
    monkeypatch.setattr(getpass, "getpass", lambda prompt: next(answers))
    capsys.readouterr()

    main(["passwd", "--password", "alice_wonderlanD"])

    assert capsys.readouterr().out == "Password change failed: Incorrect password. Nothing was changed.\n"
    assert open(os.path.join(set_test_env, "users.json"), "rb").read() == users_file
    assert sorted(os.listdir(set_test_env)) == names
    assert bytes(fake_agent["state"].key) == agent_key
    main(["get", "github", "--show"])
    assert "Password: test-only-pass-1" in capsys.readouterr().out
    assert authenticate_user("alice", "alice_wonderland") == agent_key
    with pytest.raises(ValueError, match="^Incorrect password.$"):
        authenticate_user("alice", "new-made-up-password")


# Every row of every pm table, to compare the database byte for byte before and after
def read_database():
    with postgres_storage.connect() as connection:
        return {table: sorted(connection.execute(f"SELECT * FROM {table}").fetchall())
                for table in ("users", "entries", "tags", "password_history", "schema_migrations")}


# Under PM_STORAGE=postgres only the vault lives in the database, and it stays under the same data key, so pm passwd
# writes users.json alone: every row, the users table that pm db import filled included, is as it was. The password
# saved before the change still reads back from the database after a login with the new password.
@pytest.mark.integration
def test_main_passwd_under_postgres_leaves_the_database_untouched(set_test_env, postgres_database, monkeypatch, capsys):
    monkeypatch.setenv("PM_DATABASE_URL", postgres_database)
    build_vault(monkeypatch)
    main(["db", "import"])
    monkeypatch.setenv("PM_STORAGE", "postgres")
    database = read_database()
    answers = iter(["alice_wonderland", "new-made-up-password", "new-made-up-password"])
    monkeypatch.setattr(getpass, "getpass", lambda prompt: next(answers))
    capsys.readouterr()

    main(["passwd"])

    assert capsys.readouterr().out.endswith("Master password changed: log in with the new one from now on.\n")
    assert read_database() == database
    main(["logout"])
    main(["login", "--username", "alice", "--password", "new-made-up-password"])
    main(["get", "github", "--show"])
    assert "Password: test-only-pass-1" in capsys.readouterr().out
