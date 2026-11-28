import builtins
import os

import pytest

from password_manager import storage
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
