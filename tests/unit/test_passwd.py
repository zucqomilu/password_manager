import pytest
from cryptography.fernet import Fernet
from unittest.mock import Mock, patch

from password_manager.crypto import unwrap_data_key, wrap_data_key
from password_manager.passwd import PasswordChangeAborted, change_master_password
from password_manager.storage import Storage


# The current password is checked exactly as at login (authenticate_user: the AES-GCM unwrap is the password check),
# before anything is backed up or written. A wrong one raises login's own ValueError and leaves users.json as it was.
# users.json is a stand-in, so nothing touches the disk. The passwords are made up.
@pytest.mark.unit
def test_change_master_password_refuses_a_wrong_current_password_and_writes_nothing(make_v2_user):
    with patch("password_manager.user.load_users", return_value=make_v2_user()), \
         patch("password_manager.user.save_users") as login_save_users, \
         patch("password_manager.passwd.load_users", return_value=make_v2_user()), \
         patch("password_manager.passwd.backup_users") as backup_users, \
         patch("password_manager.passwd.save_users") as save_users:
        with pytest.raises(ValueError, match="^Incorrect password.$"):
            change_master_password("alice", "not-the-password", "new-made-up-password")

    backup_users.assert_not_called()
    save_users.assert_not_called()
    login_save_users.assert_not_called()


# The same data key, wrapped under the new password with a fresh random salt and the current Argon2id costs: the new
# password unwraps it, the old one no longer does, and the vault is never read or written, since every entry stays
# encrypted under that same key. Other users' records are left exactly as they were. The costs are patched small to
# keep the test fast; users.json is a stand-in that reads back what was saved, and the passwords are made up.
@pytest.mark.unit
def test_change_master_password_rewraps_the_data_key_with_a_fresh_salt_leaving_the_vault_untouched(make_v2_user):
    key = Fernet.generate_key()
    users = {**make_v2_user(data_key=key), **make_v2_user(username="bob", password="bobs-made-up-password")}
    costs, store = {"time_cost": 1, "memory_cost": 64, "parallelism": 1}, {"users": users}
    with patch("password_manager.user.load_users", return_value=users), \
         patch("password_manager.passwd.load_users", side_effect=lambda: store["users"]), \
         patch("password_manager.user.ARGON2_PARAMS", costs), \
         patch("password_manager.passwd.backup_users", return_value="users_backup.json"), \
         patch("password_manager.passwd.save_users", side_effect=lambda saved: store.update(users=saved)) as save_users, \
         patch("password_manager.storage.load_vault") as load_vault, \
         patch("password_manager.storage.save_vault") as save_vault:
        change_master_password("alice", "alice_wonderland", "new-made-up-password")

    saved = save_users.call_args.args[0]
    record = saved["alice"]
    assert record["version"] == 2
    assert {field: value for field, value in record["kdf"].items() if field != "salt"} == costs
    assert record["kdf"]["salt"] != users["alice"]["kdf"]["salt"]
    assert unwrap_data_key(record["wrapped_key"], "new-made-up-password", record["kdf"]) == key
    with pytest.raises(ValueError):
        unwrap_data_key(record["wrapped_key"], "alice_wonderland", record["kdf"])
    assert saved["bob"] == users["bob"]
    load_vault.assert_not_called()
    save_vault.assert_not_called()


# An interrupted pm rotate-key leaves the new key as pending_wrapped_key, wrapped under the same password and kdf as
# wrapped_key, and login finishes the rotation only when the vault decrypts with it. Here the vault is still under the
# old key, so login keeps both keys; the change must re-wrap both under the new password and the new kdf, or a vault
# that does move to the pending key (the Postgres one, say) could never be opened again.
@pytest.mark.unit
def test_change_master_password_rewraps_a_pending_wrapped_key_too(make_v2_user):
    old_key, pending_key = Fernet.generate_key(), Fernet.generate_key()
    record = make_v2_user(data_key=old_key)["alice"]
    users = {"alice": {**record, "pending_wrapped_key": wrap_data_key(pending_key, "alice_wonderland", record["kdf"])}}
    vault = {"alice": {"github": {"password": Fernet(old_key).encrypt(b"pw-1").decode()}}}
    costs, store = {"time_cost": 1, "memory_cost": 64, "parallelism": 1}, {"users": users}
    with patch("password_manager.user.load_users", return_value=users), \
         patch("password_manager.user.get_storage", return_value=Storage(load_vault=lambda: vault, save_vault=Mock(), backup_vault=Mock())), \
         patch("password_manager.passwd.load_users", side_effect=lambda: store["users"]), \
         patch("password_manager.user.ARGON2_PARAMS", costs), \
         patch("password_manager.passwd.backup_users", return_value="users_backup.json"), \
         patch("password_manager.passwd.save_users", side_effect=lambda saved: store.update(users=saved)) as save_users:
        change_master_password("alice", "alice_wonderland", "new-made-up-password")

    saved = save_users.call_args.args[0]["alice"]
    assert unwrap_data_key(saved["wrapped_key"], "new-made-up-password", saved["kdf"]) == old_key
    assert unwrap_data_key(saved["pending_wrapped_key"], "new-made-up-password", saved["kdf"]) == pending_key


# A v1 record has no wrapped key and no kdf: its password is the PBKDF2 verifier and its key is derived from the
# password, so there is nothing to re-wrap. Login upgrades it only when users.json can be backed up first, so one can
# still be there after the password check. The change refuses it with the fix and writes nothing.
@pytest.mark.unit
def test_change_master_password_refuses_a_v1_record(make_user):
    with patch("password_manager.passwd.authenticate_user", return_value=Fernet.generate_key()), \
         patch("password_manager.passwd.load_users", return_value=make_user()), \
         patch("password_manager.passwd.backup_users") as backup_users, \
         patch("password_manager.passwd.save_users") as save_users:
        with pytest.raises(PasswordChangeAborted,
                           match=r"^'alice' still has a v1 user record; run `pm login` once to upgrade it, then change the password again$"):
            change_master_password("alice", "alice_wonderland", "new-made-up-password")

    backup_users.assert_not_called()
    save_users.assert_not_called()


# The users.json backup is the way back if the new password is mistyped twice the same way or forgotten: it still opens
# with the current password. backup_users() returns None when it could not copy the file, and the change then stops
# before writing anything, so the current password keeps working.
@pytest.mark.unit
def test_change_master_password_stops_and_writes_nothing_when_users_json_could_not_be_backed_up(make_v2_user):
    users = make_v2_user()
    with patch("password_manager.user.load_users", return_value=users), \
         patch("password_manager.passwd.load_users", return_value=users), \
         patch("password_manager.passwd.backup_users", return_value=None), \
         patch("password_manager.passwd.save_users") as save_users:
        with pytest.raises(PasswordChangeAborted, match="^users.json could not be backed up; nothing was changed$"):
            change_master_password("alice", "alice_wonderland", "new-made-up-password")

    save_users.assert_not_called()


# users.json is read again after the password check, since login may just have rewritten it; a file that turned
# corrupt or unreadable in between gives None. The change refuses it with the reason, not a TypeError traceback, before
# backing anything up or writing, so the current password keeps working.
@pytest.mark.unit
def test_change_master_password_refuses_and_writes_nothing_when_users_json_cannot_be_read_after_the_password_check():
    with patch("password_manager.passwd.authenticate_user", return_value=Fernet.generate_key()), \
         patch("password_manager.passwd.load_users", return_value=None), \
         patch("password_manager.passwd.backup_users") as backup_users, \
         patch("password_manager.passwd.save_users") as save_users:
        with pytest.raises(PasswordChangeAborted, match="^users.json could not be read; nothing was changed$"):
            change_master_password("alice", "alice_wonderland", "new-made-up-password")

    backup_users.assert_not_called()
    save_users.assert_not_called()
