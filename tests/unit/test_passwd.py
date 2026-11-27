import pytest
from unittest.mock import patch

from password_manager.passwd import change_master_password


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
