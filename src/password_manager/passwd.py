from .storage import backup_users, load_users, save_users
from .user import authenticate_user, make_v2_record


# Change username's master password: the same data key re-wrapped under the new password, the vault untouched.
# The current password is checked exactly as at login, before anything is backed up or written; a wrong one raises
# login's ValueError. The key is the one login returns (in use, even right after it finished a rotation), and
# make_v2_record gives it a fresh random salt and the current Argon2id costs, as at registration. users.json is read
# again after the check, since login may just have rewritten it.
def change_master_password(username, current_password, new_password):
    data_key = authenticate_user(username, current_password)
    save_users({**load_users(), username: make_v2_record(data_key, new_password)})
