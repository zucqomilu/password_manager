from .crypto import unwrap_data_key, wrap_data_key
from .storage import backup_users, load_users, save_users
from .user import authenticate_user, make_v2_record


# The pending key of an unfinished rotation, moved from the old record's password and kdf to the new record's: login
# unwraps wrapped_key and pending_wrapped_key with one password and one kdf. Unwrapped only in memory. Pure.
def with_pending_rewrapped(record, old_record, current_password, new_password):
    return ({**record, "pending_wrapped_key": wrap_data_key(
                 unwrap_data_key(old_record["pending_wrapped_key"], current_password, old_record["kdf"]),
                 new_password, record["kdf"])}
            if "pending_wrapped_key" in old_record else record)


# Change username's master password: the same data key re-wrapped under the new password, the vault untouched.
# The current password is checked exactly as at login, before anything is backed up or written; a wrong one raises
# login's ValueError. The key is the one login returns (in use, even right after it finished a rotation), and
# make_v2_record gives it a fresh random salt and the current Argon2id costs, as at registration. users.json is read
# again after the check, since login may just have rewritten it.
def change_master_password(username, current_password, new_password):
    data_key = authenticate_user(username, current_password)
    users = load_users()
    save_users({**users, username: with_pending_rewrapped(make_v2_record(data_key, new_password), users[username],
                                                          current_password, new_password)})
