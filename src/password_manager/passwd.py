from .crypto import unwrap_data_key, wrap_data_key
from .storage import backup_users, load_users, save_users
from .user import authenticate_user, make_v2_record


# The change stopped before writing anything; the current password still works
class PasswordChangeAborted(Exception):
    pass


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
# again after the check, since login may just have rewritten it; one that cannot be read is refused. A v1 record (left
# when login could not back up users.json to upgrade it) has no wrapped key to re-wrap and is refused. users.json is
# backed up last, right before the only write: the backup still opens with the current password, the way back from a
# mistyped new one, and no backup means no change. save_users() returns silently on a validation failure, so the
# record is read back: anything but the whole new record (or an unreadable file) is reported, never a change that did
# not happen.
def change_master_password(username, current_password, new_password):
    data_key = authenticate_user(username, current_password)
    users = load_users()
    if users is None:
        raise PasswordChangeAborted("users.json could not be read; nothing was changed")
    if users[username].get("version") != 2:
        raise PasswordChangeAborted(f"'{username}' still has a v1 user record; run `pm login` once to upgrade it, "
                                    "then change the password again")
    if backup_users() is None:
        raise PasswordChangeAborted("users.json could not be backed up; nothing was changed")
    record = with_pending_rewrapped(make_v2_record(data_key, new_password), users[username],
                                    current_password, new_password)
    save_users({**users, username: record})
    if (load_users() or {}).get(username) != record:
        raise PasswordChangeAborted("users.json did not take the new password; the current password still works")
