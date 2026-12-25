from cryptography.fernet import Fernet

from .crypto import wrap_data_key
from .entries import is_format_2
from .session import save_session
from .storage import backup_users, get_storage, load_users, save_users
from .user import authenticate_user


# A write did not take effect, so the rotation stopped before the old key could be lost
class RotationAborted(Exception):
    pass


# Every password and login of username, decrypted with old and encrypted with new; other users unchanged. A format-2
# user's labels and tags are tokens too, so they move to the new key as well and the entries keep their ids; an
# old-format user's tags are plain text and stay as they are. Pure: the caller decides whether to save, so a failure
# here (InvalidToken) leaves nothing written.
def reencrypt_vault(vault, username, old, new):
    return {user: reencrypt_user(entries, old, new) if user == username else entries
            for user, entries in vault.items()}


def reencrypt_user(user, old, new):
    return ({**user, "entries": {entry_id: reencrypt_entry(entry, old, new, ("password", "login", "label"), ("tags",))
                                 for entry_id, entry in user["entries"].items()}}
            if is_format_2(user) else
            {label: reencrypt_entry(entry, old, new, ("password", "login"), ()) for label, entry in user.items()})


# The fields named in tokens are single tokens, those in token_lists lists of them; anything else is kept as it is
def reencrypt_entry(entry, old, new, tokens, token_lists):
    return {field: reencrypt(value, old, new) if field in tokens
            else [reencrypt(token, old, new) for token in value] if field in token_lists
            else value
            for field, value in entry.items()}


def reencrypt(token, old, new):
    return new.encrypt(old.decrypt(token.encode())).decode()


# Replace username's data key: their entries re-encrypted under a new key, wrapped under the same master password and
# kdf. users.json first holds the new key as pending_wrapped_key beside the old one, then the vault is saved, then the
# record keeps only the new key, so an interruption at any point leaves login a key that decrypts the vault.
def rotate_data_key(username, master_password, storage=None):
    store = storage or get_storage()
    old_key = authenticate_user(username, master_password)
    new_key = Fernet.generate_key()
    stored = store.load_vault()
    if stored is None:
        raise RotationAborted("the vault could not be read; nothing was changed")
    vault = reencrypt_vault(stored, username, Fernet(old_key), Fernet(new_key))
    users = load_users()
    if users[username].get("version") != 2:
        raise RotationAborted(f"'{username}' still has a v1 user record; run `pm login` once to upgrade it, then rotate again")
    if backup_users() is None:
        raise RotationAborted("users.json could not be backed up; nothing was changed")
    if store.backup_vault() is None:
        raise RotationAborted("the vault could not be backed up; nothing was changed")
    pending = wrap_data_key(new_key, master_password, users[username]["kdf"])
    save_users({**users, username: {**users[username], "pending_wrapped_key": pending}})
    if load_users()[username].get("pending_wrapped_key") != pending:
        raise RotationAborted("users.json did not take the new key; nothing was changed")
    store.save_vault(vault)
    if store.load_vault() != vault:
        raise RotationAborted("the vault did not take the new key; the old key is kept")
    save_users({**users, username: {**{field: value for field, value in users[username].items() if field != "pending_wrapped_key"},
                                    "wrapped_key": pending}})
    save_session(username, new_key)
