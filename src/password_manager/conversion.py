from .core import decrypts
from .entries import is_format_2, seal_entries


# Raised before the step it guards; cli.py prints its message as it is
class ConversionAborted(Exception):
    pass


# pm encrypt-labels: the logged-in user's entries into format 2, sealed with the session's key. Only labels and tags
# are encrypted; the password and login tokens are kept as they are, so no password is decrypted. Every other user
# is saved exactly as loaded: this session has no key for them. A user with no entries yet becomes an empty format-2
# user, so their first entry is sealed from the start.
#
# An unreadable vault, a user already in format 2 and entries whose password or login does not decrypt with this
# key are refused before anything happens: sealing those labels would split the entries across two keys. The backup
# comes next: it is the only copy with the plain labels, so without one nothing is saved. save_vault() returns silently
# when validation refuses a vault, so the user is read back and must be exactly what was saved, token for token.
# "Nothing was changed" is said only when the user reads back as before; any other read-back, an unreadable one
# included, points to the backup instead.
def encrypt_labels(username, fernet, storage):
    vault = storage.load_vault()
    if vault is None:
        raise ConversionAborted("the vault could not be read; nothing was changed")
    if is_format_2(vault.get(username, {})):
        raise ConversionAborted(f"'{username}' is already converted; nothing was changed")
    undecryptable = [label for label, entry in vault.get(username, {}).items()
                     if not all(decrypts(fernet, entry[field]) for field in ("password", "login") if field in entry)]
    if undecryptable:
        raise ConversionAborted(f"these entries do not decrypt with your key: {', '.join(undecryptable)}; "
                                "nothing was changed")
    backup = storage.backup_vault()
    if backup is None:
        raise ConversionAborted("the vault could not be backed up; nothing was changed")
    sealed = seal_entries(vault.get(username, {}), {}, fernet)
    storage.save_vault({**vault, username: sealed})
    check_read_back(storage.load_vault(), username, vault.get(username), sealed, backup)


def check_read_back(reloaded, username, original, sealed, backup):
    if reloaded is not None and reloaded.get(username) == sealed:
        return
    if reloaded is not None and reloaded.get(username) == original:
        raise ConversionAborted("the vault did not take the conversion; nothing was changed")
    raise ConversionAborted("the vault read back is neither the old one nor the converted one; "
                            f"restore it from {backup}")
