from .entries import is_format_2, seal_entries


# Raised before the step it guards; cli.py prints its message as it is
class ConversionAborted(Exception):
    pass


# pm encrypt-labels: the logged-in user's entries into format 2, sealed with the session's key. Only labels and tags
# are encrypted; the password and login tokens are kept as they are, so no password is decrypted. Every other user
# is saved exactly as loaded: this session has no key for them. A user with no entries yet becomes an empty format-2
# user, so their first entry is sealed from the start.
#
# An unreadable vault and a user already in format 2 are refused before anything happens. The backup comes next:
# it is the only copy with the plain labels, so without one nothing is saved.
def encrypt_labels(username, fernet, storage):
    vault = storage.load_vault()
    if vault is None:
        raise ConversionAborted("the vault could not be read; nothing was changed")
    if is_format_2(vault.get(username, {})):
        raise ConversionAborted(f"'{username}' is already converted; nothing was changed")
    if storage.backup_vault() is None:
        raise ConversionAborted("the vault could not be backed up; nothing was changed")
    storage.save_vault({**vault, username: seal_entries(vault.get(username, {}), {}, fernet)})
