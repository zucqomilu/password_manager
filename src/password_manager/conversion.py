from .entries import seal_entries


# Raised before the step it guards; cli.py prints its message as it is
class ConversionAborted(Exception):
    pass


# pm encrypt-labels: the logged-in user's entries into format 2, sealed with the session's key. Only labels and tags
# are encrypted; the password and login tokens are kept as they are, so no password is decrypted. Every other user
# is saved exactly as loaded: this session has no key for them.
#
# The backup comes first: it is the only copy with the plain labels, so without one nothing is saved.
def encrypt_labels(username, fernet, storage):
    vault = storage.load_vault()
    if storage.backup_vault() is None:
        raise ConversionAborted("the vault could not be backed up; nothing was changed")
    storage.save_vault({**vault, username: seal_entries(vault[username], {}, fernet)})
