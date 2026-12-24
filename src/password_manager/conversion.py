from .entries import seal_entries


# pm encrypt-labels: the logged-in user's entries into format 2, sealed with the session's key. Only labels and tags
# are encrypted; the password and login tokens are kept as they are, so no password is decrypted. Every other user
# is saved exactly as loaded: this session has no key for them.
def encrypt_labels(username, fernet, storage):
    vault = storage.load_vault()
    storage.save_vault({**vault, username: seal_entries(vault[username], {}, fernet)})
