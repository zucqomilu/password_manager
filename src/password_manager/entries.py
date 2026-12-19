import secrets


# A format-2 user keeps no name in plain text: each entry sits under a random id (never derived from the label,
# so the id cannot confirm a guessed label), and its label and every tag are Fernet tokens. Fernet uses a fresh IV
# per call, so equal tags on two entries give different tokens. The password and login are already tokens and are
# kept as they are, so no password is decrypted while sealing.
def seal_entries(entries, sealed, fernet):
    return {"format": 2,
            "entries": {secrets.token_urlsafe(16): seal_entry(label, entry, fernet)
                        for label, entry in entries.items()}}


def seal_entry(label, entry, fernet):
    return {**entry,
            "label": fernet.encrypt(label.encode()).decode(),
            "tags": [fernet.encrypt(tag.encode()).decode() for tag in entry.get("tags", [])]}
