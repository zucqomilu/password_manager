import secrets


# A format-2 user keeps no name in plain text: each entry sits under a random id (never derived from the label,
# so the id cannot confirm a guessed label), and its label and every tag are Fernet tokens. Fernet uses a fresh IV
# per call, so equal tags on two entries give different tokens. The password and login are already tokens and are
# kept as they are, so no password is decrypted while sealing.
#
# An entry that did not change keeps its id and its very tokens, so a save rewrites only what changed. "Did not
# change" compares the decrypted label and tags and the password and login tokens as stored. A sealed entry that
# does not decrypt raises InvalidToken: a wrong key never leads to a save that drops or renames entries.
def seal_entries(entries, sealed, fernet):
    previous = {label: (entry_id, opened)
                for entry_id, (label, opened) in ((entry_id, open_entry(entry, fernet))
                                                  for entry_id, entry in sealed.items())}
    return {"format": 2,
            "entries": dict(kept_or_sealed(label, entry, previous.get(label), sealed, fernet)
                            for label, entry in entries.items())}


def kept_or_sealed(label, entry, previous, sealed, fernet):
    return ((previous[0], sealed[previous[0]]) if previous and previous[1] == with_tags(entry)
            else (secrets.token_urlsafe(16), seal_entry(label, entry, fernet)))


def with_tags(entry):
    return {**entry, "tags": entry.get("tags", [])}


def seal_entry(label, entry, fernet):
    return {**entry,
            "label": fernet.encrypt(label.encode()).decode(),
            "tags": [fernet.encrypt(tag.encode()).decode() for tag in entry.get("tags", [])]}


def open_entry(entry, fernet):
    return (fernet.decrypt(entry["label"].encode()).decode(),
            {**{field: value for field, value in entry.items() if field != "label"},
             "tags": [fernet.decrypt(tag.encode()).decode() for tag in entry["tags"]]})


# The way back at the storage boundary: a format-2 user in today's {label: entry} shape, so every command keeps
# working on plain labels and tags. Only labels and tags are decrypted; passwords and logins stay tokens. An
# old-format user ({label: entry}, until pm encrypt-labels) comes back as it is. Format 2 is told apart by "format"
# being the number 2: an old-format user may have a label called "format", but its value is always a dict.
def open_entries(user, fernet):
    return (unique_labels([open_entry(entry, fernet) for entry in user["entries"].values()]) if is_format_2(user)
            else user)


# seal_entries() never writes two entries with one label, so two of them mean damage or tampering: keeping either
# would hide the other, and the next save would drop it for good. The message never names the label, which is what
# format 2 keeps secret.
def unique_labels(opened):
    labels = dict(opened)
    if len(labels) != len(opened):
        raise ValueError("two entries in the vault have the same label")
    return labels


def is_format_2(user):
    return user.get("format") == 2
