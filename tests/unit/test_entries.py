import json

import pytest
from cryptography.fernet import Fernet

from password_manager.entries import seal_entries


# A format-2 user keeps no name in plain text: each entry sits under a random id, and its label and every tag are
# Fernet tokens like the password and login. The password and login tokens are already encrypted, so they are kept
# as they are. The id is random rather than derived from the label, so it says nothing about the label: sealing the
# same entries twice gives different ids. The values are made up, never real passwords.
@pytest.mark.unit
def test_seal_entries_encrypts_each_label_and_tag_and_gives_a_new_entry_a_random_id():
    fernet = Fernet(Fernet.generate_key())
    password = fernet.encrypt(b"test-only-pass-1").decode()
    entries = {"github": {"password": password, "tags": ["work", "code"]}}

    sealed = seal_entries(entries, {}, fernet)
    [(entry_id, entry)] = sealed["entries"].items()

    assert sealed["format"] == 2
    assert fernet.decrypt(entry["label"].encode()) == b"github"
    assert [fernet.decrypt(tag.encode()) for tag in entry["tags"]] == [b"work", b"code"]
    assert entry["password"] == password
    assert not [name for name in ('"github"', '"work"', '"code"') if name in json.dumps(sealed)]
    assert entry_id not in {"github", "work", "code"}
    assert set(seal_entries(entries, {}, fernet)["entries"]).isdisjoint(sealed["entries"])
