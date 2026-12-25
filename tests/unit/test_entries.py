import json

import pytest
from cryptography.fernet import Fernet, InvalidToken

from password_manager.entries import open_entries, seal_entries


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


# Every save seals the whole user again, so an entry that did not change keeps its id and its very tokens: a save
# then rewrites only what changed (fewer rows in Postgres, a smaller diff for a later sync), and an id stays the
# entry's name for good. "Did not change" is judged on the decrypted label and tags and the password and login
# tokens as stored. Adding another entry leaves the first one as it was.
@pytest.mark.unit
def test_seal_entries_keeps_the_id_and_tokens_of_an_entry_that_did_not_change():
    fernet = Fernet(Fernet.generate_key())
    github = {"password": fernet.encrypt(b"test-only-pass-1").decode(), "tags": ["work"]}
    bank = {"password": fernet.encrypt(b"test-only-pass-2").decode(), "tags": []}
    sealed = seal_entries({"github": github}, {}, fernet)["entries"]

    resealed = seal_entries({"github": github, "bank": bank}, sealed, fernet)["entries"]

    assert {entry_id: resealed[entry_id] for entry_id in sealed} == sealed
    assert len(resealed) == 2


# open_entries() is the way back at the storage boundary: it turns a format-2 user into today's {label: entry}
# shape, so every command keeps working on plain labels and tags. Only the label and tags are decrypted; the password
# and login stay tokens, decrypted only by the command that needs them, as today.
@pytest.mark.unit
def test_open_entries_gives_a_format_2_users_labels_and_tags_in_plain_text_keyed_by_label():
    fernet = Fernet(Fernet.generate_key())
    entries = {"github": {"password": fernet.encrypt(b"test-only-pass-1").decode(),
                          "login": fernet.encrypt(b"alice@example.com").decode(), "tags": ["work", "code"]},
               "bank": {"password": fernet.encrypt(b"test-only-pass-2").decode(), "tags": []}}

    assert open_entries(seal_entries(entries, {}, fernet), fernet) == entries


# Until pm encrypt-labels converts a user, their entries stay in the old shape, {label: entry}, so open_entries()
# hands them back as they are. An old-format user may even have labels called "format" and "entries": a format-2
# user is told apart by "format" being the number 2, which an old-format entry (always a dict) never is.
@pytest.mark.unit
def test_open_entries_passes_an_old_format_user_through_unchanged():
    fernet = Fernet(Fernet.generate_key())
    user = {"github": {"password": fernet.encrypt(b"test-only-pass-1").decode(), "tags": ["work"]},
            "format": {"password": fernet.encrypt(b"test-only-pass-2").decode()},
            "entries": {"password": fernet.encrypt(b"test-only-pass-3").decode(), "tags": []}}

    assert open_entries(user, fernet) == user


# A label or tag sealed under another key (a damaged file, or a vault rotated without this entry) must stop the
# load, never come back as garbage or be skipped: a skipped entry would look deleted, and the next save would drop
# it for good. The other entry is fine, so the failure is the bad one's alone.
@pytest.mark.unit
@pytest.mark.parametrize("field", ["label", "tags"])
def test_open_entries_raises_invalid_token_when_a_label_or_tag_does_not_decrypt(field):
    fernet, other = Fernet(Fernet.generate_key()), Fernet(Fernet.generate_key())
    password = fernet.encrypt(b"test-only-pass-1").decode()
    user = seal_entries({"github": {"password": password, "tags": ["work"]},
                         "bank": {"password": password, "tags": ["home"]}}, {}, fernet)
    [(entry_id, entry), *_] = user["entries"].items()
    foreign = seal_entries({"github": {"password": password, "tags": ["work"]}}, {}, other)
    [foreign_entry] = foreign["entries"].values()

    with pytest.raises(InvalidToken):
        open_entries({**user, "entries": {**user["entries"], entry_id: {**entry, field: foreign_entry[field]}}},
                     fernet)


# seal_entries() never writes two entries with one label, so two of them in a file means damage or tampering. Keeping
# either would hide the other one, and the next save would drop it for good, so the load stops instead. The message
# does not name the label: labels are what format 2 keeps secret, and errors end up in vault.log.
@pytest.mark.unit
def test_open_entries_refuses_two_entries_that_decrypt_to_the_same_label():
    fernet = Fernet(Fernet.generate_key())
    first = seal_entries({"github": {"password": fernet.encrypt(b"test-only-pass-1").decode()}}, {}, fernet)
    second = seal_entries({"github": {"password": fernet.encrypt(b"test-only-pass-2").decode()}}, {}, fernet)

    with pytest.raises(ValueError) as error:
        open_entries({"format": 2, "entries": {**first["entries"], **second["entries"]}}, fernet)

    assert "github" not in str(error.value)
