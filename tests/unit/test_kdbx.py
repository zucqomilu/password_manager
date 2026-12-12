import pytest
from cryptography.fernet import Fernet, InvalidToken

from password_manager.kdbx import KdbxEntry, kdbx_entries


# One user's entries as the vault holds them: password and login Fernet-encrypted per field, tags in plain text.
# The values are made up, never real passwords.
def encrypted(fernet, entries):
    return {label: {field: fernet.encrypt(value.encode()).decode() if field in ("password", "login") else value
                    for field, value in entry.items()}
            for label, entry in entries.items()}


# Each label becomes a KeePass entry: the label as its title, the login as its username (empty when there is none,
# as KeePass has no "no username") and the password, decrypted only in memory. Pure: the caller decides whether to
# write anything, so a failure leaves no file behind.
@pytest.mark.unit
def test_kdbx_entries_maps_each_label_to_a_title_its_login_to_the_username_and_its_password_decrypted():
    fernet = Fernet(Fernet.generate_key())
    entries = encrypted(fernet, {"github": {"password": "test-only-pass-1", "login": "alice@example.com"},
                                 "bank": {"password": "test-only-pass-2"}})

    assert kdbx_entries(entries, fernet) == [
        KdbxEntry(title="github", username="alice@example.com", password="test-only-pass-1"),
        KdbxEntry(title="bank", username="", password="test-only-pass-2"),
    ]


# Tags are plain text in the vault and KeePass has tags of its own, so they carry over in their order: KeePassium
# and Strongbox can then filter by them as pm list --tag does. A label without tags gets none.
@pytest.mark.unit
def test_kdbx_entries_keeps_each_labels_tags_as_keepass_tags():
    fernet = Fernet(Fernet.generate_key())
    entries = encrypted(fernet, {"github": {"password": "test-only-pass-1", "tags": ["work", "code"]},
                                 "bank": {"password": "test-only-pass-2"}})

    assert [(entry.title, entry.tags) for entry in kdbx_entries(entries, fernet)] == [
        ("github", ("work", "code")),
        ("bank", ()),
    ]


# An overwritten password is kept as <label>__vN, a copy for pm alone to restore from. On the phone it would show up
# as a second entry beside the label, and an old password autofilled from it would fail to log in, so only the current
# passwords are exported. A label that merely ends in a look-alike (no digits after __v) is still an entry.
@pytest.mark.unit
def test_kdbx_entries_leaves_out_vn_versions():
    fernet = Fernet(Fernet.generate_key())
    entries = encrypted(fernet, {"github": {"password": "test-only-pass-2"},
                                 "github__v1": {"password": "test-only-pass-1"},
                                 "notes__vx": {"password": "test-only-pass-3"}})

    assert [entry.title for entry in kdbx_entries(entries, fernet)] == ["github", "notes__vx"]


# An entry the session's key cannot decrypt (here gitlab's login, under a stray key) would otherwise be left out or
# exported wrong without a word, and the phone copy would silently lack it. kdbx_entries() raises instead, and returns
# nothing at all, so the caller writes no file; pm verify names the broken entries.
@pytest.mark.unit
def test_kdbx_entries_raises_invalid_token_when_an_entry_does_not_decrypt():
    fernet = Fernet(Fernet.generate_key())
    stray = Fernet(Fernet.generate_key())
    entries = {**encrypted(fernet, {"github": {"password": "test-only-pass-1"}}),
               "gitlab": {**encrypted(fernet, {"gitlab": {"password": "test-only-pass-2"}})["gitlab"],
                          "login": stray.encrypt(b"alice@example.com").decode()}}

    with pytest.raises(InvalidToken):
        kdbx_entries(entries, fernet)
