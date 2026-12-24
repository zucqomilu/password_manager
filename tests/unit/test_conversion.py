from unittest.mock import Mock

import pytest
from cryptography.fernet import Fernet

from password_manager.conversion import ConversionAborted, encrypt_labels
from password_manager.entries import open_entries, seal_entries
from password_manager.storage import Storage


# A vault in memory that reads back what was last saved, as both backends do, so the read-back sees the conversion
def memory_storage(vault):
    saved = []
    return Storage(load_vault=Mock(side_effect=lambda: saved[-1] if saved else vault),
                   save_vault=Mock(side_effect=saved.append), backup_vault=Mock(return_value="vault_backup.json"))


# pm encrypt-labels converts only the logged-in user: alice's entries (a version included) are sealed with her key
# and open back to the same labels, password and login tokens and tags, while bob, whose key alice's session does not
# have, is saved exactly as he was. alice's tokens are of test placeholders under a throwaway key, as they must
# decrypt; bob's are placeholder strings, since nothing of his is ever decrypted.
@pytest.mark.unit
def test_encrypt_labels_converts_the_logged_in_user_only_and_leaves_other_users_as_they_were():
    fernet = Fernet(Fernet.generate_key())
    pw_1, pw_2, login = (fernet.encrypt(value).decode() for value in (b"test-only-1", b"test-only-2", b"alice@example.com"))
    bob = {"bank": {"password": "token-pw-9", "tags": ["money"]}}
    storage = memory_storage({
        "alice": {
            "github": {"password": pw_2, "login": login, "tags": ["work", "code"]},
            "github__v1": {"password": pw_1, "login": login},
        },
        "bob": bob,
    })

    encrypt_labels("alice", fernet, storage)

    saved = storage.save_vault.call_args.args[0]
    assert saved["alice"]["format"] == 2
    assert open_entries(saved["alice"], fernet) == {
        "github": {"password": pw_2, "login": login, "tags": ["work", "code"]},
        "github__v1": {"password": pw_1, "login": login, "tags": []},
    }
    assert saved["bob"] == bob


# The backup is the way back to the plain labels, so no backup means no conversion: backup_vault() gives None when
# there was nothing to copy or it failed, and encrypt_labels() stops before saving anything
@pytest.mark.unit
def test_encrypt_labels_stops_and_writes_nothing_when_the_vault_cannot_be_backed_up():
    fernet = Fernet(Fernet.generate_key())
    storage = Storage(load_vault=Mock(return_value={"alice": {"github": {"password": fernet.encrypt(b"test-only-1").decode()}}}),
                      save_vault=Mock(), backup_vault=Mock(return_value=None))

    with pytest.raises(ConversionAborted, match=r"^the vault could not be backed up; nothing was changed$"):
        encrypt_labels("alice", fernet, storage)

    storage.backup_vault.assert_called_once_with()
    storage.save_vault.assert_not_called()


# Sealing a format-2 user again would read its "format" and "entries" keys as labels, so a converted user is refused
# before anything happens: no backup is made and nothing is saved
@pytest.mark.unit
def test_encrypt_labels_refuses_a_user_who_is_already_converted():
    fernet = Fernet(Fernet.generate_key())
    storage = Storage(load_vault=Mock(return_value={
        "alice": seal_entries({"github": {"password": "token-pw-1"}}, {}, fernet)}),
        save_vault=Mock(), backup_vault=Mock(return_value="vault_backup.json"))

    with pytest.raises(ConversionAborted, match=r"^'alice' is already converted; nothing was changed$"):
        encrypt_labels("alice", fernet, storage)

    storage.backup_vault.assert_not_called()
    storage.save_vault.assert_not_called()


# load_vault() gives None for a vault that is corrupt or fails validation: there is nothing to convert from and
# nothing safe to back up, so the conversion is refused before any backup or save
@pytest.mark.unit
def test_encrypt_labels_refuses_an_unreadable_vault_and_writes_nothing():
    storage = Storage(load_vault=Mock(return_value=None), save_vault=Mock(),
                      backup_vault=Mock(return_value="vault_backup.json"))

    with pytest.raises(ConversionAborted, match=r"^the vault could not be read; nothing was changed$"):
        encrypt_labels("alice", Fernet(Fernet.generate_key()), storage)

    storage.backup_vault.assert_not_called()
    storage.save_vault.assert_not_called()


# A registered user who never saved a password has no key in the vault yet. Converting gives an empty format-2 user,
# so the first entry they save is sealed from the start; bob is saved as he was
@pytest.mark.unit
def test_encrypt_labels_converts_a_user_with_no_entries_yet_to_an_empty_format_2_user():
    bob = {"bank": {"password": "token-pw-9"}}
    storage = memory_storage({"bob": bob})

    encrypt_labels("alice", Fernet(Fernet.generate_key()), storage)

    storage.save_vault.assert_called_once_with({"alice": {"format": 2, "entries": {}}, "bob": bob})


# "Nothing was changed" is only true when alice reads back as she was. Here the vault reads back with something else
# for her (an empty format-2 user, as if another write got in between), so the message says so and names the backup
# made just before the save, the copy with her entries and plain labels.
@pytest.mark.unit
def test_encrypt_labels_points_to_the_backup_when_the_vault_read_back_is_neither_the_old_one_nor_the_converted_one():
    fernet = Fernet(Fernet.generate_key())
    vault = {"alice": {"github": {"password": fernet.encrypt(b"test-only-1").decode()}}}
    storage = Storage(load_vault=Mock(side_effect=[vault, {"alice": {"format": 2, "entries": {}}}]), save_vault=Mock(),
                      backup_vault=Mock(return_value="/data/vault_backup_20261224_053000_000000.json"))

    with pytest.raises(ConversionAborted, match=r"^the vault read back is neither the old one nor the converted one; "
                                                r"restore it from /data/vault_backup_20261224_053000_000000\.json$"):
        encrypt_labels("alice", fernet, storage)
