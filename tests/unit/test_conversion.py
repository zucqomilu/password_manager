from unittest.mock import Mock

import pytest
from cryptography.fernet import Fernet

from password_manager.conversion import encrypt_labels
from password_manager.entries import open_entries
from password_manager.storage import Storage


# pm encrypt-labels converts only the logged-in user: alice's entries (a version included) are sealed with her key
# and open back to the same labels, password and login tokens and tags, while bob, whose key alice's session does not
# have, is saved exactly as he was. The password and login values are placeholders; nothing here is a real token.
@pytest.mark.unit
def test_encrypt_labels_converts_the_logged_in_user_only_and_leaves_other_users_as_they_were():
    fernet = Fernet(Fernet.generate_key())
    bob = {"bank": {"password": "token-pw-9", "tags": ["money"]}}
    storage = Storage(load_vault=Mock(return_value={
        "alice": {
            "github": {"password": "token-pw-2", "login": "token-login-1", "tags": ["work", "code"]},
            "github__v1": {"password": "token-pw-1", "login": "token-login-1"},
        },
        "bob": bob,
    }), save_vault=Mock(), backup_vault=Mock(return_value="vault_backup.json"))

    encrypt_labels("alice", fernet, storage)

    saved = storage.save_vault.call_args.args[0]
    assert saved["alice"]["format"] == 2
    assert open_entries(saved["alice"], fernet) == {
        "github": {"password": "token-pw-2", "login": "token-login-1", "tags": ["work", "code"]},
        "github__v1": {"password": "token-pw-1", "login": "token-login-1", "tags": []},
    }
    assert saved["bob"] == bob
