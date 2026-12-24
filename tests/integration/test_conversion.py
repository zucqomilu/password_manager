import builtins
import os

import pytest
from cryptography.fernet import Fernet

from password_manager import storage
from password_manager.cli import main
from password_manager.constants import get_vault
from password_manager.conversion import ConversionAborted, encrypt_labels
from password_manager.user import authenticate_user


# alice, registered and logged in through the CLI on the JSON backend, with github (login and tags), gitlab (login)
# and bank. The passwords are test placeholders.
def build_vault(monkeypatch):
    monkeypatch.setattr(builtins, "input", lambda prompt: "y")
    main(["register", "--username", "alice", "--password", "alice_wonderland"])
    main(["login", "--username", "alice", "--password", "alice_wonderland"])
    main(["set", "github", "--password", "test-only-pass-1", "--login", "alice@example.com",
          "--tag", "work", "--tag", "code"])
    main(["set", "gitlab", "--password", "test-only-pass-2", "--login", "alice@example.com"])
    main(["set", "bank", "--password", "test-only-pass-3"])
    return Fernet(authenticate_user("alice", "alice_wonderland"))


# Labels sealed under a key that cannot open the passwords would leave entries no key opens whole, so every password
# and login must decrypt with the session's key first. github's password and gitlab's login are replaced with tokens
# of another key: both labels are named (the user's own labels, still plain in vault.json), and the vault is left
# byte for byte as it was, without a backup, since nothing was going to change.
@pytest.mark.integration
def test_encrypt_labels_names_the_entries_that_do_not_decrypt_and_converts_nothing(set_test_env, monkeypatch):
    fernet = build_vault(monkeypatch)
    other = Fernet(Fernet.generate_key())
    vault = storage.load_vault()
    storage.save_vault({"alice": {
        **vault["alice"],
        "github": {**vault["alice"]["github"], "password": other.encrypt(b"test-only-pass-1").decode()},
        "gitlab": {**vault["alice"]["gitlab"], "login": other.encrypt(b"alice@example.com").decode()},
    }})
    before = open(get_vault(), "rb").read()
    files = sorted(os.listdir(set_test_env))

    with pytest.raises(ConversionAborted, match=r"^these entries do not decrypt with your key: github, gitlab; "
                                                r"nothing was changed$"):
        encrypt_labels("alice", fernet, storage.get_storage())

    assert open(get_vault(), "rb").read() == before
    assert sorted(os.listdir(set_test_env)) == files
