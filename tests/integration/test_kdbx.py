import builtins

import pytest
from cryptography.fernet import Fernet
from pykeepass import PyKeePass
from pykeepass.exceptions import CredentialsError

from password_manager import storage
from password_manager.cli import main
from password_manager.kdbx import export_kdbx
from password_manager.user import authenticate_user


# alice, registered and logged in through the CLI on the JSON backend: github (login, tags and a kept version) and
# bank. The passwords are test placeholders.
def build_vault(monkeypatch):
    monkeypatch.setattr(builtins, "input", lambda prompt: "y")
    main(["register", "--username", "alice", "--password", "alice_wonderland"])
    main(["login", "--username", "alice", "--password", "alice_wonderland"])
    main(["set", "github", "--password", "test-only-pass-1", "--login", "alice@example.com",
          "--tag", "work", "--tag", "code"])
    main(["set", "github", "--password", "test-only-pass-2"])
    main(["set", "bank", "--password", "test-only-pass-3"])


# The file is what KeePassium or Strongbox opens on the phone: a KDBX 4 database (Argon2 key derivation, AES-256),
# protected by its own export password, never the master password, so a copy that leaks from the server does not
# give away the password that opens the live vault. It holds alice's current entries with their logins and tags.
@pytest.mark.integration
def test_export_kdbx_writes_a_kdbx4_file_that_opens_with_the_export_password_and_not_the_master_password(set_test_env, monkeypatch, tmp_path):
    build_vault(monkeypatch)
    path = tmp_path / "alice.kdbx"

    export_kdbx(str(path), storage.load_vault()["alice"], Fernet(authenticate_user("alice", "alice_wonderland")),
                "made-up-export-pass")

    database = PyKeePass(str(path), password="made-up-export-pass")
    assert (database.version, database.kdf_algorithm, database.encryption_algorithm) == ((4, 0), "argon2", "aes256")
    assert sorted((entry.title, entry.username, entry.password, entry.tags) for entry in database.entries) == [
        ("bank", None, "test-only-pass-3", []),
        ("github", "alice@example.com", "test-only-pass-2", ["work", "code"]),
    ]
    with pytest.raises(CredentialsError):
        PyKeePass(str(path), password="alice_wonderland")
