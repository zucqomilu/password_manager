import builtins
import os
import stat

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


# A second export over the first (the copy the phone opens) must never leave a half-written file there: the new file
# is written next to it and renamed over it, so the old one stays whole until then (a hard link to it still reads the
# old bytes afterwards). The file is 0600 whatever the umask, like the vault and users.json, and nothing else is left
# in the directory.
@pytest.mark.integration
def test_export_kdbx_replaces_an_existing_file_atomically_and_leaves_it_0600(set_test_env, monkeypatch, tmp_path):
    build_vault(monkeypatch)
    path, old_link = tmp_path / "alice.kdbx", tmp_path / "old-link"
    path.write_bytes(b"the previous export")
    path.chmod(0o644)
    os.link(path, old_link)
    old_umask = os.umask(0o022)
    try:
        export_kdbx(str(path), storage.load_vault()["alice"], Fernet(authenticate_user("alice", "alice_wonderland")),
                    "made-up-export-pass")
    finally:
        os.umask(old_umask)

    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert old_link.read_bytes() == b"the previous export"
    assert sorted(entry.title for entry in PyKeePass(str(path), password="made-up-export-pass").entries) == ["bank", "github"]
    assert sorted(child.name for child in tmp_path.iterdir()) == ["alice.kdbx", "old-link"]
