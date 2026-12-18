import builtins
import getpass
import os
import stat

import pytest
from cryptography.fernet import Fernet, InvalidToken
from pykeepass import PyKeePass
from pykeepass.exceptions import CredentialsError

from password_manager import storage
from password_manager.cli import main
from password_manager.constants import get_vault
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


# An entry that does not decrypt with the session's key (a vault left half-rotated, say) stops the export before
# anything is written: a previous export at path stays exactly as it was and no temp file is left, so the phone never
# gets a copy that silently lacks a password. The stray token is made under a throwaway key.
@pytest.mark.integration
def test_export_kdbx_writes_nothing_when_an_entry_does_not_decrypt(set_test_env, monkeypatch, tmp_path):
    build_vault(monkeypatch)
    path = tmp_path / "alice.kdbx"
    path.write_bytes(b"the previous export")
    entries = storage.load_vault()["alice"]
    broken = {**entries, "bank": {"password": Fernet(Fernet.generate_key()).encrypt(b"test-only-pass-4").decode()}}

    with pytest.raises(InvalidToken):
        export_kdbx(str(path), broken, Fernet(authenticate_user("alice", "alice_wonderland")), "made-up-export-pass")

    assert path.read_bytes() == b"the previous export"
    assert [child.name for child in tmp_path.iterdir()] == ["alice.kdbx"]


# There is no flag for the export password (it would stay in the shell history and in /proc/<pid>/cmdline): it is asked
# twice, and a mistyped one is refused before anything is decrypted or written, since a file locked by a password
# nobody knows is lost on the phone. The first prompt says it is not the master password.
@pytest.mark.integration
def test_main_export_kdbx_asks_for_the_export_password_twice_and_refuses_a_mismatch(set_test_env, monkeypatch, tmp_path, capsys):
    build_vault(monkeypatch)
    path, answers = tmp_path / "alice.kdbx", iter(["made-up-export-pass", "made-up-export-typo"])
    prompts = []
    monkeypatch.setattr(getpass, "getpass", lambda prompt: prompts.append(prompt) or next(answers))
    capsys.readouterr()

    main(["export-kdbx", str(path)])

    assert prompts == ["Export password (not your master password): ", "Repeat the export password: "]
    assert capsys.readouterr().out == "The export passwords do not match; nothing was exported.\n"
    assert list(tmp_path.iterdir()) == []


# The whole command through the real files and the test agent: the vault holds two users, and only the entries of
# the one logged in go into the file. Bob's are under his own key, so trying them too would fail the export; leaving
# them out by name also keeps his labels, which are plain text, out of alice's file. The output names the file and no
# password.
@pytest.mark.integration
def test_main_export_kdbx_exports_the_logged_in_users_entries_only(set_test_env, monkeypatch, tmp_path, capsys):
    build_vault(monkeypatch)
    main(["register", "--username", "bob", "--password", "bobs-made-up-password"])
    main(["login", "--username", "bob", "--password", "bobs-made-up-password"])
    main(["set", "gitlab", "--password", "test-only-pass-5"])
    main(["login", "--username", "alice", "--password", "alice_wonderland"])
    path = tmp_path / "alice.kdbx"
    monkeypatch.setattr(getpass, "getpass", lambda prompt: "made-up-export-pass")
    capsys.readouterr()

    main(["export-kdbx", str(path)])

    assert capsys.readouterr().out == f"Exported your entries to {path}: open it with the export password.\n"
    assert sorted((entry.title, entry.password) for entry in PyKeePass(str(path), password="made-up-export-pass").entries) == [
        ("bank", "test-only-pass-3"),
        ("github", "test-only-pass-2"),
    ]


# One broken entry stops the whole export, so the output must say which to fix: each is named by label and field, as
# pm verify and pm rotate-key do, instead of an InvalidToken traceback. The previous export stays as it was. The stray
# token is made under a throwaway key.
@pytest.mark.integration
def test_main_export_kdbx_names_the_entries_that_do_not_decrypt_and_exports_nothing(set_test_env, monkeypatch, tmp_path, capsys):
    build_vault(monkeypatch)
    entries, stray = storage.load_vault()["alice"], Fernet(Fernet.generate_key()).encrypt(b"test-only-stray").decode()
    storage.save_vault({"alice": {**entries, "bank": {"password": stray}, "github": {**entries["github"], "login": stray}}})
    path = tmp_path / "alice.kdbx"
    path.write_bytes(b"the previous export")
    monkeypatch.setattr(getpass, "getpass", lambda prompt: "made-up-export-pass")
    capsys.readouterr()

    main(["export-kdbx", str(path)])

    assert capsys.readouterr().out == ("Export failed: some entries do not decrypt with your key. Nothing was exported.\n"
                                       "Password failed to decrypt: bank\n"
                                       "Login failed to decrypt: github\n")
    assert path.read_bytes() == b"the previous export"


# load_vault() returns None for a vault it cannot read, which must not become an empty export over a good one, nor a
# traceback. It is refused before the export password is asked for, so nobody types one twice for nothing.
@pytest.mark.integration
def test_main_export_kdbx_refuses_an_unreadable_vault(set_test_env, monkeypatch, tmp_path, capsys):
    build_vault(monkeypatch)
    with open(get_vault(), "w") as vault_file:
        vault_file.write("{not json")
    path, prompts = tmp_path / "alice.kdbx", []
    path.write_bytes(b"the previous export")
    monkeypatch.setattr(getpass, "getpass", lambda prompt: prompts.append(prompt) or "made-up-export-pass")
    capsys.readouterr()

    main(["export-kdbx", str(path)])

    assert capsys.readouterr().out == ("Failed to load password vault. The vault may be corrupted or unreadable. "
                                       "Nothing was exported.\n")
    assert prompts == []
    assert path.read_bytes() == b"the previous export"


# With nothing to export (a missing vault.json, which loads as {}, looks the same) the file would be a valid but empty
# database, written over a good export and reported as a success. Kept __vN versions of deleted labels do not count:
# they are never exported. Refused before the export password is asked for.
@pytest.mark.integration
@pytest.mark.parametrize("kept_labels", [[], ["github__v1"]], ids=["no entries", "only versions"])
def test_main_export_kdbx_refuses_to_export_when_there_are_no_entries(set_test_env, monkeypatch, tmp_path, capsys, kept_labels):
    build_vault(monkeypatch)
    entries = storage.load_vault()["alice"]
    storage.save_vault({"alice": {label: entries[label] for label in kept_labels}})
    path, prompts = tmp_path / "alice.kdbx", []
    path.write_bytes(b"the previous export")
    monkeypatch.setattr(getpass, "getpass", lambda prompt: prompts.append(prompt) or "made-up-export-pass")
    capsys.readouterr()

    main(["export-kdbx", str(path)])

    assert capsys.readouterr().out == "You have no entries to export. Nothing was exported.\n"
    assert prompts == []
    assert path.read_bytes() == b"the previous export"


# Under PM_STORAGE=postgres vault.json is frozen at the import, so an export read from it would look right and quietly
# miss everything saved since. After the import github gets a new password and gitlab is added, in the database only:
# the file holds both, with github's login and tags in order, and the kept versions are left out as on the JSON files.
@pytest.mark.integration
def test_main_export_kdbx_under_postgres_exports_the_databases_vault(set_test_env, postgres_database, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("PM_DATABASE_URL", postgres_database)
    build_vault(monkeypatch)
    main(["db", "import"])
    monkeypatch.setenv("PM_STORAGE", "postgres")
    main(["set", "github", "--password", "test-only-pass-6"])
    main(["set", "gitlab", "--password", "test-only-pass-7"])
    path = tmp_path / "alice.kdbx"
    monkeypatch.setattr(getpass, "getpass", lambda prompt: "made-up-export-pass")
    capsys.readouterr()

    main(["export-kdbx", str(path)])

    assert capsys.readouterr().out == f"Exported your entries to {path}: open it with the export password.\n"
    assert sorted((entry.title, entry.username, entry.password, entry.tags)
                  for entry in PyKeePass(str(path), password="made-up-export-pass").entries) == [
        ("bank", None, "test-only-pass-3", []),
        ("github", "alice@example.com", "test-only-pass-6", ["work", "code"]),
        ("gitlab", None, "test-only-pass-7", []),
    ]


# KeePass accepts an empty password, and pressing Enter at both prompts would pass the comparison: the file would hold
# every password, readable by anyone who gets a copy. Refused at the first prompt, before the repeat.
@pytest.mark.integration
def test_main_export_kdbx_refuses_an_empty_export_password(set_test_env, monkeypatch, tmp_path, capsys):
    build_vault(monkeypatch)
    path, prompts = tmp_path / "alice.kdbx", []
    monkeypatch.setattr(getpass, "getpass", lambda prompt: prompts.append(prompt) or "")
    capsys.readouterr()

    main(["export-kdbx", str(path)])

    assert capsys.readouterr().out == "The export password cannot be empty; nothing was exported.\n"
    assert prompts == ["Export password (not your master password): "]
    assert list(tmp_path.iterdir()) == []


# A path that cannot be written (a directory that does not exist, or a directory given as the file) is an ordinary
# typing mistake: the output names the path as typed and the system's reason, not a traceback about a temp file nobody
# asked for. Nothing is left behind, the temp file included.
@pytest.mark.integration
@pytest.mark.parametrize("name, reason", [("missing/alice.kdbx", "No such file or directory"), ("exports", "Is a directory")])
def test_main_export_kdbx_says_why_the_file_could_not_be_written(set_test_env, monkeypatch, tmp_path, capsys, name, reason):
    build_vault(monkeypatch)
    (tmp_path / "exports").mkdir()
    monkeypatch.setattr(getpass, "getpass", lambda prompt: "made-up-export-pass")
    capsys.readouterr()

    main(["export-kdbx", str(tmp_path / name)])

    assert capsys.readouterr().out == f"Export failed: {tmp_path / name} could not be written ({reason}). Nothing was exported.\n"
    assert [child.name for child in tmp_path.rglob("*")] == ["exports"]
