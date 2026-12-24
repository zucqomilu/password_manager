import builtins
import json
import os

import psycopg
import pytest
from cryptography.fernet import Fernet

from password_manager import postgres_storage, storage
from password_manager.cli import main
from password_manager.constants import get_vault
from password_manager.conversion import ConversionAborted, encrypt_labels
from password_manager.entries import open_entries
from password_manager.storage import Storage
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


# save_vault() returns silently when validation refuses a vault, so the conversion is read back before it counts.
# First a save that writes nothing, as a refused one would: the read-back shows alice unconverted, which is reported,
# and vault.json is byte for byte as it was. Then the real save: alice reads back in format 2, and every entry opens
# to the same label, password and login tokens and tags as before.
@pytest.mark.integration
def test_encrypt_labels_reads_the_vault_back_and_every_entry_matches_or_reports_that_nothing_changed(set_test_env,
                                                                                                    monkeypatch):
    fernet = build_vault(monkeypatch)
    entries = storage.load_vault()["alice"]
    before = open(get_vault(), "rb").read()
    refusing = Storage(load_vault=storage.load_vault, save_vault=lambda vault: None, backup_vault=storage.backup_vault)

    with pytest.raises(ConversionAborted, match=r"^the vault did not take the conversion; nothing was changed$"):
        encrypt_labels("alice", fernet, refusing)
    assert open(get_vault(), "rb").read() == before

    encrypt_labels("alice", fernet, storage.get_storage())
    assert storage.load_vault()["alice"]["format"] == 2
    assert open_entries(storage.load_vault()["alice"], fernet) == {
        label: {**entry, "tags": entry.get("tags", [])} for label, entry in entries.items()}


# pm encrypt-labels changes how the whole vault is stored, so it asks first and only "y" converts: on "n" vault.json
# is byte for byte as it was and no backup is made. On "y" alice is converted and every entry opens as before.
@pytest.mark.integration
def test_main_encrypt_labels_asks_for_confirmation_and_converts_nothing_on_no(set_test_env, monkeypatch, capsys):
    fernet = build_vault(monkeypatch)
    entries = storage.load_vault()["alice"]
    before = open(get_vault(), "rb").read()
    files = sorted(os.listdir(set_test_env))
    prompts = []
    answers = iter(["n", "y"])
    monkeypatch.setattr(builtins, "input", lambda prompt: prompts.append(prompt) or next(answers))
    capsys.readouterr()

    main(["encrypt-labels"])
    assert capsys.readouterr().out == "Nothing was converted.\n"
    assert open(get_vault(), "rb").read() == before
    assert sorted(os.listdir(set_test_env)) == files

    main(["encrypt-labels"])
    assert capsys.readouterr().out.endswith(
        "Labels and tags encrypted. Backups and exports made before this still show them in plain text.\n")
    assert open_entries(storage.load_vault()["alice"], fernet) == {
        label: {**entry, "tags": entry.get("tags", [])} for label, entry in entries.items()}
    assert prompts == ["Encrypt the labels and tags of your entries? A backup is made first. (y/N): "] * 2


# encrypt_labels()'s refusals are messages, not tracebacks. Run a second time, after alice was converted, the
# refusal is printed as it is, and vault.json and the data dir (no new backup) are left exactly as they were.
@pytest.mark.integration
def test_main_encrypt_labels_prints_encrypt_labels_refusal_and_writes_nothing(set_test_env, monkeypatch, capsys):
    fernet = build_vault(monkeypatch)
    encrypt_labels("alice", fernet, storage.get_storage())
    before = open(get_vault(), "rb").read()
    files = sorted(os.listdir(set_test_env))
    capsys.readouterr()

    main(["encrypt-labels"])

    assert capsys.readouterr().out == "Conversion aborted: 'alice' is already converted; nothing was changed\n"
    assert open(get_vault(), "rb").read() == before
    assert sorted(os.listdir(set_test_env)) == files


# Under PM_STORAGE=postgres the database's vault is converted, after pm db import: alice reads back from Postgres in
# format 2 with every entry as before, and her rows are gone from the old tables, so no plain label is left there;
# save_vault() moves them in one transaction. The backup is a JSON copy of the database's vault, and vault.json
# (frozen since the import) is byte for byte as it was.
@pytest.mark.integration
def test_main_encrypt_labels_under_pm_storage_postgres_converts_the_databases_vault_in_one_transaction(
        set_test_env, postgres_database, monkeypatch, capsys):
    monkeypatch.setenv("PM_DATABASE_URL", postgres_database)
    fernet = build_vault(monkeypatch)
    main(["db", "import"])
    monkeypatch.setenv("PM_STORAGE", "postgres")
    entries = postgres_storage.load_vault()["alice"]
    before = open(get_vault(), "rb").read()
    capsys.readouterr()

    main(["encrypt-labels"])

    out = capsys.readouterr().out
    assert out.endswith("Labels and tags encrypted. Backups and exports made before this still show them in plain text.\n")
    assert open_entries(postgres_storage.load_vault()["alice"], fernet) == {
        label: {**entry, "tags": entry.get("tags", [])} for label, entry in entries.items()}
    with psycopg.connect(postgres_database) as connection:
        old_rows = [connection.execute(f"SELECT count(*) FROM {table} WHERE username = 'alice'").fetchone()[0]
                    for table in ("entries", "tags", "password_history")]
        sealed = connection.execute("SELECT count(*) FROM sealed_entries WHERE username = 'alice'").fetchone()[0]
    assert old_rows == [0, 0, 0]
    assert sealed == 3
    assert open(get_vault(), "rb").read() == before
    backup = out.split("Created backup: ")[1].splitlines()[0]
    assert json.loads(open(backup).read())["alice"] == entries
