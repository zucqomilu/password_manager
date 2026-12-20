import builtins
import getpass
import json
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography.fernet import Fernet, InvalidToken
from pykeepass import PyKeePass

from password_manager import storage
from password_manager.cli import main
from password_manager.constants import get_vault
from password_manager.entries import open_entries, seal_entries
from password_manager.rotation import rotate_data_key
from password_manager.user import authenticate_user


# alice, registered and logged in through the CLI on the JSON backend, with github (login and tags) and bank, then
# converted to format 2 the way pm encrypt-labels will: her entries sealed under her own data key and written back.
# The passwords are test placeholders.
def build_format_2_vault(monkeypatch):
    monkeypatch.setattr(builtins, "input", lambda prompt: "y")
    main(["register", "--username", "alice", "--password", "alice_wonderland"])
    main(["login", "--username", "alice", "--password", "alice_wonderland"])
    main(["set", "github", "--password", "test-only-pass-1", "--login", "alice@example.com",
          "--tag", "work", "--tag", "code"])
    main(["set", "bank", "--password", "test-only-pass-2"])
    fernet = Fernet(authenticate_user("alice", "alice_wonderland"))
    storage.save_vault({"alice": seal_entries(storage.load_vault()["alice"], {}, fernet)})
    return fernet


# Every command reads a format-2 user through open_entries() and writes it back through seal_entries(), so it sees
# plain labels and tags as today, while vault.json never holds one: after a get, a list, a set of a new entry, a
# remove of a tag and a delete, alice is still format 2 and no label or tag is anywhere in the file.
@pytest.mark.integration
def test_set_get_list_remove_and_delete_work_on_a_format_2_vault_and_leave_no_label_or_tag_in_plain_text(
        set_test_env, monkeypatch, capsys):
    fernet = build_format_2_vault(monkeypatch)
    capsys.readouterr()

    main(["get", "github", "--show"])
    main(["list"])
    main(["set", "mail", "--password", "test-only-pass-3", "--tag", "home"])
    main(["remove", "github", "--tag", "code"])
    main(["delete", "bank"])
    main(["list"])

    output = capsys.readouterr().out
    assert "Password: test-only-pass-1" in output
    assert "- bank" in output
    assert output.rsplit("Stored labels:", 1)[1].strip().splitlines() == ["- github (with login)", "- mail"]
    text = open(get_vault()).read()
    alice = json.loads(text)["alice"]
    assert alice["format"] == 2
    assert {label: entry["tags"] for label, entry in open_entries(alice, fernet).items()} == {
        "github": ["work"], "mail": ["home"]}
    assert not [name for name in ("github", "bank", "mail", "work", "code", "home") if f'"{name}"' in text]


# A label sealed under another key (a damaged file, say) must stop every command that writes before it writes:
# carrying on would save the vault without that entry, or with it under a new id. The command says the vault cannot
# be read, as for any unreadable vault, and vault.json stays byte for byte what it was, with no backup made.
@pytest.mark.integration
@pytest.mark.parametrize("command", [
    ["set", "mail", "--password", "test-only-pass-3"],
    ["remove", "github", "--tag", "code"],
    ["delete", "github"],
], ids=["set", "remove", "delete"])
def test_a_command_on_a_format_2_vault_whose_label_does_not_decrypt_says_the_vault_is_unreadable_and_writes_nothing(
        set_test_env, monkeypatch, capsys, command):
    build_format_2_vault(monkeypatch)
    vault = storage.load_vault()
    [entry_id, *_] = vault["alice"]["entries"]
    foreign = Fernet(Fernet.generate_key()).encrypt(b"bank").decode()
    storage.save_vault({"alice": {**vault["alice"], "entries": {
        **vault["alice"]["entries"], entry_id: {**vault["alice"]["entries"][entry_id], "label": foreign}}}})
    before = open(get_vault(), "rb").read()
    files = sorted(path.name for path in Path(get_vault()).parent.iterdir())
    capsys.readouterr()

    main(command)

    assert "Failed to load password vault. The vault may be corrupted or unreadable." in capsys.readouterr().out
    assert open(get_vault(), "rb").read() == before
    assert sorted(path.name for path in Path(get_vault()).parent.iterdir()) == files


# Overwriting a password keeps the old one as github__v1, as today, and backs the vault up first. In format 2 the
# version is just another entry, so its label is a token too: neither "github__v1" nor any other name is in
# vault.json, while opening the file gives the old password under github__v1 and the new one under github.
@pytest.mark.integration
def test_overwriting_a_password_keeps_the_old_one_as_an_encrypted_version_entry(set_test_env, monkeypatch):
    fernet = build_format_2_vault(monkeypatch)

    main(["set", "github", "--password", "test-only-pass-4"])

    text = open(get_vault()).read()
    entries = open_entries(json.loads(text)["alice"], fernet)
    assert {label: fernet.decrypt(entry["password"].encode()) for label, entry in entries.items()} == {
        "github": b"test-only-pass-4", "github__v1": b"test-only-pass-1", "bank": b"test-only-pass-2"}
    assert fernet.decrypt(entries["github__v1"]["login"].encode()) == b"alice@example.com"
    assert not [name for name in ("github", "github__v1", "bank") if f'"{name}"' in text]
    assert [path.name for path in Path(get_vault()).parent.iterdir() if path.name.startswith("vault_backup_")]


# The tags are tokens in the file, so pm list --tag filters on the opened entries, never on the stored tokens: a
# token is different each time a tag is sealed, so filtering on tokens would find nothing. github has work and code,
# bank has none; an unknown tag is reported as today.
@pytest.mark.integration
def test_list_tag_filters_a_format_2_vault(set_test_env, monkeypatch, capsys):
    build_format_2_vault(monkeypatch)
    capsys.readouterr()

    main(["list", "--tag", "work"])
    main(["list", "--tag", "work", "code"])
    main(["list", "--tag", "home"])

    assert capsys.readouterr().out.splitlines() == [
        "Stored labels:", "- github (with login)",
        "Stored labels:", "- github (with login)",
        "Stored labels:", "No passwords found with tag 'home'.",
    ]


# pm verify is the way to find which entry is damaged once a command says the vault cannot be read. An entry whose
# label does not decrypt has no name to show, so verify names it by its id, the one thing the file says about it;
# the other entries are still checked and counted.
@pytest.mark.integration
def test_verify_names_a_format_2_entry_whose_label_does_not_decrypt(set_test_env, monkeypatch, capsys):
    build_format_2_vault(monkeypatch)
    vault = storage.load_vault()
    [entry_id, *_] = vault["alice"]["entries"]
    foreign = Fernet(Fernet.generate_key()).encrypt(b"github").decode()
    storage.save_vault({"alice": {**vault["alice"], "entries": {
        **vault["alice"]["entries"], entry_id: {**vault["alice"]["entries"][entry_id], "label": foreign}}}})
    capsys.readouterr()

    main(["verify"])

    assert capsys.readouterr().out == f"1 entries OK\nLabel or tags failed to decrypt: entry {entry_id}\n"


# Two entries that decrypt to the same label make every other command refuse the vault, so verify must say which:
# it names the label (verify shows labels, in your own terminal) and the ids of the entries that share it, in the
# file's order, and counts neither as OK, since only one of them can be the real github.
@pytest.mark.integration
def test_verify_names_format_2_entries_that_decrypt_to_the_same_label(set_test_env, monkeypatch, capsys):
    fernet = build_format_2_vault(monkeypatch)
    vault = storage.load_vault()
    copy = seal_entries({"github": {"password": fernet.encrypt(b"test-only-pass-3").decode()}}, {}, fernet)["entries"]
    storage.save_vault({"alice": {**vault["alice"], "entries": {**vault["alice"]["entries"], **copy}}})
    ids = [entry_id for entry_id, entry in storage.load_vault()["alice"]["entries"].items()
           if fernet.decrypt(entry["label"].encode()) == b"github"]
    capsys.readouterr()

    main(["verify"])

    assert capsys.readouterr().out == (
        f"1 entries OK\nSame label in more than one entry: github (entry {ids[0]}, entry {ids[1]})\n")


# pm rotate-key moves every token of a format-2 user to the new data key: labels and tags as well as passwords and
# logins, or the next command could not open the vault. The entries keep their ids, the old key opens nothing any
# more, no name is in plain text, and pm list works at once with the new key the agent was given.
@pytest.mark.integration
def test_rotate_key_reencrypts_labels_and_tags_of_a_format_2_user(set_test_env, monkeypatch, capsys):
    old = build_format_2_vault(monkeypatch)
    ids = set(storage.load_vault()["alice"]["entries"])

    main(["rotate-key", "--password", "alice_wonderland"])
    capsys.readouterr()
    main(["list"])

    new = Fernet(authenticate_user("alice", "alice_wonderland"))
    text = open(get_vault()).read()
    alice = json.loads(text)["alice"]
    assert set(alice["entries"]) == ids
    assert {label: (new.decrypt(entry["password"].encode()), entry["tags"])
            for label, entry in open_entries(alice, new).items()} == {
        "github": (b"test-only-pass-1", ["work", "code"]), "bank": (b"test-only-pass-2", [])}
    with pytest.raises(InvalidToken):
        open_entries(alice, old)
    assert not [name for name in ("github", "bank", "work", "code") if f'"{name}"' in text]
    assert capsys.readouterr().out.splitlines() == ["Stored labels:", "- github (with login)", "- bank"]


class Interrupted(Exception):
    pass


# A crash during pm rotate-key of a format-2 user, at either point where users.json holds both keys: before the vault
# is saved under the new key, or after it but before users.json keeps only the new key. Login must still work (the
# vault being format 2 must never lock alice out) and give a key that opens her labels and passwords; the rotation is
# finished only when the vault is under the new key, else the pending key stays for a later login or rotation.
@pytest.mark.integration
@pytest.mark.parametrize("crash_at, finished", [("vault save", False), ("final users.json save", True)])
def test_login_after_an_interrupted_rotate_key_of_a_format_2_user_finishes_the_rotation_with_the_pending_key(
        set_test_env, monkeypatch, capsys, crash_at, finished):
    build_format_2_vault(monkeypatch)
    real_save_users, real_save_vault = storage.save_users, storage.save_vault
    saves = []

    def save_users(users):
        saves.append(users)
        if crash_at == "final users.json save" and len(saves) == 2:
            raise Interrupted()
        real_save_users(users)

    def save_vault(vault):
        if crash_at == "vault save":
            raise Interrupted()
        real_save_vault(vault)

    with patch("password_manager.rotation.save_users", save_users), patch.object(storage, "save_vault", save_vault), \
         pytest.raises(Interrupted):
        rotate_data_key("alice", "alice_wonderland")

    main(["login", "--username", "alice", "--password", "alice_wonderland"])
    capsys.readouterr()
    main(["get", "github", "--show"])
    main(["list", "--tag", "work"])

    assert capsys.readouterr().out.splitlines()[-3:] == [
        "Password: test-only-pass-1", "Stored labels:", "- github (with login)"]
    assert ("pending_wrapped_key" not in storage.load_users()["alice"]) == finished


# pm export-kdbx gives the phone plain titles and tags, so a format-2 user's entries are opened first: the KeePass
# file holds github and bank with their logins, passwords and tags, as for an old-format user. Only the export
# password opens it.
@pytest.mark.integration
def test_export_kdbx_exports_a_format_2_vault(set_test_env, monkeypatch, tmp_path):
    build_format_2_vault(monkeypatch)
    monkeypatch.setattr(getpass, "getpass", lambda prompt: "made-up-export-pass")
    path = tmp_path / "alice.kdbx"

    main(["export-kdbx", str(path)])

    database = PyKeePass(str(path), password="made-up-export-pass")
    assert sorted((entry.title, entry.username, entry.password, entry.tags) for entry in database.entries) == [
        ("bank", None, "test-only-pass-2", []),
        ("github", "alice@example.com", "test-only-pass-1", ["work", "code"]),
    ]
