import pytest, logging, base64
from cryptography.fernet import Fernet
from ..conftest import b64
from password_manager.crypto import wrap_data_key
from password_manager.entries import seal_entries
from password_manager.validate_storage import validate_users, validate_vault, is_valid_base64


# === is_valid_base64 ===


# --- Valid base64 without length check ---
@pytest.mark.unit
def test_is_valid_base64_valid_string():
    assert is_valid_base64(b64(b"hello world"))


# --- Valid base64 with correct expected length ---
@pytest.mark.unit
def test_is_valid_base64_with_correct_length():
    encoded_data = b64(b"1234567890abcdef")
    assert is_valid_base64(encoded_data, expected_decoded_len=16)


# --- Valid base64 but wrong expected length ---
@pytest.mark.unit
def test_is_valid_base64_with_incorrect_length():
    encoded = b64(b"short")
    assert not is_valid_base64(encoded, expected_decoded_len=32)


# --- Invalid base64 string ---
@pytest.mark.unit
def test_is_valid_base64_invalid_string():
    assert not is_valid_base64("this is not base64!!")


# --- Value is not a string ---
@pytest.mark.unit
@pytest.mark.parametrize("bad_type", [None, 12345, [], {}, b"bytes"])
def test_is_valid_base64_wrong_type(bad_type):
    assert not is_valid_base64(bad_type)


# --- Valid base64 with padding ---
@pytest.mark.unit
def test_is_valid_base64_with_padding():
    padded = b64(b"padme")  # 5 bytes with padding
    assert is_valid_base64(padded)


# --- Empty string ---
@pytest.mark.unit
def test_is_valid_base64_empty_string():
    assert is_valid_base64("")


# --- Valid base64 but invalid characters (manipulated) ---
@pytest.mark.unit
def test_is_valid_base64_with_invalid_chars():
    corrupted = b64(b"valid")[:-2] + "!@"  # introduce invalid characters
    assert not is_valid_base64(corrupted)


# === validate_users ===


# --- Valid Case ---
@pytest.mark.unit
def test_validate_users_valid(valid_user):
    assert validate_users(valid_user) is True


# --- Valid v2 (Argon2id + wrapped data key) record ---
@pytest.mark.unit
def test_validate_users_accepts_v2_records(make_v2_user):
    assert validate_users(make_v2_user()) is True


# --- v2 record mid-rotation: the new data key wrapped next to the old one, under the same kdf ---
# rotate_data_key() saves this before it re-encrypts the vault, and login reads it back to finish or undo the rotation
@pytest.mark.unit
def test_validate_users_accepts_a_v2_record_with_a_pending_wrapped_key(make_v2_user):
    users = make_v2_user()
    users["alice"]["pending_wrapped_key"] = wrap_data_key(Fernet.generate_key(), "alice_wonderland", users["alice"]["kdf"])
    assert validate_users(users) is True


# --- v1 records stay valid next to v2 records (mid-migration users.json) ---
@pytest.mark.unit
def test_validate_users_still_accepts_v1_records(make_user, make_v2_user):
    assert validate_users({**make_user(username="alice"), **make_v2_user(username="bob")}) is True


# --- v2 record missing one of its Argon2id parameters ---
@pytest.mark.unit
@pytest.mark.parametrize("param", ["salt", "time_cost", "memory_cost", "parallelism"])
def test_validate_users_rejects_v2_record_missing_kdf_param(caplog, make_v2_user, param):
    users = make_v2_user()
    del users["alice"]["kdf"][param]
    with caplog.at_level(logging.ERROR):
        assert validate_users(users) is False
        assert f"User 'alice' field 'kdf' is missing or invalid: {param}." in caplog.text


# --- v2 record with a present but invalid Argon2id parameter ---
@pytest.mark.unit
@pytest.mark.parametrize("param, value", [
    ("salt", base64.b64encode(b"short").decode()),
    ("salt", "not base64!"),
    ("time_cost", 0),
    ("memory_cost", -1),
    ("parallelism", True),
    ("time_cost", "3"),
    ("unexpected", 1),
])
def test_validate_users_rejects_v2_record_with_invalid_kdf_param_values(caplog, make_v2_user, param, value):
    users = make_v2_user()
    users["alice"]["kdf"][param] = value
    with caplog.at_level(logging.ERROR):
        assert validate_users(users) is False
        assert f"User 'alice' field 'kdf' is missing or invalid: {param}." in caplog.text


# --- v2 record with a missing or an extra top-level field ---
@pytest.mark.unit
@pytest.mark.parametrize("change", [
    lambda record: record.pop("wrapped_key"),
    lambda record: record.update(password="leftover-v1-field"),
], ids=["missing wrapped_key", "extra v1 password field"])
def test_validate_users_rejects_v2_record_with_missing_or_extra_top_level_fields(caplog, make_v2_user, change):
    users = make_v2_user()
    change(users["alice"])
    with caplog.at_level(logging.ERROR):
        assert validate_users(users) is False
        assert "User 'alice' v2 record must have exactly the fields: kdf, version, wrapped_key." in caplog.text


# --- v2 record whose kdf is not a dict ---
@pytest.mark.unit
@pytest.mark.parametrize("kdf", [None, "argon2id", ["salt", "time_cost", "memory_cost", "parallelism"]])
def test_validate_users_rejects_v2_record_whose_kdf_is_not_a_dict(caplog, make_v2_user, kdf):
    users = make_v2_user()
    users["alice"]["kdf"] = kdf
    with caplog.at_level(logging.ERROR):
        assert validate_users(users) is False
        assert "User 'alice' field 'kdf' must be a dict." in caplog.text


# --- v2 record with an invalid wrapped_key ---
@pytest.mark.unit
@pytest.mark.parametrize("wrapped_key", [
    "not base64!",
    base64.b64encode(bytes(71)).decode(),
    base64.urlsafe_b64encode(b"\xfb" * 72).decode(),
    None,
], ids=["not base64", "71 bytes instead of 72", "urlsafe alphabet", "not a string"])
def test_validate_users_rejects_v2_record_with_an_invalid_wrapped_key(caplog, make_v2_user, wrapped_key):
    users = make_v2_user()
    users["alice"]["wrapped_key"] = wrapped_key
    with caplog.at_level(logging.ERROR):
        assert validate_users(users) is False
        assert "User 'alice' field 'wrapped_key' has invalid base64 format." in caplog.text


# --- v2 record with an invalid pending_wrapped_key: the same 72-byte strict base64 as wrapped_key ---
# Login would unwrap it to finish a rotation, so a damaged one is caught on load, never half-used
@pytest.mark.unit
@pytest.mark.parametrize("pending_wrapped_key", [
    "not base64!",
    base64.b64encode(bytes(71)).decode(),
    base64.urlsafe_b64encode(b"\xfb" * 72).decode(),
    None,
], ids=["not base64", "71 bytes instead of 72", "urlsafe alphabet", "not a string"])
def test_validate_users_rejects_a_v2_record_with_an_invalid_pending_wrapped_key(caplog, make_v2_user, pending_wrapped_key):
    users = make_v2_user()
    users["alice"]["pending_wrapped_key"] = pending_wrapped_key
    with caplog.at_level(logging.ERROR):
        assert validate_users(users) is False
        assert "User 'alice' field 'pending_wrapped_key' has invalid base64 format." in caplog.text


# --- Multiple users, one invalid ---
@pytest.mark.unit
def test_validate_users_one_user_invalid(caplog, valid_users):
    valid_users["bob"]["enc_salt"] = "notbase64"
    with caplog.at_level(logging.ERROR):
        assert validate_users(valid_users) is False
        assert "User 'bob' field 'enc_salt' has invalid base64 format." in caplog.text


# --- Top-level structure ---
@pytest.mark.unit
def test_validate_users_not_dict(caplog, not_dict):
    with caplog.at_level(logging.ERROR):
        assert validate_users(not_dict) is False
        assert "Invalid users format: expected dict at top level — got list." in caplog.text


# --- User entry not a dict ---
@pytest.mark.unit
def test_validate_users_user_entry_not_dict(caplog, value_not_dict):
    with caplog.at_level(logging.ERROR):
        assert validate_users(value_not_dict) is False
        assert "User 'alice' has invalid data type: expected dict, got str." in caplog.text


# --- Missing required keys ---
@pytest.mark.unit
@pytest.mark.parametrize("missing_key", ["auth_salt", "enc_salt", "password"])
def test_validate_users_missing_required_key(caplog, valid_user, missing_key):
    del valid_user["alice"][missing_key]
    with caplog.at_level(logging.ERROR):
        assert validate_users(valid_user) is False
        assert f"User 'alice' is missing required fields: {missing_key}." in caplog.text


# --- Extra key ---
@pytest.mark.unit
def test_validate_users_with_extra_key(caplog, valid_user):
    valid_user["alice"]["extra"] = "something"
    with caplog.at_level(logging.ERROR):
        assert validate_users(valid_user) is False
        assert "User 'alice' has unexpected fields: extra." in caplog.text


# --- Invalid base64 format ---
@pytest.mark.unit
def test_validate_users_invalid_base64(caplog, make_user):
    with caplog.at_level(logging.ERROR):
        assert validate_users(make_user(auth_salt=b"!!not-base64!!")) is False
        assert "User 'alice' field 'auth_salt' has invalid base64 format." in caplog.text


# --- Valid base64 but wrong decoded length ---
@pytest.mark.unit
@pytest.mark.parametrize("val", ["auth_salt", "enc_salt", "password"])
def test_validate_users_wrong_decoded_length(caplog, valid_user, val):
    # auth_salt, enc_slat should decode to 16 bytes and password to 32 bytes
    with caplog.at_level(logging.ERROR):
        valid_user["alice"][val] = b64(b"short")
        assert validate_users(valid_user) is False
        assert f"User 'alice' field '{val}' has invalid base64 format." in caplog.text
        valid_user["alice"][val] = b64(b"ThisKeyIsWayTooLong1234567890123456")
        assert validate_users(valid_user) is False
        assert f"User 'alice' field '{val}' has invalid base64 format." in caplog.text


# === validate_vault ===


# --- Valid Case ---
@pytest.mark.unit
def test_validate_vault_valid(valid_vault):
    assert validate_vault(valid_vault) is True


# --- Format 2 next to the old format ---
# Until every user runs pm encrypt-labels, a vault holds both shapes: alice's entries under random ids with their
# label and tags as tokens, bob's {label: entry} as today. Every load and save goes through validate_vault, so it
# must accept both, or a converted user would lock everyone out of the vault.
@pytest.mark.unit
def test_validate_vault_accepts_format_2_and_old_format_users_side_by_side(valid_vault, fernet):
    alice = seal_entries(valid_vault["alice"], {}, fernet)

    assert validate_vault({"alice": alice, "bob": valid_vault["alice"]}) is True


# --- A format-2 entry must keep its label and tags encrypted ---
# The point of format 2 is that no label or tag is in plain text, so a file that has one (a hand edit, a bug, an
# entry without a label) is refused rather than loaded. "work" is itself valid base64, so the check is for a Fernet
# token, not for base64. The log names the entry's id, never what the label or tag says.
@pytest.mark.unit
@pytest.mark.parametrize("change", [
    {"label": None},
    {"label": "github"},
    {"tags": ["work"]},
], ids=["no label", "plain-text label", "plain-text tag"])
def test_validate_vault_refuses_a_format_2_entry_without_a_label_token_or_with_plain_text_tags(
        caplog, valid_vault, fernet, change):
    alice = seal_entries(valid_vault["alice"], {}, fernet)
    [(entry_id, entry), *_] = alice["entries"].items()
    changed = {field: value for field, value in {**entry, **change}.items() if value is not None}

    assert validate_vault({"alice": {**alice, "entries": {**alice["entries"], entry_id: changed}}}) is False
    assert f"Vault entry 'alice:{entry_id}'" in caplog.text
    assert not [word for word in ("github", "work") if word in caplog.text]


# --- A format-2 entry's password and login are checked as in the old format ---
# Sealing keeps the password and login tokens as they are, so a format-2 entry must pass the same checks an
# old-format one does: a broken password or login is refused at load, naming only the entry's id.
@pytest.mark.unit
@pytest.mark.parametrize("change", [
    {"password": "this is not base64!"},
    {"login": "this is not base64!"},
], ids=["password", "login"])
def test_validate_vault_refuses_a_format_2_entry_whose_password_or_login_is_not_base64(
        caplog, valid_vault, fernet, change):
    alice = seal_entries(valid_vault["alice"], {}, fernet)
    [(entry_id, entry), *_] = alice["entries"].items()

    assert validate_vault({"alice": {**alice, "entries": {**alice["entries"], entry_id: {**entry, **change}}}}) is False
    assert f"Vault entry 'alice:{entry_id}' has invalid base64 {next(iter(change))}." in caplog.text


# --- A format-2 user has exactly its format and its entries ---
# Anything else is damage, refused at load rather than half read: a format of 2.0 is not format 2, an entries that is
# not a dict must give False instead of crashing the load, and a field next to the two would be dropped by the next
# save without anyone seeing it.
@pytest.mark.unit
@pytest.mark.parametrize("user", [
    {"format": 2.0, "entries": {}},
    {"format": 2, "entries": []},
    {"format": 2, "entries": "github"},
    {"format": 2, "entries": {}, "note": "left over"},
], ids=["format 2.0", "entries a list", "entries a string", "another field"])
def test_validate_vault_refuses_a_format_2_user_with_a_bad_format_entries_or_other_fields(caplog, user):
    assert validate_vault({"alice": user}) is False
    assert "'alice'" in caplog.text or "'alice:" in caplog.text


# --- Multiple users, one invalid ---
@pytest.mark.unit
def test_validate_vault_multiple_users_one_invalid(caplog, valid_vault_multiple_users):
    valid_vault_multiple_users["bob"]["github"] = { "password": "this is not base64!"}
    with caplog.at_level(logging.ERROR):
        assert validate_vault(valid_vault_multiple_users) is False
        assert "Vault entry 'bob:github' has invalid base64 password." in caplog.text
        

# --- Top-level not dict ---
@pytest.mark.unit
def test_validate_vault_not_dict(caplog, not_dict):
    with caplog.at_level(logging.ERROR):
        assert validate_vault(not_dict) is False
        assert "Vault should be a top-level dictionary, got list." in caplog.text


# --- User entry not dict ---
@pytest.mark.unit
def test_validate_vault_user_entry_not_dict(caplog, value_not_dict):
    with caplog.at_level(logging.ERROR):
        assert validate_vault(value_not_dict) is False
        assert "Vault entry for user 'alice' must be a dict, got str" in caplog.text


# --- Label value not a string ---
@pytest.mark.unit
def test_validate_vault_label_password_value_not_string(caplog, valid_vault):
    valid_vault["alice"]["twitter"]["password"] = 12345
    with caplog.at_level(logging.ERROR):
        assert validate_vault(valid_vault) is False
        assert "Vault entry 'alice:twitter' has invalid base64 password." in caplog.text


# --- Label value not valid base64 ---
@pytest.mark.unit
def test_validate_vault_label_login_value_not_base64(caplog, valid_vault):
    valid_vault["alice"]["github"]["login"] = "!!not-base64!!" 
    with caplog.at_level(logging.ERROR):
        assert validate_vault(valid_vault) is False
        assert "Vault entry 'alice:github' has invalid base64 login." in caplog.text


# --- Valid base64 but wrong type at label level ---
@pytest.mark.unit
def test_validate_vault_label_is_dict(caplog, valid_vault):
    valid_vault["alice"]["github"] = b64(b"nested")
    with caplog.at_level(logging.ERROR):
        assert validate_vault(valid_vault) is False
        assert "Vault entry 'alice:github' must be a dict, got str." in caplog.text


# --- Valid base64 but wrong decoded length ---
@pytest.mark.unit
def test_validate_vault_missing_password(caplog, valid_vault):
    # password should decode to 16 bytes
    with caplog.at_level(logging.ERROR):
        valid_vault["alice"]["github"] = { "login": b64(b"alice_login_name") }
        assert validate_vault(valid_vault) is False
        assert "Vault entry 'alice:github' is missing required 'password' field." in caplog.text


@pytest.mark.unit
def test_validate_vault_with_tags(valid_vault):
    valid_vault["alice"]["github"]["tags"] = ["development", "droppshipping"]

    assert validate_vault(valid_vault) is True


@pytest.mark.unit
@pytest.mark.parametrize("invalid_tags", ["development", 123, {}, ("development",)])
def test_validate_vault_invalid_tags_type(caplog, valid_vault, invalid_tags):
    valid_vault["alice"]["github"]["tags"] = invalid_tags

    with caplog.at_level(logging.ERROR):
        assert validate_vault(valid_vault) is False
        assert (
            "Vault entry 'alice:github' has invalid tags format."
            in caplog.text
        )


@pytest.mark.unit
def test_validate_vault_tags_contain_non_string(caplog, valid_vault):
    valid_vault["alice"]["github"]["tags"] = ["development", 123]

    with caplog.at_level(logging.ERROR):
        assert validate_vault(valid_vault) is False
        assert (
            "Vault entry 'alice:github' has invalid tags format."
            in caplog.text
        )
