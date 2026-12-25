import re
import string
import secrets
import pyperclip
from cryptography.fernet import InvalidToken
from .clipboard import start_clearer
from .constants import clipboard_timeout
from .entries import is_format_2, open_entries, open_entry, seal_entries
from .logger import logger
from .storage import Storage, load_vault, backup_vault, save_vault


def is_versioned_backup(label):
    return re.search(r"__v\d+$", label) is not None


def generate_password(length=16):
    chars = string.ascii_letters + string.digits + string.punctuation
    return ''.join(secrets.choice(chars) for _ in range(length))


# The JSON storage, built from this module's own names at call time so patches of core.load_vault and the others apply
def json_storage():
    return Storage(load_vault=load_vault, save_vault=save_vault, backup_vault=backup_vault)


# The vault as stored and the vault the commands work on: the user's entries keyed by plain label. A format-2 user
# (labels and tags encrypted) is opened in memory only; an old-format vault comes back as the very same object, so
# commands on it behave exactly as before. None when the vault cannot be read, or when the user's labels or tags do
# not decrypt or two of them are the same label: nothing is written then. SessionLocked is not caught here, so it
# still reaches main() and asks for a login. No label, tag or token is logged.
def load_user_vault(store, username, fernet):
    stored = store.load_vault()
    if stored is None:
        return None
    try:
        return stored, ({**stored, username: open_entries(stored[username], fernet)}
                        if is_format_2(stored.get(username, {})) else stored)
    except (InvalidToken, ValueError):
        logger.error("Vault entries could not be opened: a label or tag does not decrypt, or two labels are the same.")
        return None


# The vault to write back: a user who was format 2 when loaded is sealed again (unchanged entries keep their ids and
# tokens), so no label or tag reaches the storage in plain text; anyone else is written as they are.
def sealed_vault(stored, vault, username, fernet):
    return ({**vault, username: seal_entries(vault[username], stored[username]["entries"], fernet)}
            if is_format_2(stored.get(username, {})) else vault)


def save_password(username, label, fernet, password=None, login=None, tags=None, storage=None):
    logger.info(f"Attempting to save password for '{label}'.")

    store = storage or json_storage()
    loaded = load_user_vault(store, username, fernet)
    if loaded is None:
        print("Failed to load password vault. The vault may be corrupted or unreadable.")
        logger.error("Vault loading failed: returned None.")
        return
    stored, vault = loaded

    if username not in vault:
        vault[username] = {}
        
    vault_data = vault[username]
    existing_entry = vault_data.get(label)

    if not existing_entry:
        if not password:
            print(f"Error: Cannot create label '{label}' without a password.")
            logger.warning(f"Attempted to create label '{label}' without a password.")
            return False
        existing_entry = {}

    if "password" in existing_entry and password:
        confirm = input(f"A password for '{label}' already exists. Overwrite? (y/N): ").strip().lower()
        if confirm != 'y':
            logger.info(f"User cancelled overwrite for '{label}'.")
            print("Operation cancelled.")
            return False

        try:
            old_password = fernet.decrypt(vault_data[label]["password"].encode())
            version = 1
            while f"{label}__v{version}" in vault_data:
                version += 1
            versioned_label = f"{label}__v{version}"
            vault_data[versioned_label] = { "password": fernet.encrypt(old_password).decode(),
                                            **({"login": existing_entry["login"]} if "login" in existing_entry else {}) }
            logger.info(f"Overwriting password for '{label}' (backup saved as '{versioned_label}').")
            print(f"Backed up previous password to '{versioned_label}'.")

            store.backup_vault()

        # Only an old password that will not decrypt is reported as a wrong master password;
        # SessionLocked and a failed backup propagate, and either way nothing is saved
        except InvalidToken:
            logger.error(f"Failed to overwrite '{label}' due to incorrect master password.")
            print(f"Error: A password already exists for '{label}', and the provided master password does not match.")
            return False

    if password:
        existing_entry["password"] = fernet.encrypt(password.encode()).decode()
        
    if login:
        existing_entry["login"] = fernet.encrypt(login.encode()).decode()

    if tags:
        existing_entry.setdefault("tags", [])

        for tag in tags:
            if tag not in existing_entry["tags"]:
                existing_entry["tags"].append(tag)

    vault_data[label] = existing_entry
    store.save_vault(sealed_vault(stored, vault, username, fernet))
    
    logger.info(f"Credentials saved for '{label}'.")
    print(f"Saved credentials for '{label}'.")
    
    return True


# A missing clipboard tool must not hide the password: report it and carry on, so --login and --show still print.
# The exception is never printed or logged.
def copy_to_clipboard(label, password):
    try:
        pyperclip.copy(password)
        start_clearer(password, clipboard_timeout())
        logger.info(f"Password for '{label}' has been copied to the clipboard.")
        print(f"Password for '{label}' has been copied to the clipboard.")
    except pyperclip.PyperclipException:
        logger.warning(f"Could not copy the password for '{label}' to the clipboard.")
        print(f"Could not copy the password for '{label}' to the clipboard.")


def get_password(username, label, fernet, show=False, storage=None):
    logger.info(f"Attempting to retrieve password for '{label}'.")
    
    loaded = load_user_vault(storage or json_storage(), username, fernet)
    if loaded is None:
        print("Failed to load password vault. The vault may be corrupted or unreadable.")
        logger.error("Vault loading failed: returned None.")
        return

    vault_data = loaded[1].get(username, {})
    entry = vault_data.get(label)
    
    if entry:
        try:
            decrypted_pw = fernet.decrypt(entry["password"].encode()).decode()
            copy_to_clipboard(label, decrypted_pw)
            
            if "login" in entry:
                login = fernet.decrypt(entry["login"].encode()).decode()
                print(f"Login: {login}")
                
            if show:
                print(f"Password: {decrypted_pw}")
        # Only a damaged entry is reported as such: SessionLocked must reach main() and ask for login
        except InvalidToken:
            logger.warning(f"Failed to decrypt password for '{label}' — possible wrong master password or corrupted data.")
            print("Incorrect master password or data corrupted.")
    else:
        logger.info(f"Label '{label}' not found in vault.")
        print(f"No password found for '{label}'.")


def list_labels(username, fernet, tags=None, storage=None):
    logger.info("Listing all stored password labels.")
    
    loaded = load_user_vault(storage or json_storage(), username, fernet)
    if loaded is None:
        print("Failed to load password vault. The vault may be corrupted or unreadable.")
        logger.error("Vault loading failed: returned None.")
        return

    vault_user = loaded[1].get(username, {})
    if not vault_user:
        logger.warning("No passwords found for this user.")
        print("No passwords found for this user.")
        return

    found = False

    print("Stored labels:")

    for label, entry in vault_user.items():
        if is_versioned_backup(label):
            continue

        if tags and not all(tag in entry.get("tags", []) for tag in tags):
            continue

        try:
            has_login = "login" in entry
            suffix = " (with login)" if has_login else ""
            fernet.decrypt(entry["password"].encode())
            print(f"- {label}{suffix}")
            found = True
        # Only a damaged entry is left out: SessionLocked must reach main(), never shorten the list
        except InvalidToken:
            continue

    if tags is not None and not found:
        if len(tags) == 1:
            print(f"No passwords found with tag '{tags[0]}'.")
        else:
            print(f"No passwords found with tags: {', '.join(tags)}.")


# fernet is needed only for a format-2 user, whose labels and tags must be decrypted and sealed again
def remove_tags(username, label, tags, storage=None, fernet=None):
    store = storage or json_storage()
    loaded = load_user_vault(store, username, fernet)

    if loaded is None:
        print("Failed to load password vault. The vault may be corrupted or unreadable.")
        logger.error("Vault loading failed: returned None.")
        return
    stored, vault = loaded

    if label not in vault[username]:
        print(f"Password label '{label}' not found.")
        logger.warning("Password label '%s' not found.", label)
        return

    entry = vault[username][label]
    existing_tags = entry.get("tags", [])
    removed = False

    for tag in tags:
        if tag in existing_tags:
            existing_tags.remove(tag)
            removed = True

    if not removed:
        return

    if not existing_tags:
        entry.pop("tags", None)

    store.save_vault(sealed_vault(stored, vault, username, fernet))


def decrypts(fernet, token):
    try:
        fernet.decrypt(token.encode())
        return True
    except InvalidToken:
        return False


# Check every entry, versioned backups included, without ever returning or logging a decrypted password or login.
# A format-2 user is opened entry by entry, not through open_entries(), which would refuse the whole user: an entry
# whose label or a tag does not decrypt has no name to give, so it is reported by its random id in bad_label, and
# entries that share a label are reported in same_label (label: ids, in the file's order) and not counted as OK.
def verify_vault(username, fernet, storage=None):
    vault = (storage or json_storage()).load_vault()
    if vault is None:
        return None
    user = vault.get(username, {})
    entries, bad_label, same_label = opened_each(user["entries"], fernet) if is_format_2(user) else (user, [], {})
    bad_password = [label for label, entry in entries.items() if not decrypts(fernet, entry["password"])]
    bad_login = [label for label, entry in entries.items() if "login" in entry and not decrypts(fernet, entry["login"])]
    return {"ok": len(entries.keys() - {*bad_password, *bad_login}), "bad_password": bad_password, "bad_login": bad_login,
            "bad_label": bad_label, "same_label": same_label}


# A format-2 user's entries by plain label, the ids of those whose label or a tag does not decrypt, and the ids of
# entries that share a label (left out of the first, as neither can be told to be the real one)
def opened_each(sealed, fernet):
    opened = {entry_id: opened_or_none(entry, fernet) for entry_id, entry in sealed.items()}
    ids_by_label = {label: [entry_id for entry_id, pair in opened.items() if pair is not None and pair[0] == label]
                    for label in dict.fromkeys(pair[0] for pair in opened.values() if pair is not None)}
    return (dict(pair for pair in opened.values() if pair is not None and len(ids_by_label[pair[0]]) == 1),
            [entry_id for entry_id, pair in opened.items() if pair is None],
            {label: ids for label, ids in ids_by_label.items() if len(ids) > 1})


def opened_or_none(entry, fernet):
    try:
        return open_entry(entry, fernet)
    except InvalidToken:
        return None


# fernet is needed only for a format-2 user, whose labels and tags must be decrypted and sealed again
def delete_label(username, label, storage=None, fernet=None):
    store = storage or json_storage()
    loaded = load_user_vault(store, username, fernet)
    if loaded is None:
        print("Failed to load password vault. The vault may be corrupted or unreadable.")
        logger.error("Vault loading failed: returned None.")
        return
    stored, vault = loaded
    if label not in vault.get(username, {}):
        print(f"Password label '{label}' not found.")
        return
    if input(f"Delete '{label}'? A backup is made first. (y/N): ").strip().lower() != 'y':
        print("Operation cancelled.")
        return
    store.backup_vault()
    store.save_vault(sealed_vault(stored, {**vault, username: {name: entry for name, entry in vault[username].items()
                                                                if name != label}}, username, fernet))
