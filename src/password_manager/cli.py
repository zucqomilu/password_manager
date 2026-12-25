import argparse
import getpass
import importlib.util
import argcomplete
from cryptography.fernet import InvalidToken
from .logger import logger
from .memory import harden_process
from .user import register_user, authenticate_user
from .core import save_password, get_password, list_labels, generate_password, remove_tags, verify_vault, delete_label, is_versioned_backup, load_user_vault
from .session import SessionLocked, load_session, save_session, clear_session
from .postgres_storage import DatabaseUnreachable, export_json, import_json, verify_import
from .rotation import RotationAborted, rotate_data_key
from .conversion import ConversionAborted, encrypt_labels
from .passwd import PasswordChangeAborted, change_master_password
from .kdbx import export_kdbx
from .entries import is_format_2, open_entries
from .storage import get_storage, load_users, load_vault

# Tab-completion for label arguments. Old-format labels are plain text in vault.json, read without decrypting and
# without touching the session or users.json. A format-2 user's labels are tokens: only when the vault has one is the
# session asked, and only the logged-in user's labels are decrypted, in memory, as candidates (each decryption counts
# as activity for the agent's TTL, as pm get does). A damaged vault (None) offers nothing; completion never saves.
def complete_labels(**kwargs):
    return list(dict.fromkeys(label for entries in readable_users(load_vault() or {}).values() for label in entries
                              if not is_versioned_backup(label)))

# The vault as completion may show it: old-format users as they are, the logged-in user opened if in format 2, and
# any other format-2 user left out, since this session has no key for them
def readable_users(vault):
    session = load_session() if any(map(is_format_2, vault.values())) else None
    return {username: opened_for_completion(user, session[1]) if is_format_2(user) else user
            for username, user in vault.items() if not is_format_2(user) or (session and session[0] == username)}

# A session that locks mid-Tab (the TTL running out), a label under another key or two entries with one label: the
# user's candidates are dropped instead. Tab never prompts or prints, and completion never saves, so nothing is lost.
def opened_for_completion(user, cipher):
    try:
        return open_entries(user, cipher)
    except (SessionLocked, InvalidToken, ValueError):
        return {}

# Tab-completion for --tag, through readable_users() as for labels: old-format tags are plain text and never
# decrypted, a format-2 user's only the logged-in user's, through the session.
# A damaged vault (None) offers nothing; that is safe because completion never saves.
def complete_tags(**kwargs):
    return list(dict.fromkeys(tag for entries in readable_users(load_vault() or {}).values()
                              for entry in entries.values() for tag in entry.get("tags", [])))

# Tab-completion for remove's --tag: only the tags of the label already typed on the command line, found by its
# plain (or, for a format-2 user, decrypted) label
def complete_label_tags(parsed_args, **kwargs):
    return list(dict.fromkeys(tag for entries in readable_users(load_vault() or {}).values()
                              for tag in entries.get(parsed_args.label, {}).get("tags", [])))

# Tab-completion for arguments that must not suggest anything (new labels, passwords, logins, usernames), instead of file names
def no_completions(**kwargs):
    return []

# pm db import reads the JSON files whatever PM_STORAGE says, and only reads them; the user's entries are then checked
# with their session, the only data key this process can use
def import_to_postgres(username, fernet):
    users, vault = load_users(), load_vault()
    if users is None or vault is None:
        print(f"Import failed: {'users.json' if users is None else 'vault.json'} could not be read (see vault.log); "
              "nothing was imported")
        return
    try:
        import_json(users, vault)
    except ValueError as e:
        print(f"Import failed: {e}")
        return
    # Format-2 entries are counted without decrypting: only the logged-in user's labels could be, so an entry and a
    # kept version cannot be told apart for everyone
    labels = [label for user in vault.values() if not is_format_2(user) for label in user]
    versions = sum(map(is_versioned_backup, labels))
    encrypted = sum(len(user["entries"]) for user in vault.values() if is_format_2(user))
    print(f"Imported into Postgres: {len(users)} users, {len(labels) - versions} entries, {versions} kept versions"
          + (f", {encrypted} encrypted entries" if encrypted else ""))
    problems = verify_import(vault, username, fernet)
    checked = len(open_entries(vault.get(username, {}), fernet))
    print(f"Verified {username}'s entries: {checked - len(problems)} of {checked} decrypt identically from Postgres")
    for label in problems:
        print(f"Differs in Postgres: {label}")
    if problems:
        print("Keep using the JSON files (leave PM_STORAGE unset); users.json and vault.json are unchanged")

# pm db export: the database's vault and the users as users.json holds them, into a directory without either file
def export_from_postgres(directory):
    users = load_users()
    if users is None:
        print("Export failed: users.json could not be read (see vault.log); nothing was exported")
        return
    try:
        export_json(directory, users)
    except ValueError as e:
        print(f"Export failed: {e}")
        return
    print(f"Exported users.json and vault.json to {directory}")

def build_parser():
    parser = argparse.ArgumentParser(description="Password Manager CLI")
    subparsers = parser.add_subparsers(dest='command')

    # === REGISTER ===
    register_parser = subparsers.add_parser('register', help='Register a new user')
    register_parser.add_argument('--username', help='Username for registration').completer = no_completions
    register_parser.add_argument('--password', help='Master password (optional for scripting)').completer = no_completions

    # === LOGIN ===
    login_parser = subparsers.add_parser('login', help='Login as an existing user')
    login_parser.add_argument('--username', help='Username for login').completer = no_completions
    login_parser.add_argument('--password', help='Master password (optional for scripting)').completer = no_completions

    # === LOGOUT ===
    subparsers.add_parser('logout', help='Log out and clear session')

    # === GENERATE ===
    gen_parser = subparsers.add_parser('generate', help='Generate and store a password')
    gen_parser.add_argument('label', help='Label for the password').completer = no_completions
    gen_parser.add_argument('--length', type=int, default=16, help='Password length')
    gen_parser.add_argument('--login', help='Optional login/email/username to associate with password').completer = no_completions

    # === SET ===
    set_parser = subparsers.add_parser('set', help='Set password/login for a label')
    set_parser.add_argument('label', help='Label to set credentials for').completer = complete_labels
    set_parser.add_argument('--password', help='Password to set (optional)').completer = no_completions
    set_parser.add_argument('--login', help='Login (email/username) to set (optional)').completer = no_completions
    set_parser.add_argument('--tag', action='append', dest='tags', help='Tag to add to the label').completer = complete_tags

    # === GET ===
    get_parser = subparsers.add_parser('get', help='Get a password by label')
    get_parser.add_argument('label').completer = complete_labels
    get_parser.add_argument('--show', action='store_true', help='Show password in terminal')

    # === REMOVE ===
    remove_parser = subparsers.add_parser('remove',help='Remove tags from a password label')
    remove_parser.add_argument('label', help='Label to remove tags from').completer = complete_labels
    remove_parser.add_argument('--tag', nargs='+', dest='tags', required=True, help='Tags to remove from the label').completer = complete_label_tags

    # === DELETE ===
    delete_parser = subparsers.add_parser('delete', help='Delete a password label (its versions are kept)')
    delete_parser.add_argument('label', help='Label to delete').completer = complete_labels

    # === LIST ===
    list_parser = subparsers.add_parser('list', help='List all saved password labels')
    list_parser.add_argument('--tag', nargs='+', dest='tags', help='Only list labels with these tags').completer = complete_tags

    # === VERIFY ===
    subparsers.add_parser('verify', help='Check that every entry in the vault decrypts')

    # === ROTATE KEY ===
    rotate_parser = subparsers.add_parser('rotate-key', help='Encrypt every password under a new data key (asks for the master password)')
    rotate_parser.add_argument('--password', help='Master password (optional for scripting)').completer = no_completions

    # === ENCRYPT LABELS ===
    subparsers.add_parser('encrypt-labels', help='Encrypt the labels and tags of your entries (asks first; a backup is made)')

    # === PASSWD ===
    # No flag for the new password: it would stay in the shell history and in /proc/<pid>/cmdline, and a confirmation
    # means nothing without a prompt to mistype at
    passwd_parser = subparsers.add_parser('passwd', help='Change your master password (asks for the current one, then the new one twice)')
    passwd_parser.add_argument('--password', help='Current master password (optional for scripting)').completer = no_completions

    # === EXPORT KDBX ===
    # No flag for the export password, as for passwd's new one: it would stay in the shell history and in
    # /proc/<pid>/cmdline
    export_kdbx_parser = subparsers.add_parser('export-kdbx', help='Write your entries to a KeePass file locked by a separate export password')
    export_kdbx_parser.add_argument('path', help='The .kdbx file to write (replaced if it exists)')

    # === DB ===
    db_parser = subparsers.add_parser('db', help='Move the vault between the JSON files and Postgres')
    db_subparsers = db_parser.add_subparsers(dest='db_command', required=True)
    db_subparsers.add_parser('import', help='Copy users.json and vault.json into an empty Postgres database')
    db_export_parser = db_subparsers.add_parser('export', help='Write the Postgres vault and users.json into a directory')
    db_export_parser.add_argument('directory', help='Directory without users.json or vault.json')

    # === COMPLETION ===
    subparsers.add_parser('completion', help='Print the bash completion script')

    return parser

# How to reach the passwords without the database: the JSON files, unless vault.json (frozen at pm db import) no longer
# decrypts with the session's key because pm rotate-key ran under Postgres since then
def json_fallback_advice(username, fernet):
    result = verify_vault(username, fernet)
    return ("vault.json is under an older data key (pm rotate-key ran after pm db import), so the JSON files cannot stand in\n"
            "for the database. Start the database and run pm db export to get JSON files under the current key."
            if result and (result["bad_password"] or result["bad_login"]) else
            "To use the JSON files instead, run pm with PM_STORAGE unset. vault.json holds the vault as of pm db import;\n"
            "changes made under Postgres since then are only in the database.")

# pm verify's lines for the entries that did not decrypt
def print_decrypt_failures(result):
    for label in result["bad_password"]:
        print(f"Password failed to decrypt: {label}")
    for label in result["bad_login"]:
        print(f"Login failed to decrypt: {label}")
    # A format-2 entry whose label or a tag does not decrypt is named by its random id, which says nothing about it
    for entry_id in result["bad_label"]:
        print(f"Label or tags failed to decrypt: entry {entry_id}")
    for label, entry_ids in result["same_label"].items():
        print(f"Same label in more than one entry: {label} ({', '.join(f'entry {entry_id}' for entry_id in entry_ids)})")

def run_command(parser, args, username, fernet):
    if args.command == 'generate':
        pwd = generate_password(args.length)
        if save_password(username, args.label, fernet, password=pwd, login=args.login, storage=get_storage()):
            logger.info(f"Generated new password for '{args.label}' with length {args.length}.")
            print(f"Generated password: {pwd}")
    elif args.command == "set":
        if not args.password and not args.login and not args.tags:
            logger.error(f"You must run with eather args --password or --login or --tags.")
            print("Error: You must specify at least --password or --login or --tags.")
            return
        save_password(username, args.label, fernet, password=args.password, login=args.login, tags=args.tags, storage=get_storage())
    elif args.command == 'get':
        get_password(username, args.label, fernet, show=args.show, storage=get_storage())
    elif args.command == 'remove':
        remove_tags(username, args.label, tags=args.tags, storage=get_storage(), fernet=fernet)
    elif args.command == 'delete':
        delete_label(username, args.label, storage=get_storage(), fernet=fernet)
    elif args.command == 'list':
        list_labels(username, fernet, tags=args.tags, storage=get_storage())
    elif args.command == 'verify':
        result = verify_vault(username, fernet, storage=get_storage())
        if result is None:
            print("Failed to load password vault. The vault may be corrupted or unreadable.")
            return
        print(f"{result['ok']} entries OK")
        print_decrypt_failures(result)
    elif args.command == 'rotate-key':
        # The master password is asked again even with a live session: the session holds the data key, not the
        # password, and the password is what wraps the new key
        try:
            rotate_data_key(username, args.password or getpass.getpass("Master password: "), storage=get_storage())
        except ValueError as e:
            print(f"Rotation failed: {e} Nothing was changed.")
            return
        except RotationAborted as e:
            print(f"Rotation aborted: {e}")
            return
        except InvalidToken:
            print("Rotation failed: some entries do not decrypt with your key. Nothing was changed.")
            print_decrypt_failures(verify_vault(username, fernet, storage=get_storage()))
            return
        print("Data key rotated: every password and login is now encrypted under a new key.")
    elif args.command == 'encrypt-labels':
        # Only "y" goes on, as for pm delete; the session's key seals the labels, so no password is asked for
        if input("Encrypt the labels and tags of your entries? A backup is made first. (y/N): ").strip().lower() != 'y':
            print("Nothing was converted.")
            return
        try:
            encrypt_labels(username, fernet, get_storage())
        except ConversionAborted as e:
            print(f"Conversion aborted: {e}")
            return
        print("Labels and tags encrypted. Backups and exports made before this still show them in plain text.")
    elif args.command == 'passwd':
        # Asked again even with a live session, as for rotate-key: the agent holds the data key, not the password.
        # A new password that differs from its confirmation is refused before any check, backup or write.
        # The data key stays the same, so the session is left as it is: the agent's key is still the right one.
        current = args.password or getpass.getpass("Current master password: ")
        new = getpass.getpass("New master password: ")
        if new != getpass.getpass("Repeat the new master password: "):
            print("The new passwords do not match; nothing was changed.")
            return
        try:
            change_master_password(username, current, new)
        except ValueError as e:
            print(f"Password change failed: {e} Nothing was changed.")
            return
        except PasswordChangeAborted as e:
            print(f"Password change aborted: {e}")
            return
        print("Master password changed: log in with the new one from now on.")
    elif args.command == 'export-kdbx':
        # Checked without importing it, before the vault is loaded or a password is asked for
        if importlib.util.find_spec("pykeepass") is None:
            print("pm export-kdbx needs pykeepass, which is not installed; nothing was exported.\n"
                  "Install pm with its kdbx extra, or under pipx run: "
                  "pipx inject password_manager pykeepass==4.2.0")
            return
        # Loaded before the prompts, so an unreadable vault or an unreachable database is reported first. A format-2
        # user is opened here (labels and tags decrypted in memory only), so the file gets plain titles and tags; one
        # whose labels do not open counts as unreadable and nothing is written.
        loaded = load_user_vault(get_storage(), username, fernet)
        if loaded is None:
            print("Failed to load password vault. The vault may be corrupted or unreadable. Nothing was exported.")
            return
        vault = loaded[1]
        # Versions are never exported, so a user with nothing else (or nothing at all) would get an empty file, written
        # over any good export already there
        if all(is_versioned_backup(label) for label in vault.get(username, {})):
            print("You have no entries to export. Nothing was exported.")
            return
        # Asked twice and compared before anything is decrypted or written: a file locked by a mistyped password
        # could never be opened
        export_password = getpass.getpass("Export password (not your master password): ")
        # KeePass would accept it, and the file would then be readable by anyone who gets a copy
        if not export_password:
            print("The export password cannot be empty; nothing was exported.")
            return
        if export_password != getpass.getpass("Repeat the export password: "):
            print("The export passwords do not match; nothing was exported.")
            return
        # Only the logged-in user's entries are passed on, so no other user's labels can reach the file
        try:
            export_kdbx(args.path, vault.get(username, {}), fernet, export_password)
        # A missing directory, no permission, a full disk: the file is renamed into place last, so nothing changed
        except OSError as error:
            print(f"Export failed: {args.path} could not be written ({error.strerror}). Nothing was exported.")
            return
        except InvalidToken:
            print("Export failed: some entries do not decrypt with your key. Nothing was exported.")
            print_decrypt_failures(verify_vault(username, fernet, storage=get_storage()))
            return
        print(f"Exported your entries to {args.path}: open it with the export password.")
    elif args.command == 'db' and args.db_command == 'import':
        import_to_postgres(username, fernet)
    elif args.command == 'db':
        export_from_postgres(args.directory)
    else:
        parser.print_help()

def main(argv=None):
    # First, before any prompt or key: the master password typed at login or register, the data key it unwraps and
    # every decrypted password then live in a process that writes no core file and other processes cannot read
    harden_process()
    parser = build_parser()
    argcomplete.autocomplete(parser, always_complete_options=False)
    args = parser.parse_args(argv)

    # === REGISTER USER ===
    if args.command == 'register':
        username = args.username or input("Choose a username: ").strip()
        password = args.password or getpass.getpass("Choose a master password: ")
        if register_user(username, password):
            print("Registration successful.")
        return

    # === LOGIN USER ===
    if args.command == 'login' or args.command is None:
        username = args.username or input("Username: ").strip()
        password = args.password or getpass.getpass("Master password: ")
        try:
            fernet_key = authenticate_user(username, password)
            save_session(username, fernet_key)
            print(f"Login successful. Welcome, {username}!")
        except ValueError as e:
            print(f"Login failed: {e}")
            return
        except DatabaseUnreachable:
            logger.error("Could not reach the Postgres database to finish a pending key rotation.")
            print("Login failed: could not reach the Postgres database; a key rotation is unfinished and needs it to finish.\n"
                  "Nothing was changed; start the database and log in again.")
            return

    # === LOGOUT USER ===
    if args.command == "logout":
        clear_session()
        return

    # === PRINT COMPLETION SCRIPT ===
    # use_defaults=False drops bash's "-o default", which would fall back to file names
    # wherever pm deliberately offers nothing (passwords, logins, new labels)
    if args.command == "completion":
        print(argcomplete.shellcode(["pm"], use_defaults=False))
        return

    # === LOAD SESSION ===
    session = load_session()
    if not session:
        print("You are not logged in. Please run `login` first.")
        return

    username, fernet = session

    # A key lost mid-command (expired, or a logout elsewhere) ends it with a login prompt, never a traceback.
    # The core functions never save a half-done change, so nothing is left partly written.
    try:
        run_command(parser, args, username, fernet)
    except SessionLocked:
        logger.warning("Session expired during a command.")
        print("Your session has expired. Please run `login` and try again.")
    except DatabaseUnreachable:
        logger.error("Could not reach the Postgres database.")
        print("Could not reach the Postgres database; nothing was read or changed.")
        print(json_fallback_advice(username, fernet))
