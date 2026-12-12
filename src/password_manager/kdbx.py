from dataclasses import dataclass, field

from .core import is_versioned_backup


# A KeePass entry before it is written. The password is plain text, so it is left out of repr(): a stray print, log
# line or test failure shows the title and username, never the password.
@dataclass(frozen=True)
class KdbxEntry:
    title: str
    username: str
    password: str = field(repr=False)
    tags: tuple[str, ...] = ()


# One user's entries as KeePass entries: the label as the title, the login as the username ("" when there is none)
# and the password, decrypted through the session's cipher (the agent, as for pm get --show), with its tags in order
# (plain text in the vault already). __vN versions are pm's own restore copies and are never decrypted. Pure: nothing
# is written, logged or printed, so the caller decides whether a file is made.
def kdbx_entries(entries, fernet):
    return [KdbxEntry(title=label,
                      username=fernet.decrypt(entry["login"].encode()).decode() if "login" in entry else "",
                      password=fernet.decrypt(entry["password"].encode()).decode(),
                      tags=tuple(entry.get("tags", [])))
            for label, entry in entries.items() if not is_versioned_backup(label)]
