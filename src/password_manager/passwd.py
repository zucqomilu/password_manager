from .storage import backup_users, load_users, save_users
from .user import authenticate_user


# Change username's master password: the same data key re-wrapped under the new password, the vault untouched.
# The current password is checked exactly as at login, before anything is backed up or written; a wrong one raises
# login's ValueError.
def change_master_password(username, current_password, new_password):
    authenticate_user(username, current_password)
