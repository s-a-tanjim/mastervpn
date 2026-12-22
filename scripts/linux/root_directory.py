"""Directories that root's lab scripts write to and run programs from."""
import os
from pathlib import Path
import stat
import sys


def claim(path, create=True):
    """`path`, made if `create`, once no other user can have put anything in it."""
    path = Path(path)
    if create:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            path.mkdir(mode=0o755)
        except FileExistsError:
            pass
    try:
        found = os.lstat(path)
    except FileNotFoundError:
        return path
    if not stat.S_ISDIR(found.st_mode) or found.st_uid != 0 or found.st_mode & 0o022:
        sys.exit(f"{path} must be a directory of root's that no one else can write to")
    return path
