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
    # Root's, as only root runs these scripts; their tests run as anybody.
    if not stat.S_ISDIR(found.st_mode) or found.st_uid != os.geteuid() or found.st_mode & 0o022:
        sys.exit(f"{path} must be a directory of root's that no one else can write to: look at it, then delete it")
    return path
