"""Helpers for writing credentials and location data with owner-only permissions."""

import json
import os
import tempfile
from pathlib import Path

PRIVATE_FILE_MODE = 0o600
PRIVATE_DIR_MODE = 0o700


def ensure_private_directory(path):
    directory = Path(path)
    directory.mkdir(parents=True, exist_ok=True, mode=PRIVATE_DIR_MODE)
    os.chmod(directory, PRIVATE_DIR_MODE)
    return directory


def protect_private_file(path):
    file_path = Path(path)
    if file_path.exists():
        os.chmod(file_path, PRIVATE_FILE_MODE)
    return file_path


def _atomic_write(path, writer):
    file_path = Path(path)
    file_path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_path = tempfile.mkstemp(prefix=f".{file_path.name}.", dir=file_path.parent)
    fd_open = True
    try:
        os.fchmod(fd, PRIVATE_FILE_MODE)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd_open = False
            writer(handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, file_path)
        os.chmod(file_path, PRIVATE_FILE_MODE)
    except BaseException:
        if fd_open:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(temporary_path)
        except FileNotFoundError:
            pass
        raise
    return file_path


def write_private_json(path, value, *, indent=None):
    """Atomically write JSON without exposing a partial credential or report file."""
    return _atomic_write(path, lambda handle: json.dump(value, handle, indent=indent))


def write_private_text(path, content):
    """Atomically write text with owner-only permissions."""
    return _atomic_write(path, lambda handle: handle.write(content))
