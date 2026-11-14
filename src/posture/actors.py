"""Who is acting, for the ledger."""

from __future__ import annotations

import getpass
import os
import socket


def local_actor() -> str:
    """The OS user. Through the system-mode wrapper, sudo names the operator in SUDO_USER (sudo
    resets the environment, so an operator cannot set it)."""
    operator = os.environ.get("SUDO_USER")
    user = getpass.getuser()
    host = socket.gethostname()
    return f"{operator} as {user}@{host}" if operator and operator != user else f"{user}@{host}"
