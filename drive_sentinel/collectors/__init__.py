"""Platform collector factory."""

from __future__ import annotations

import sys

from .base import BaseCollector


def create_collector() -> BaseCollector:
    """Instantiate the native collector for the current OS."""
    if sys.platform == "win32":
        from .windows import WindowsCollector

        return WindowsCollector()
    if sys.platform.startswith("linux"):
        from .linux import LinuxCollector

        return LinuxCollector()
    if sys.platform == "darwin":
        from .macos import MacOSCollector

        return MacOSCollector()
    raise RuntimeError(f"Unsupported platform: {sys.platform}")
