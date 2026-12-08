"""Cross-platform dedicated app-window launcher with clean browser fallback."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import webbrowser


def _find_chromium_app_browser() -> str | None:
    if sys.platform == "win32":
        candidates = [
            os.path.join(os.environ.get("ProgramFiles(x86)", ""), "Microsoft", "Edge", "Application", "msedge.exe"),
            os.path.join(os.environ.get("ProgramFiles", ""), "Microsoft", "Edge", "Application", "msedge.exe"),
            os.path.join(os.environ.get("ProgramFiles", ""), "Google", "Chrome", "Application", "chrome.exe"),
            os.path.join(os.environ.get("ProgramFiles(x86)", ""), "Google", "Chrome", "Application", "chrome.exe"),
            os.path.join(os.environ.get("LocalAppData", ""), "Google", "Chrome", "Application", "chrome.exe"),
            os.path.join(os.environ.get("ProgramFiles", ""), "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
        ]
        for c in candidates:
            if c and os.path.isfile(c):
                return c
        for exe in ("msedge", "chrome", "brave"):
            found = shutil.which(exe)
            if found:
                return found
    elif sys.platform == "darwin":
        candidates = [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        ]
        for c in candidates:
            if os.path.isfile(c):
                return c
    else:
        for exe in ("google-chrome", "chromium", "chromium-browser", "microsoft-edge", "brave-browser"):
            found = shutil.which(exe)
            if found:
                return found
    return None


def launch_ui_window(url: str) -> str:
    """Open the Drive Sentinel UI in a standalone app window if possible, else default browser."""
    browser = _find_chromium_app_browser()
    if browser:
        try:
            args = [browser, f"--app={url}", "--window-size=1360,880"]
            kwargs: dict = {
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
                "stdin": subprocess.DEVNULL,
            }
            if sys.platform == "win32":
                kwargs["creationflags"] = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
            else:
                kwargs["start_new_session"] = True
            subprocess.Popen(args, **kwargs)
            return f"app-window ({os.path.basename(browser)})"
        except Exception:
            pass

    webbrowser.open(url, new=1)
    return "default browser"
