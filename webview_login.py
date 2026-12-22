"""Standalone webview helper for OAuth-based Webtoon login.

Run as a subprocess by main.py so pywebview's native GUI loop doesn't conflict
with Tkinter's main loop. Writes a JSON result to the path passed in argv.
"""
from __future__ import annotations

import json
import sys
import time
import urllib.parse

# Start at Webtoon's login entry point. It sets the short-lived authorization
# state/cookies that account.webtoon.com needs; opening /gw/login/method
# directly without them redirects to the "login expired" error page.
LOGIN_URL = (
    "https://www.webtoons.com/member/login"
    "?returnUrl=https%3A%2F%2Fwww.webtoons.com%2Fen%2F"
)
# Bare API root returns a JSON "malformed URL" error; robots.txt is the same
# host/domain (so .naver.com cookies are visible) but is a plain text page.
NAVER_COOKIE_URL = "https://global.apis.naver.com/robots.txt"
TIMEOUT_SECONDS = 300
NEEDED_COOKIES = ("NEO_SES", "NEO_CHK")
LOGIN_SETTLE_SECONDS = 2.0
COOKIE_RECHECK_INTERVAL = 8.0


def is_webtoon_host(url: str) -> bool:
    try:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
    except Exception:
        return False
    return host == "webtoon.com" or host.endswith(".webtoon.com") or \
        host == "webtoons.com" or host.endswith(".webtoons.com")


def is_login_flow_page(url: str) -> bool:
    """True while still inside the Webtoon/WAC login flow."""
    try:
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").lower()
        path = (parsed.path or "").lower()
    except Exception:
        return False
    if "/login/complete" in path or "/login/success" in path:
        return False
    if host == "account.webtoon.com":
        return (
            any(part in path for part in ("/login", "/signin", "/register"))
            or path.endswith("/authorize")
        )
    if host == "webtoon.com" or host.endswith(".webtoon.com") or \
            host == "webtoons.com" or host.endswith(".webtoons.com"):
        # /member/login is the entry point and /member/wac/callback exchanges
        # the OAuth code for the real Webtoon session. Do not collect cookies
        # or bounce to the Naver page until that callback has completed.
        return "/member/login" in path or "/member/wac/callback" in path
    return False


def is_naver_host(url: str) -> bool:
    try:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
    except Exception:
        return False
    return host == "naver.com" or host.endswith(".naver.com")


def fix_gtk_screen_resolution() -> None:
    """Work around blank WebKitGTK pages on Linux desktops without XSettings.

    GTK3 can report a screen resolution of -1 on Wayland compositors such as
    niri/sway when no XSettings daemon sets the DPI. WebKitGTK then computes a
    negative devicePixelRatio (-1/96), making the CSS viewport negative and the
    page render completely blank. Fall back to the standard 96 DPI.
    """
    if not sys.platform.startswith("linux"):
        return
    try:
        import gi
        gi.require_version("Gdk", "3.0")
        from gi.repository import Gdk

        screen = Gdk.Screen.get_default()
        if screen is None:
            return
        resolution = screen.get_resolution()
        if resolution is None or resolution <= 0:
            screen.set_resolution(96.0)
    except Exception:
        # Not using GTK (e.g. another pywebview backend) or Gdk unavailable.
        pass


def write_result(path: str, payload: dict) -> None:
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f)
    except Exception as e:
        sys.stderr.write(f"Failed to write result: {e}\n")


def collect_current_cookies(window, retries: int = 5, delay: float = 0.3) -> dict[str, str]:
    found: dict[str, str] = {}
    for attempt in range(retries):
        try:
            for c in window.get_cookies():
                if getattr(c, "name", None):
                    found[c.name] = str(c.value).strip('"')
        except Exception:
            pass
        if all(found.get(name) for name in NEEDED_COOKIES):
            break
        if attempt + 1 < retries:
            time.sleep(delay)
    return found


def wait_for_page(window, predicate, timeout: float = 15.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            url = window.get_current_url() or ""
        except Exception:
            url = ""
        if predicate(url):
            try:
                window.events.loaded.wait(max(0.1, min(5.0, deadline - time.time())))
            except Exception:
                pass
            return True
        time.sleep(0.2)
    return False


def check_cookies_on_naver(window) -> dict[str, str]:
    try:
        window.load_url(NAVER_COOKIE_URL)
    except Exception:
        return {}
    if not wait_for_page(window, is_naver_host, timeout=15):
        return {}
    return collect_current_cookies(window, retries=10, delay=0.3)


def main() -> int:
    result_path = None
    args = sys.argv[1:]
    if "--result-file" in args:
        idx = args.index("--result-file")
        if idx + 1 < len(args):
            result_path = args[idx + 1]

    if not result_path:
        sys.stderr.write("Usage: webview_login.py --result-file PATH\n")
        return 2

    fix_gtk_screen_resolution()
    try:
        import webview
    except Exception as e:
        write_result(result_path, {
            "ok": False,
            "cancelled": False,
            "error": f"pywebview is not available: {e}",
        })
        return 0

    cookies: dict[str, str] = {}
    state = {"closed": False, "done": False, "last_url": ""}

    def worker(window):
        try:
            deadline = time.time() + TIMEOUT_SECONDS
            last_webtoon_url = None
            stable_since = None
            next_cookie_check = 0.0
            visited_provider = False

            while time.time() < deadline and not state["closed"]:
                try:
                    current = window.get_current_url() or ""
                except Exception:
                    current = ""
                state["last_url"] = current

                if current and not is_webtoon_host(current) and not is_naver_host(current) and \
                        not current.startswith("about:"):
                    # User navigated to Google/Facebook/Apple/LINE/X (or another
                    # provider page). Only after returning from there can a
                    # Webtoon page be considered a completed login.
                    visited_provider = True

                if visited_provider and is_webtoon_host(current) and \
                        not is_login_flow_page(current):
                    if current != last_webtoon_url:
                        last_webtoon_url = current
                        stable_since = time.time()
                    elif stable_since is not None and time.time() - stable_since >= LOGIN_SETTLE_SECONDS:
                        cookies.update(collect_current_cookies(window))
                        if all(cookies.get(name) for name in NEEDED_COOKIES):
                            state["done"] = True
                            break

                        now = time.time()
                        if now >= next_cookie_check:
                            next_cookie_check = now + COOKIE_RECHECK_INTERVAL
                            nav_cookies = check_cookies_on_naver(window)
                            cookies.update(nav_cookies)
                            if all(cookies.get(name) for name in NEEDED_COOKIES):
                                state["done"] = True
                                break

                            # Don't leave the user stuck on the Naver page.
                            if last_webtoon_url:
                                try:
                                    window.load_url(last_webtoon_url)
                                except Exception:
                                    pass
                            stable_since = time.time()
                else:
                    last_webtoon_url = None
                    stable_since = None

                time.sleep(0.4)

            if state["done"] and all(cookies.get(name) for name in NEEDED_COOKIES):
                write_result(result_path, {
                    "ok": True,
                    "neo_ses": cookies.get("NEO_SES", ""),
                    "neo_chk": cookies.get("NEO_CHK", ""),
                    "cookies": {k: v for k, v in cookies.items() if k in NEEDED_COOKIES},
                })
            elif state["closed"]:
                write_result(result_path, {
                    "ok": False,
                    "cancelled": True,
                    "error": "Login window closed before completion.",
                })
            else:
                write_result(result_path, {
                    "ok": False,
                    "cancelled": False,
                    "error": "Timed out waiting for login, or NEO_SES/NEO_CHK cookies were not found.",
                })
        except Exception as e:
            write_result(result_path, {"ok": False, "cancelled": False, "error": str(e)})
        finally:
            try:
                if not state["closed"]:
                    window.destroy()
            except Exception:
                pass

    try:
        window = webview.create_window(
            "Webtoon Login",
            LOGIN_URL,
            width=1000,
            height=820,
            min_size=(500, 500),
        )

        def on_closed():
            state["closed"] = True

        window.events.closed += on_closed
        # private_mode keeps the temporary login window from persisting provider
        # sessions on disk after we extract the cookies.
        webview.start(worker, window, private_mode=True)
    except Exception as e:
        write_result(result_path, {"ok": False, "cancelled": False, "error": str(e)})

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
