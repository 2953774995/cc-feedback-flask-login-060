"""Static configuration audit for :class:`~flask_login.LoginManager`.

These checks catch common misconfigurations that do not raise errors at
runtime but weaken session security: missing ``user_loader``, session
protection left off, no ``unauthorized_handler``, and a remember-me
cookie without the ``Secure`` flag.
"""

from .config import COOKIE_SECURE
from .login_manager import LoginManager

#: Fix snippets keyed by finding code, ready to paste into an app.
_FIX_SNIPPETS = {
    "no_user_loader": (
        "@login_manager.user_loader\n"
        "def load_user(user_id):\n"
        "    return User.get(user_id)"
    ),
    "session_protection_off": 'login_manager.session_protection = "strong"',
    "no_unauthorized_handler": (
        "@login_manager.unauthorized_handler\n"
        "def unauthorized():\n"
        "    return redirect(url_for('login'))"
    ),
    "remember_cookie_insecure": "login_manager.REMEMBER_COOKIE_SECURE = True",
}


def audit_manager(manager):
    """Audit a :class:`LoginManager` for common configuration gaps.

    Returns a dict with two keys:

    - ``config``: the raw, relevant settings read off the manager.
    - ``findings``: a list of ``{"code", "detail"}`` dicts, one per gap.

    The manager is only read, never modified, and repeated calls on the
    same manager return equal results.

    :param manager: The :class:`LoginManager` instance to audit.
    :raises TypeError: If ``manager`` is not a :class:`LoginManager`.
    """
    if not isinstance(manager, LoginManager):
        raise TypeError(
            f"audit_manager expects a LoginManager, got {type(manager).__name__}"
        )

    remember_cookie_secure = getattr(manager, "REMEMBER_COOKIE_SECURE", COOKIE_SECURE)

    config = {
        "session_protection": manager.session_protection,
        "has_user_loader": manager._user_callback is not None,
        "has_unauthorized_handler": manager.unauthorized_callback is not None,
        "remember_cookie_secure": remember_cookie_secure,
        "login_view": manager.login_view,
    }

    findings = []
    if not config["has_user_loader"]:
        findings.append(
            {
                "code": "no_user_loader",
                "detail": (
                    "No user_loader callback is registered; login cannot "
                    "reload the user from the session."
                ),
            }
        )
    if config["session_protection"] != "strong":
        findings.append(
            {
                "code": "session_protection_off",
                "detail": (
                    f"session_protection is {config['session_protection']!r}, "
                    "not 'strong'; sessions are not fully verified against "
                    "tampering."
                ),
            }
        )
    if not config["has_unauthorized_handler"]:
        findings.append(
            {
                "code": "no_unauthorized_handler",
                "detail": (
                    "No unauthorized_handler is registered; unauthorized "
                    "requests fall back to a default 401 or redirect."
                ),
            }
        )
    if not config["remember_cookie_secure"]:
        findings.append(
            {
                "code": "remember_cookie_insecure",
                "detail": (
                    "REMEMBER_COOKIE_SECURE is not set to a truthy value; "
                    "the remember-me cookie may be sent over plain HTTP."
                ),
            }
        )

    return {"config": config, "findings": findings}


def suggest_fixes(findings):
    """Turn audit findings into paste-ready fix snippets.

    Returns a list of ``{"code", "snippet"}`` dicts sorted by ``code``,
    deduplicated per code. Unknown codes are ignored.

    :param findings: The ``findings`` list from :func:`audit_manager`.
    """
    seen = set()
    fixes = []
    for finding in findings:
        code = finding.get("code")
        if code in _FIX_SNIPPETS and code not in seen:
            seen.add(code)
            fixes.append({"code": code, "snippet": _FIX_SNIPPETS[code]})
    fixes.sort(key=lambda f: f["code"])
    return fixes
