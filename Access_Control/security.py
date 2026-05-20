from functools import wraps

from flask import redirect, session, url_for


def login_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if not session.get("user"):
            return redirect(url_for("login"))
        return func(*args, **kwargs)

    return wrapper


def mfa_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if not session.get("mfa_verified"):
            return redirect(url_for("mfa"))
        return func(*args, **kwargs)

    return wrapper


def verify_role(required_role):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            if session.get("role") != required_role:
                return "Access Denied", 403
            return func(*args, **kwargs)

        return wrapper

    return decorator
