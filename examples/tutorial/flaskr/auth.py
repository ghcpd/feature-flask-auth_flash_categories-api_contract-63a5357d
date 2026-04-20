import functools
from urllib.parse import urlparse

from flask import Blueprint
from flask import flash
from flask import g
from flask import redirect
from flask import render_template
from flask import request
from flask import session
from flask import url_for
from werkzeug.security import check_password_hash
from werkzeug.security import generate_password_hash

from .db import get_db

bp = Blueprint("auth", __name__, url_prefix="/auth")


def _is_safe_redirect_url(target):
    """Validate that the redirect target URL is safe (same-origin).

    Prevents open redirect attacks by ensuring the target URL does not
    point to an external host.
    """
    if not target:
        return False
    parsed = urlparse(target)
    # Only allow relative URLs (no scheme or netloc) or same-host URLs
    if parsed.scheme and parsed.scheme not in ("http", "https"):
        return False
    if parsed.netloc:
        host = request.host
        return parsed.netloc == host
    return True


def login_required(view):
    """View decorator that redirects anonymous users to the login page.

    The current request URL is passed as a ``next`` query parameter so
    the user can be redirected back after logging in.
    """

    @functools.wraps(view)
    def wrapped_view(**kwargs):
        if g.user is None:
            return redirect(url_for("auth.login", next=request.url))

        return view(**kwargs)

    return wrapped_view


@bp.before_app_request
def load_logged_in_user():
    """If a user id is stored in the session, load the user object from
    the database into ``g.user``."""
    user_id = session.get("user_id")

    if user_id is None:
        g.user = None
    else:
        g.user = (
            get_db().execute("SELECT * FROM user WHERE id = ?", (user_id,)).fetchone()
        )


@bp.route("/register", methods=("GET", "POST"))
def register():
    """Register a new user.

    Validates that the username is not already taken. Hashes the
    password for security.
    """
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        db = get_db()
        error = None

        if not username:
            error = "Username is required."
        elif not password:
            error = "Password is required."

        if error is None:
            try:
                db.execute(
                    "INSERT INTO user (username, password) VALUES (?, ?)",
                    (username, generate_password_hash(password)),
                )
                db.commit()
            except db.IntegrityError:
                # The username was already taken, which caused the
                # commit to fail. Show a validation error.
                error = f"User {username} is already registered."
            else:
                # Success, go to the login page. Preserve any next URL
                # so the user is redirected after logging in.
                next_url = request.args.get("next")
                if next_url:
                    return redirect(
                        url_for("auth.login", next=next_url)
                    )
                return redirect(url_for("auth.login"))

        flash(error, "error")

    return render_template("auth/register.html")


@bp.route("/login", methods=("GET", "POST"))
def login():
    """Log in a registered user by adding the user id to the session.

    After login, if a ``next`` query parameter is present and points to
    a safe same-origin URL, the user is redirected there instead of the
    index page.
    """
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        db = get_db()
        error = None
        user = db.execute(
            "SELECT * FROM user WHERE username = ?", (username,)
        ).fetchone()

        if user is None:
            error = "Incorrect username."
        elif not check_password_hash(user["password"], password):
            error = "Incorrect password."

        if error is None:
            # store the user id in a new session and return to the index
            session.clear()
            session["user_id"] = user["id"]
            next_url = request.args.get("next")
            if next_url and _is_safe_redirect_url(next_url):
                return redirect(next_url)
            return redirect(url_for("index"))

        flash(error, "error")

    return render_template("auth/login.html")


@bp.route("/logout")
def logout():
    """Clear the current session, including the stored user id."""
    session.clear()
    return redirect(url_for("index"))
