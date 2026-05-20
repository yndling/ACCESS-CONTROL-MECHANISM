from flask import Flask, flash, redirect, render_template, request, session, url_for

from auth import SECRET_KEY, authenticate_user, get_current_otp, verify_otp
from logs import log_access
from models import can_access_file, files
from security import login_required, mfa_required, verify_role

app = Flask(__name__)
app.secret_key = SECRET_KEY


@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        user = authenticate_user(username, password)

        if user:
            session.clear()
            session["user"] = username
            session["role"] = user["role"]
            session["level"] = user["level"]
            session["mfa_verified"] = False
            log_access(username, "login", "SUCCESS")
            return redirect(url_for("mfa"))

        log_access(username, "login", "FAILED")
        flash("Invalid username or password.")

    return render_template("login.html")


@app.route("/mfa", methods=["GET", "POST"])
@login_required
def mfa():
    if request.method == "POST":
        otp = request.form["otp"]
        username = session["user"]
        if verify_otp(username, otp):
            session["mfa_verified"] = True
            log_access(username, "mfa", "SUCCESS")
            return redirect(url_for("dashboard"))

        log_access(username, "mfa", "FAILED")
        flash("Invalid OTP. Try again.")

    otp_hint = None
    if app.debug:
        otp_hint = get_current_otp(session["user"])

    return render_template("mfa.html", otp_hint=otp_hint)


@app.route("/dashboard")
@login_required
@mfa_required
def dashboard():
    return render_template(
        "dashboard.html",
        role=session.get("role"),
        level=session.get("level"),
        files=list(files.keys()),
    )


@app.route("/admin")
@login_required
@mfa_required
@verify_role("admin")
def admin_page():
    log_access(session["user"], "admin access", "SUCCESS")
    return render_template("admin.html")


@app.route("/file/<filename>")
@login_required
@mfa_required
def file_access(filename):
    action = request.args.get("action", "r")
    username = session["user"]
    role = session["role"]
    level = session["level"]

    allowed, reason = can_access_file(role, level, filename, action)
    if allowed:
        log_access(username, f"file:{filename}:{action}", "SUCCESS")
        return render_template(
            "file.html",
            filename=filename,
            action=action,
            content=f"Contents of {filename} ({action} access granted).",
        )

    log_access(username, f"file:{filename}:{action}", f"DENIED - {reason}")
    flash(reason)
    return redirect(url_for("dashboard"))


@app.route("/logout")
def logout():
    if session.get("user"):
        log_access(session["user"], "logout", "SUCCESS")
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(debug=True)
