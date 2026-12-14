import os
import re
import secrets
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path

import psycopg
from flask import Flask, jsonify, redirect, request, send_from_directory, session, url_for
from psycopg.rows import dict_row
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
PAGES_DIRECTORY = os.path.join(app.root_path, "frontend")
DATABASE_SCHEMA_PATH = Path(app.root_path) / "database" / "schema.sql"
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "").lower() == "true",
)

DATABASE_SCHEMA_SQL = DATABASE_SCHEMA_PATH.read_text(encoding="utf-8")


def get_database_url():
    database_url = os.environ.get("DATABASE_URL")
    if not database_url:
        raise RuntimeError("DATABASE_URL is not set.")
    return database_url


def create_user_table(connection):
    connection.execute(DATABASE_SCHEMA_SQL)


def get_authenticated_user(connection):
    user_id = session.get("user_id")
    if not user_id:
        return None
    user = connection.execute(
        "SELECT id, username, is_admin FROM public.users WHERE id = %s",
        (user_id,),
    ).fetchone()
    if not user:
        session.clear()
    return user


def get_admin_access(connection):
    user = get_authenticated_user(connection)
    if not user:
        return None, (jsonify(error="Sign in to continue."), 401)
    if not user["is_admin"]:
        return None, (jsonify(error="Admin access is required."), 403)
    return user, None


def validate_username_and_password(username, password):
    if not isinstance(username, str) or not isinstance(password, str):
        return "Enter a valid username and password."
    username = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9_]{3,32}", username):
        return "Username must be 3-32 characters: letters, numbers, or underscores."
    if len(password) < 8 or len(password) > 128:
        return "Password must be between 8 and 128 characters."
    return None


def get_report_period(year, unit, value):
    if unit == "day":
        selected_day = date.fromisoformat(value)
        if selected_day.year != year:
            raise ValueError("The selected day must be in the selected year.")
        start = selected_day
        end = start + timedelta(days=1)
    elif unit == "month":
        month = int(value)
        if not 1 <= month <= 12:
            raise ValueError("Select a valid month.")
        start = date(year, month, 1)
        end = date(year + (month == 12), month % 12 + 1, 1)
    elif unit == "week":
        week = int(value)
        start = date.fromisocalendar(year, week, 1)
        end = start + timedelta(days=7)
    else:
        raise ValueError("Select day, week, or month.")
    return (
        datetime.combine(start, time.min, tzinfo=timezone.utc),
        datetime.combine(end, time.min, tzinfo=timezone.utc),
    )


def database_error_response():
    return jsonify(error="Database unavailable. Check DATABASE_URL and that PostgreSQL is running."), 503


@app.get("/")
def home():
    if not session.get("user_id"):
        return redirect(url_for("login_page"))
    return send_from_directory(PAGES_DIRECTORY, "index.html")


@app.get("/<page>.html")
def pages(page):
    if page == "login":
        if session.get("user_id"):
            return redirect(url_for("home"))
        return send_from_directory(PAGES_DIRECTORY, "login.html")
    if page not in {"explorer", "game", "admin"}:
        return "Page not found", 404
    if not session.get("user_id"):
        return redirect(url_for("login_page"))
    if page == "admin":
        try:
            with psycopg.connect(get_database_url(), row_factory=dict_row) as connection:
                create_user_table(connection)
                user = get_authenticated_user(connection)
            if not user or not user["is_admin"]:
                return "Admin access is required.", 403
        except (psycopg.Error, RuntimeError):
            app.logger.exception("Could not verify admin page access.")
            return database_error_response()
    return send_from_directory(PAGES_DIRECTORY, f"{page}.html")


@app.get("/login")
def login_page():
    return send_from_directory(PAGES_DIRECTORY, "login.html")


@app.get("/api/session")
def current_session():
    if not session.get("user_id"):
        return jsonify(authenticated=False), 401
    try:
        with psycopg.connect(get_database_url(), row_factory=dict_row) as connection:
            create_user_table(connection)
            user = get_authenticated_user(connection)
        if not user:
            return jsonify(authenticated=False), 401
        return jsonify(
            authenticated=True,
            user_id=user["id"],
            username=user["username"],
            is_admin=user["is_admin"],
        )
    except (psycopg.Error, RuntimeError):
        app.logger.exception("Could not load current user.")
        return database_error_response()


@app.post("/api/register")
def register():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify(error="Enter a valid username and password."), 400
    username = data.get("username", "")
    password = data.get("password", "")
    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify(error="Enter a valid username and password."), 400
    validation_error = validate_username_and_password(username, password)
    if validation_error:
        return jsonify(error=validation_error), 400
    username = username.strip().lower()

    try:
        with psycopg.connect(get_database_url(), row_factory=dict_row) as connection:
            create_user_table(connection)
            user = connection.execute(
                """
                INSERT INTO public.users (username, password_hash)
                VALUES (%s, %s)
                ON CONFLICT (username) DO NOTHING
                RETURNING id, username
                """,
                (username, generate_password_hash(password)),
            ).fetchone()
        if not user:
            return jsonify(error="That username is already in use."), 409
        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        return jsonify(authenticated=True, username=user["username"]), 201
    except (psycopg.Error, RuntimeError):
        app.logger.exception("Could not register user.")
        return database_error_response()


@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify(error="Enter your username and password."), 400
    username = data.get("username", "")
    password = data.get("password", "")
    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify(error="Enter your username and password."), 400
    username = username.strip().lower()
    if not username or not password:
        return jsonify(error="Enter your username and password."), 400

    try:
        with psycopg.connect(get_database_url(), row_factory=dict_row) as connection:
            create_user_table(connection)
            user = connection.execute(
                "SELECT id, username, password_hash FROM public.users WHERE username = %s",
                (username,),
            ).fetchone()
        if not user or not check_password_hash(user["password_hash"], password):
            return jsonify(error="Incorrect username or password."), 401
        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        return jsonify(authenticated=True, username=user["username"])
    except (psycopg.Error, RuntimeError):
        app.logger.exception("Could not sign in user.")
        return database_error_response()


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(authenticated=False)


@app.post("/api/activity")
def record_activity():
    if not session.get("user_id"):
        return jsonify(error="Sign in to continue."), 401
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get("action") not in {"download", "show_results"}:
        return jsonify(error="Select a valid activity."), 400
    try:
        with psycopg.connect(get_database_url(), row_factory=dict_row) as connection:
            create_user_table(connection)
            user = get_authenticated_user(connection)
            if not user:
                return jsonify(error="Sign in to continue."), 401
            connection.execute(
                "INSERT INTO public.activity_log (user_id, username, action) VALUES (%s, %s, %s)",
                (user["id"], user["username"], data["action"]),
            )
        return jsonify(recorded=True), 201
    except (psycopg.Error, RuntimeError):
        app.logger.exception("Could not record user activity.")
        return database_error_response()


@app.get("/api/admin/users")
def admin_users():
    try:
        with psycopg.connect(get_database_url(), row_factory=dict_row) as connection:
            create_user_table(connection)
            user, error = get_admin_access(connection)
            if error:
                return error
            users = connection.execute(
                """
                SELECT id, username, is_admin, created_at
                FROM public.users
                ORDER BY username
                """
            ).fetchall()
        return jsonify(users=users)
    except (psycopg.Error, RuntimeError):
        app.logger.exception("Could not load admin user list.")
        return database_error_response()


@app.post("/api/admin/users")
def create_admin_user():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Enter a valid username and password."), 400
    username = data.get("username", "")
    password = data.get("password", "")
    validation_error = validate_username_and_password(username, password)
    if validation_error:
        return jsonify(error=validation_error), 400
    is_admin = data.get("is_admin", False)
    if not isinstance(is_admin, bool):
        return jsonify(error="Select a valid account role."), 400
    username = username.strip().lower()
    try:
        with psycopg.connect(get_database_url(), row_factory=dict_row) as connection:
            create_user_table(connection)
            _, error = get_admin_access(connection)
            if error:
                return error
            user = connection.execute(
                """
                INSERT INTO public.users (username, password_hash, is_admin)
                VALUES (%s, %s, %s)
                ON CONFLICT (username) DO NOTHING
                RETURNING id, username, is_admin, created_at
                """,
                (username, generate_password_hash(password), is_admin),
            ).fetchone()
        if not user:
            return jsonify(error="That username is already in use."), 409
        return jsonify(user=user), 201
    except (psycopg.Error, RuntimeError):
        app.logger.exception("Could not create admin-managed user.")
        return database_error_response()


@app.patch("/api/admin/users/<int:user_id>/role")
def update_user_role(user_id):
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("is_admin"), bool):
        return jsonify(error="Select a valid account role."), 400
    try:
        with psycopg.connect(get_database_url(), row_factory=dict_row) as connection:
            create_user_table(connection)
            actor, error = get_admin_access(connection)
            if error:
                return error
            connection.execute("LOCK TABLE public.users IN SHARE ROW EXCLUSIVE MODE")
            target = connection.execute(
                "SELECT id, is_admin FROM public.users WHERE id = %s",
                (user_id,),
            ).fetchone()
            if not target:
                return jsonify(error="User account not found."), 404
            if actor["id"] == user_id and not data["is_admin"]:
                return jsonify(error="You cannot remove your own admin role."), 400
            if target["is_admin"] and not data["is_admin"]:
                admin_count = connection.execute(
                    "SELECT COUNT(*) AS count FROM public.users WHERE is_admin = TRUE"
                ).fetchone()["count"]
                if admin_count <= 1:
                    return jsonify(error="At least one admin account must remain."), 400
            user = connection.execute(
                """
                UPDATE public.users SET is_admin = %s
                WHERE id = %s
                RETURNING id, username, is_admin, created_at
                """,
                (data["is_admin"], user_id),
            ).fetchone()
        return jsonify(user=user)
    except (psycopg.Error, RuntimeError):
        app.logger.exception("Could not update user role.")
        return database_error_response()


@app.patch("/api/admin/users/<int:user_id>/password")
def reset_user_password(user_id):
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Enter a valid password."), 400
    password = data.get("password", "")
    if not isinstance(password, str) or not 8 <= len(password) <= 128:
        return jsonify(error="Password must be between 8 and 128 characters."), 400
    try:
        with psycopg.connect(get_database_url(), row_factory=dict_row) as connection:
            create_user_table(connection)
            _, error = get_admin_access(connection)
            if error:
                return error
            user = connection.execute(
                """
                UPDATE public.users SET password_hash = %s
                WHERE id = %s
                RETURNING id, username
                """,
                (generate_password_hash(password), user_id),
            ).fetchone()
        if not user:
            return jsonify(error="User account not found."), 404
        return jsonify(updated=True)
    except (psycopg.Error, RuntimeError):
        app.logger.exception("Could not reset user password.")
        return database_error_response()


@app.delete("/api/admin/users/<int:user_id>")
def delete_admin_user(user_id):
    try:
        with psycopg.connect(get_database_url(), row_factory=dict_row) as connection:
            create_user_table(connection)
            actor, error = get_admin_access(connection)
            if error:
                return error
            if actor["id"] == user_id:
                return jsonify(error="You cannot remove your own account."), 400
            connection.execute("LOCK TABLE public.users IN SHARE ROW EXCLUSIVE MODE")
            target = connection.execute(
                "SELECT id, is_admin FROM public.users WHERE id = %s",
                (user_id,),
            ).fetchone()
            if not target:
                return jsonify(error="User account not found."), 404
            if target["is_admin"]:
                admin_count = connection.execute(
                    "SELECT COUNT(*) AS count FROM public.users WHERE is_admin = TRUE"
                ).fetchone()["count"]
                if admin_count <= 1:
                    return jsonify(error="At least one admin account must remain."), 400
            connection.execute("DELETE FROM public.users WHERE id = %s", (user_id,))
        return jsonify(deleted=True)
    except (psycopg.Error, RuntimeError):
        app.logger.exception("Could not delete user account.")
        return database_error_response()


@app.get("/api/admin/activity/years")
def admin_activity_years():
    try:
        with psycopg.connect(get_database_url(), row_factory=dict_row) as connection:
            create_user_table(connection)
            _, error = get_admin_access(connection)
            if error:
                return error
            years = connection.execute(
                """
                SELECT year FROM (
                    SELECT EXTRACT(YEAR FROM created_at)::INTEGER AS year
                    FROM public.activity_log
                    UNION
                    SELECT EXTRACT(YEAR FROM CURRENT_TIMESTAMP)::INTEGER
                ) AS available_years
                ORDER BY year DESC
                """
            ).fetchall()
        return jsonify(years=[row["year"] for row in years])
    except (psycopg.Error, RuntimeError):
        app.logger.exception("Could not load activity report years.")
        return database_error_response()


@app.get("/api/admin/activity")
def admin_activity():
    try:
        year = int(request.args.get("year", ""))
        unit = request.args.get("unit", "")
        value = request.args.get("value", "")
        if not 1 <= year <= 9998:
            raise ValueError("Select a valid year.")
        start, end = get_report_period(year, unit, value)
    except (TypeError, ValueError, OverflowError):
        return jsonify(error="Select a valid year and reporting period."), 400

    try:
        with psycopg.connect(get_database_url(), row_factory=dict_row) as connection:
            create_user_table(connection)
            _, error = get_admin_access(connection)
            if error:
                return error
            users = connection.execute(
                """
                WITH report_users AS (
                    SELECT id AS user_id, username FROM public.users
                    UNION
                    SELECT DISTINCT activity.user_id, activity.username
                    FROM public.activity_log AS activity
                    WHERE activity.created_at >= %s
                      AND activity.created_at < %s
                )
                SELECT report_users.username,
                       COUNT(*) FILTER (WHERE activity.action = 'download') AS downloads,
                       COUNT(*) FILTER (WHERE activity.action = 'show_results') AS results_shown
                FROM report_users
                LEFT JOIN public.activity_log AS activity
                  ON activity.user_id = report_users.user_id
                 AND activity.created_at >= %s
                 AND activity.created_at < %s
                GROUP BY report_users.user_id, report_users.username
                ORDER BY report_users.username
                """,
                (start, end, start, end),
            ).fetchall()
        return jsonify(year=year, unit=unit, value=value, users=users)
    except (psycopg.Error, RuntimeError):
        app.logger.exception("Could not load activity report.")
        return database_error_response()


if __name__ == "__main__":
    app.run()
