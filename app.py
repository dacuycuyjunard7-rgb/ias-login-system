
import os
import json
import re



import requests
from dotenv import load_dotenv
from cryptography.fernet import Fernet, InvalidToken

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash
)

from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from werkzeug.middleware.proxy_fix import ProxyFix

# Load environment variables
load_dotenv()

app = Flask(__name__)

app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# Rate limiting: use Redis in deployment by setting RATELIMIT_STORAGE_URI.
# The in-memory default is intended for local development/testing only.
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=[],
    storage_uri=os.getenv("RATELIMIT_STORAGE_URI", "memory://")
)

# Flask configuration
app.config.update(
    SECRET_KEY=os.environ["FLASK_SECRET_KEY"],
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(
        os.getenv("FLASK_ENV", "development") == "production"
    ),
    PERMANENT_SESSION_LIFETIME=3600
)

# Enable CSRF protection
csrf = CSRFProtect(app)

# Supabase configuration
SUPABASE_URL = os.environ["SUPABASE_URL"].rstrip("/")
SUPABASE_KEY = os.environ["SUPABASE_PUBLISHABLE_KEY"]

AUTH_URL = f"{SUPABASE_URL}/auth/v1"
REST_URL = f"{SUPABASE_URL}/rest/v1"

# Encryption key for authentication tokens
fernet = Fernet(os.environ["FERNET_KEY"].encode())


# ----------------------------------------
# SUPABASE HELPERS
# ----------------------------------------

def supabase_headers(access_token=None):
    headers = {
        "apikey": SUPABASE_KEY,
        "Content-Type": "application/json"
    }

    if access_token:
        headers["Authorization"] = f"Bearer {access_token}"

    return headers


def save_tokens(access_token, refresh_token):
    """Encrypt tokens before saving them in Flask's session."""

    if not access_token or not refresh_token:
        raise ValueError("Supabase did not return complete session tokens.")

    payload = json.dumps({
        "access_token": access_token,
        "refresh_token": refresh_token
    }).encode()

    session["secure_tokens"] = fernet.encrypt(payload).decode()
    session.permanent = True


def read_tokens():
    """Read and decrypt the current authentication tokens."""

    encrypted = session.get("secure_tokens")

    if not encrypted:
        return None

    try:
        decrypted = fernet.decrypt(encrypted.encode())
        tokens = json.loads(decrypted)

        if not tokens.get("access_token"):
            return None

        if not tokens.get("refresh_token"):
            return None

        return tokens

    except (InvalidToken, ValueError, TypeError, KeyError):
        session.clear()
        return None


def refresh_tokens(tokens):
    """Request a new access token from Supabase."""

    try:
        response = requests.post(
            f"{AUTH_URL}/token",
            params={"grant_type": "refresh_token"},
            headers=supabase_headers(),
            json={
                "refresh_token": tokens["refresh_token"]
            },
            timeout=15
        )

        if response.status_code != 200:
            session.clear()
            return None

        data = response.json()

        if not data.get("access_token") or not data.get("refresh_token"):
            session.clear()
            return None

        # Rotate the refresh token
        save_tokens(
            data["access_token"],
            data["refresh_token"]
        )

        return {
            "access_token": data["access_token"],
            "refresh_token": data["refresh_token"]
        }

    except requests.RequestException:
        # Keep the session cookie if the service is temporarily unavailable.
        return None


def current_user():
    """Validate the current user with Supabase."""

    tokens = read_tokens()

    if not tokens:
        return None

    try:
        response = requests.get(
            f"{AUTH_URL}/user",
            headers=supabase_headers(tokens["access_token"]),
            timeout=15
        )

        # Try refreshing an expired access token
        if response.status_code == 401:
            tokens = refresh_tokens(tokens)

            if not tokens:
                return None

            response = requests.get(
                f"{AUTH_URL}/user",
                headers=supabase_headers(tokens["access_token"]),
                timeout=15
            )

        if response.status_code != 200:
            session.clear()
            return None

        return response.json()

    except requests.RequestException:
        return None


def get_profile(user_id):
    """Retrieve the logged-in user's profile using their own token."""

    tokens = read_tokens()

    if not tokens:
        return None

    try:
        response = requests.get(
            f"{REST_URL}/profiles",
            params={
                "select": "id,full_name,username,created_at",
                "id": f"eq.{user_id}"
            },
            headers=supabase_headers(tokens["access_token"]),
            timeout=15
        )

        if response.status_code != 200:
            return None

        profiles = response.json()

        return profiles[0] if profiles else None

    except requests.RequestException:
        return None


# ----------------------------------------
# VALIDATION HELPERS
# ----------------------------------------

def get_json_data():
    """Accept only JSON objects from frontend requests."""

    data = request.get_json(silent=True)

    return data if isinstance(data, dict) else {}


def is_valid_email(email):
    if not isinstance(email, str):
        return False

    return bool(re.fullmatch(
        r"[^@\s]+@[^@\s]+\.[^@\s]+",
        email
    ))


def supabase_error_message(result):
    """Extract a useful error message from a Supabase response."""

    if not isinstance(result, dict):
        return "The request could not be completed."

    return (
        result.get("msg")
        or result.get("message")
        or result.get("error_description")
        or result.get("error")
        or "The request could not be completed."
    )


# Return a frontend-friendly response when a request is rate limited.
@app.errorhandler(429)
def handle_rate_limit(error):
    return {"error": "Too many attempts. Please wait a while and try again."}, 429


# ----------------------------------------
# HOME
# ----------------------------------------

@app.route("/")
def home():

    user = current_user()

    if user:
        return redirect(url_for("dashboard"))

    return render_template("login.html")


# ----------------------------------------
# REGISTRATION
# ----------------------------------------

@app.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per hour", methods=["POST"])
def register():

    if request.method == "GET":
        return render_template("register.html")

    data = get_json_data()

    full_name = data.get("full_name", "")
    username = data.get("username", "")
    email = data.get("email", "")
    password = data.get("password", "")

    if not all(isinstance(value, str) for value in (
        full_name, username, email, password
    )):
        return {"error": "Invalid registration information."}, 400

    full_name = full_name.strip()
    username = username.strip()
    email = email.strip().lower()

    if not full_name or len(full_name) > 100:
        return {"error": "Enter a valid full name."}, 400

    if not re.fullmatch(r"[A-Za-z0-9_]{3,30}", username):
        return {
            "error": "Username must be 3–30 characters and contain only letters, numbers, or underscores."
        }, 400

    if not is_valid_email(email):
        return {"error": "Enter a valid email address."}, 400

    if len(password) < 12 or len(password) > 128:
        return {
            "error": "Password must contain 12–128 characters."
        }, 400

    if not data.get("terms"):
        return {"error": "You must accept the terms."}, 400

    try:
        response = requests.post(
            f"{AUTH_URL}/signup",
            headers=supabase_headers(),
            json={
                "email": email,
                "password": password,
                "data": {
                    "full_name": full_name,
                    "username": username
                }
            },
            timeout=20
        )

        try:
            result = response.json()
        except ValueError:
            result = {}

        if response.status_code not in (200, 201):
            return {
                "error": supabase_error_message(result)
            }, 400

        # Email confirmation may mean there is no active session yet.
        if not result.get("access_token"):
            return {
                "message": (
                    "Account created! Check your email and confirm "
                    "your address before logging in."
                )
            }, 201

        # Prevent reuse of an existing browser session.
        session.clear()

        save_tokens(
            result["access_token"],
            result["refresh_token"]
        )

        return {
            "message": "Account created successfully!",
            "redirect": url_for("dashboard")
        }, 201

    except requests.RequestException:
        return {
            "error": "Could not connect to Supabase. Please try again."
        }, 503


# ----------------------------------------
# LOGIN
# ----------------------------------------

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():

    if request.method == "GET":

        if current_user():
            return redirect(url_for("dashboard"))

        return render_template("login.html")

    data = get_json_data()

    identifier = data.get("identifier", data.get("email", ""))
    password = data.get("password", "")

    if not isinstance(identifier, str) or not isinstance(password, str):
        return {"error": "Invalid login information."}, 400

    identifier = identifier.strip()
    if not identifier or len(identifier) > 254 or not password:
        return {"error": "Enter a valid username/email and password."}, 400

    # Email login uses the identifier directly. Username login resolves the
    # username privately on the server using the Supabase service-role key.
    if is_valid_email(identifier):
        email = identifier.lower()
    else:
        service_role_key = os.getenv("SUPABASE_SERVICE_ROLE_KEY")
        if not service_role_key:
            app.logger.error("SUPABASE_SERVICE_ROLE_KEY is not configured.")
            return {
                "error": "Username login is not configured yet. Please contact the administrator."
            }, 503

        service_headers = {
    "apikey": service_role_key,
    "Content-Type": "application/json"
        }

        # Legacy service_role keys are JWTs and also need Authorization.
        # New sb_secret_ keys must NOT be sent as Bearer tokens.
        if service_role_key.startswith("eyJ"):
            service_headers["Authorization"] = (
                f"Bearer {service_role_key}"
            )


        
        try:
            profile_response = requests.get(
                f"{REST_URL}/profiles",
                params={
                    "select": "id",
                    "username": f"eq.{identifier}"
                },
                headers=service_headers,
                timeout=15
            )

            if profile_response.status_code != 200:
                app.logger.error(
                    "Supabase username lookup failed with status %s",
                    profile_response.status_code
                )
                return {"error": "Could not complete login. Please try again."}, 503

            matching_profiles = profile_response.json()
            if not matching_profiles:
                return {"error": "Invalid username/email or password."}, 401

            user_id = matching_profiles[0].get("id")
            if not user_id:
                return {"error": "Invalid username/email or password."}, 401

            user_response = requests.get(
                f"{AUTH_URL}/admin/users/{user_id}",
                headers=service_headers,
                timeout=15
            )

            if user_response.status_code != 200:
                app.logger.error(
                    "Supabase admin user lookup failed with status %s",
                    user_response.status_code
                )
                return {"error": "Could not complete login. Please try again."}, 503

            email = user_response.json().get("email", "")
            if not is_valid_email(email):
                return {"error": "Invalid username/email or password."}, 401

            email = email.lower()

        except requests.RequestException:
            return {
                "error": "Could not connect to Supabase. Please try again."
            }, 503

    try:
        response = requests.post(
            f"{AUTH_URL}/token",
            params={"grant_type": "password"},
            headers=supabase_headers(),
            json={
                "email": email,
                "password": password
            },
            timeout=20
        )

        try:
            result = response.json()
        except ValueError:
            result = {}

        if response.status_code != 200:
            return {
                "error": "Invalid username/email or password."
            }, 401

        # Start a fresh Flask session after successful authentication.
        session.clear()

        save_tokens(
            result["access_token"],
            result["refresh_token"]
        )

        return {
            "message": "Login successful!",
            "redirect": url_for("dashboard")
        }

    except requests.RequestException:
        return {
            "error": "Could not connect to Supabase. Please try again."
        }, 503



# ----------------------------------------
# PASSWORD RESET
# ----------------------------------------

@app.route("/forgot-password", methods=["POST"])
@limiter.limit("3 per hour")
def forgot_password():
    """Send a Supabase password-recovery email."""

    data = get_json_data()
    email = data.get("email", "")

    if not isinstance(email, str):
        return {"error": "Enter a valid email address."}, 400

    email = email.strip().lower()
    if not is_valid_email(email):
        return {"error": "Enter a valid email address."}, 400

    generic_message = (
        "If an account exists for that email, "
        "a password-reset link will be sent."
    )

    try:
        response = requests.post(
            f"{AUTH_URL}/recover",
            params={
                "redirect_to": url_for("reset_password", _external=True)
            },
            headers=supabase_headers(),
            json={"email": email},
            timeout=20
        )

        # Keep the response generic to avoid revealing registered emails.
        if response.status_code not in (200, 201):
            return {"message": generic_message}

        return {"message": generic_message}

    except requests.RequestException:
        return {
            "error": "Could not connect to the password-reset service. Please try again."
        }, 503


@app.route("/reset-password")
def reset_password():
    """Show the page opened from the Supabase recovery email."""
    return render_template("reset_password.html")


@app.route("/update-password", methods=["POST"])
@limiter.limit("5 per hour")
def update_password():
    """Update the password using the short-lived recovery access token."""

    data = get_json_data()
    access_token = data.get("access_token", "")
    new_password = data.get("password", "")

    if not isinstance(access_token, str) or not access_token.strip():
        return {
            "error": "Your reset link is missing or invalid. Request a new one."
        }, 400

    if not isinstance(new_password, str):
        return {"error": "Enter a valid new password."}, 400

    if len(new_password) < 12 or len(new_password) > 128:
        return {
            "error": "Password must contain 12–128 characters."
        }, 400

    try:
        response = requests.put(
            f"{AUTH_URL}/user",
            headers=supabase_headers(access_token.strip()),
            json={"password": new_password},
            timeout=20
        )

        if response.status_code != 200:
            return {
                "error": (
                    "The reset link may have expired. Request a new password-reset email."
                )
            }, 400

        return {
            "message": "Your password has been updated. You can now log in."
        }

    except requests.RequestException:
        return {
            "error": "Could not connect to Supabase. Please try again."
        }, 503


# ----------------------------------------
# DASHBOARD
# ----------------------------------------

@app.route("/dashboard")
def dashboard():

    user = current_user()

    if not user:
        flash("Please log in to access your dashboard.")
        return redirect(url_for("login"))

    profile = get_profile(user["id"])

    if not profile:
        # Clear the session, or /login would send the user straight back here.
        session.clear()
        flash("Your profile could not be loaded.")
        return redirect(url_for("login"))

    return render_template(
        "dashboard.html",
        profile=profile,
        user=user
    )


# ----------------------------------------
# LOGOUT
# ----------------------------------------

@app.route("/logout", methods=["POST"])
def logout():

    tokens = read_tokens()

    if tokens:
        try:
            requests.post(
                f"{AUTH_URL}/logout",
                headers=supabase_headers(tokens["access_token"]),
                timeout=10
            )

        except requests.RequestException:
            pass

    # Always clear the local Flask session.
    session.clear()

    return {
        "message": "You have been logged out.",
        "redirect": url_for("login")
    }


# ----------------------------------------
# RUN APPLICATION
# ----------------------------------------

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=os.getenv("FLASK_ENV") == "development"
    )
