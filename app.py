import io
from PIL import Image, ImageOps, UnidentifiedImageError
from datetime import datetime, timezone
import secrets
import hashlib
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr
import requests
import os
import re
from urllib.parse import urlparse, urlencode, parse_qs
from dotenv import load_dotenv
from flask_wtf.csrf import CSRFProtect, CSRFError


load_dotenv()   # reads the .env file so os.getenv can find your secrets

from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify, abort, send_from_directory
import mysql.connector
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY")
if not app.secret_key:
    # without it, anyone could forge a login cookie — refuse to start instead
    raise RuntimeError("SECRET_KEY is missing from .env / the host's settings")

# login cookies: never readable by JavaScript, not sent by other sites' forms,
# and on the live site (HTTPS=1) only sent over encrypted connections
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("HTTPS") == "1",
)

# online, a "proxy" sits in front of Flask. ProxyFix reads the visitor's real address
# and https:// from it. ONLY when BEHIND_PROXY=1 — otherwise anyone could fake their address
if os.getenv("BEHIND_PROXY") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

csrf = CSRFProtect(app)  # every POST must now include a valid csrf_token

# where uploaded images are kept, and how big an upload can be
UPLOAD_FOLDER = os.path.join(app.root_path, "uploads")
MAX_IMAGE_BYTES = 5 * 1024 * 1024               # 5 MB per image
MAX_PHOTO_BYTES = 10 * 1024 * 1024              # 10 MB for a profile photo (one file at a time)
MAX_PROJECT_IMAGES = 3
os.makedirs(UPLOAD_FOLDER, exist_ok=True)       # create the folder if it's missing

# a whole form can't be bigger than 3 images + text — Flask refuses anything larger
app.config["MAX_CONTENT_LENGTH"] = MAX_PROJECT_IMAGES * MAX_IMAGE_BYTES + 1024 * 1024

ALLOWED_IMAGE_FORMATS = {"JPEG", "PNG", "WEBP"}   # what's really inside the file — not its name
MAX_IMAGE_PIXELS = 60_000_000                       # ~ a 48-megapixel phone photo, with room to spare


# a problem with an upload that the user should see, e.g. "That file isn't a picture"
class ImageError(ValueError):
    pass


# checks an uploaded image, cleans it, resizes it and saves it as WebP
# kind = "profile" (square 512×512) or "screenshot" (at most 1600 px wide)
# returns the new file's name, or raises ImageError with a message for the user
def save_image(upload, kind):
    limit = MAX_PHOTO_BYTES if kind == "profile" else MAX_IMAGE_BYTES
    data = upload.read(limit + 1)                    # read one byte past the limit, to know if it's too big
    if not data:
        raise ImageError("Please choose an image.")
    if len(data) > limit:
        raise ImageError(f"That image is too big. The limit is {limit // (1024 * 1024)} MB.")

    try:
        with Image.open(io.BytesIO(data)) as image:
            # 1. what is it REALLY? (a "photo.jpg" that's secretly an SVG or a program fails here)
            if image.format not in ALLOWED_IMAGE_FORMATS:
                raise ImageError("Please upload a JPG, PNG or WebP image.")
            # 2. a tiny file can claim to be a gigantic picture and use up all the memory
            if image.width * image.height > MAX_IMAGE_PIXELS:
                raise ImageError("That image has too many pixels. Please use a smaller one.")
            if getattr(image, "n_frames", 1) > 1:
                raise ImageError("Animated images aren't allowed.")

            # 3. phones store photos sideways + a note saying "rotate me" — apply it before the note is removed
            image = ImageOps.exif_transpose(image)
            has_transparency = image.mode in ("RGBA", "LA") or (image.mode == "P" and "transparency" in image.info)
            image = image.convert("RGBA" if has_transparency else "RGB")

            # 4. the right size
            if kind == "profile":
                image = ImageOps.fit(image, (512, 512), Image.Resampling.LANCZOS)   # crop to a centred square
            else:
                image.thumbnail((1600, 3200), Image.Resampling.LANCZOS)            # shrink only, never enlarge

            # 5. save a brand-new image under a random name. Nothing from the original file is
            #    copied over — no hidden content, no GPS location, no camera details
            name = secrets.token_hex(16) + ".webp"
            image.save(os.path.join(UPLOAD_FOLDER, name), "WEBP", quality=85)
    except ImageError:
        raise
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError):
        raise ImageError("That file isn't a picture we can read. Please upload a JPG, PNG or WebP.")
    return name


# removes an uploaded image (e.g. replaced or deleted). Ignores names it didn't make
def delete_image(name):
    if name and re.fullmatch(r"[0-9a-f]{32}\.webp", name):
        try:
            os.remove(os.path.join(UPLOAD_FOLDER, name))
        except FileNotFoundError:
            pass

# saves the screenshots chosen in the project form — at most `room` of them
# returns (new file names, problems). If ANY fails, none are kept
def save_screenshots(room):
    uploads = [f for f in request.files.getlist("screenshots") if f and f.filename]
    if len(uploads) > room:
        return [], [f"A project can have at most {MAX_PROJECT_IMAGES} screenshots."]
    names, problems = [], []
    for upload in uploads:
        try:
            names.append(save_image(upload, "screenshot"))
        except ImageError as problem:
            problems.append(f"{upload.filename[:60]}: {problem}")
    if problems:
        for name in names:            # all or nothing
            delete_image(name)
        return [], problems
    return names, []

# runs when a form is bigger than MAX_CONTENT_LENGTH (e.g. a huge photo)
@app.errorhandler(RequestEntityTooLarge)
def handle_too_large(error):
    flash("That upload is too big. Photos can be up to 10 MB, and screenshots up to 5 MB each.", "error")
    back = request.referrer
    if not back or not back.startswith(request.host_url):
        back = url_for("dashboard")
    return redirect(back)

# one plain address only — "a@x.com,b@y.com" must not slip through as two
def valid_email(address):
    return len(address) <= 255 and re.fullmatch(
        r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", address) is not None


# "me+anything@gmail.com" and "m.e@gmail.com" all land in me@gmail.com's inbox
def inbox(email):
    name, _, site = email.strip().lower().partition("@")
    name = name.split("+")[0]
    if site in ("gmail.com", "googlemail.com"):
        name, site = name.replace(".", ""), "gmail.com"
    return name + "@" + site


# sends one email. No MAIL_SERVER in .env → prints it in the terminal instead
# returns True if it was sent
def send_email(to, subject, body, reply_to=None, html=None):
    server = os.getenv("MAIL_SERVER")
    if not server:
        print(f"\n[DEV MAIL] To: {to}\nReply-To: {reply_to}\nSubject: {subject}\n\n{body}\n", flush=True)
        return True

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = formataddr(("Myfolio", os.getenv("MAIL_USERNAME")))   # shows as "Myfolio"
    message["To"] = to
    if reply_to:
        message["Reply-To"] = reply_to
    message.set_content(body)
    if html:
        message.add_alternative(html, subtype="html")   # the styled version; body stays as the fallback
    try:
        with smtplib.SMTP(server, int(os.getenv("MAIL_PORT", "587")), timeout=10) as smtp:
            smtp.starttls(context=ssl.create_default_context())     # encrypt before logging in
            smtp.login(os.getenv("MAIL_USERNAME"), os.getenv("MAIL_PASSWORD"))
            smtp.send_message(message)
    except (OSError, ValueError, smtplib.SMTPException) as error:
        print("Email failed:", type(error).__name__, flush=True)    # never the password or the code
        return False
    return True


CODE_MINUTES = 15     # a code stops working after this
CODE_TRIES = 5        # wrong guesses allowed per code


# emails a new 6-digit code to someone writing a testimonial
# returns an error message, or None if it was sent
def send_code(user_id, token, email):
    conn = get_db()
    cursor = conn.cursor()
    # codes are useless after 15 minutes — don't keep people's addresses longer than a day
    cursor.execute("DELETE FROM email_codes WHERE Created_at < NOW() - INTERVAL 1 DAY")

    # limits in the last hour: 3 per address, 3 per link, 10 per portfolio owner
    cursor.execute(
        "SELECT SUM(Email = %s), SUM(Token = %s), SUM(User_id = %s) "
        "FROM email_codes WHERE Created_at > NOW() - INTERVAL 1 HOUR",
        (email, token, user_id)
    )
    per_email, per_link, per_owner = [int(n or 0) for n in cursor.fetchone()]
    if per_email >= 3 or per_link >= 3 or per_owner >= 10:
        conn.commit()
        cursor.close()
        conn.close()
        return "Too many codes were sent. Please try again in an hour."

    # only the newest code works
    cursor.execute("UPDATE email_codes SET Used_at = NOW() WHERE Token = %s AND Used_at IS NULL", (token,))
    code = f"{secrets.randbelow(1_000_000):06d}"        # "004821" — keeps the leading zeros
    cursor.execute(
        "INSERT INTO email_codes (User_id, Token, Email, Code_hash) VALUES (%s, %s, %s, %s)",
        (user_id, token, email, generate_password_hash(code))
    )
    conn.commit()
    cursor.close()
    conn.close()

    sent = send_email(email, "Your Myfolio code",
                      f"Your Myfolio code is {code}\n\n"
                      f"It works for {CODE_MINUTES} minutes. "
                      "If you didn't ask for this, you can ignore this email.")
    return None if sent else "We couldn't send the email. Please try again later."


# checks a typed code. Returns the email it was sent to, or None if it's wrong / expired / used
def check_code(token, code):
    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT Code_id, Email, Code_hash FROM email_codes "
        "WHERE Token = %s AND Used_at IS NULL "
        "AND Created_at > NOW() - INTERVAL %s MINUTE ORDER BY Code_id DESC LIMIT 1",
        (token, CODE_MINUTES)
    )
    row = cursor.fetchone()
    email = None
    if row:
        # count the try BEFORE checking, so many guesses at once can't beat the limit
        cursor.execute(
            "UPDATE email_codes SET Tries = Tries + 1 WHERE Code_id = %s AND Tries < %s",
            (row["Code_id"], CODE_TRIES)
        )
        allowed = cursor.rowcount == 1
        conn.commit()
        if allowed and check_password_hash(row["Code_hash"], code):
            # works once
            cursor.execute(
                "UPDATE email_codes SET Used_at = NOW() WHERE Code_id = %s AND Used_at IS NULL",
                (row["Code_id"],)
            )
            if cursor.rowcount == 1:
                email = row["Email"]
            conn.commit()
    cursor.close()
    conn.close()
    return email



# the ONE place that connects to the database
# settings come from .env; the second value is used when .env doesn't have that setting
def get_db():
    return mysql.connector.connect(
        host=os.getenv("DB_HOST", "localhost"),
        user=os.getenv("DB_USER", "root"),
        password=os.getenv("DB_PASSWORD"),
        database=os.getenv("DB_NAME", "mydb")
    )

# the languages shown under "Projects" (nav dropdown, filter chips, later the add-project form)
# each pair is (what goes in the URL, what the user sees)
LANGUAGES = [
    ("javascript", "JavaScript"),
    ("typescript", "TypeScript"),
    ("python",     "Python"),
    ("java",       "Java"),
    ("csharp",     "C#"),
    ("cpp",        "C++"),
    ("go",         "Go"),
    ("rust",       "Rust"),
    ("php",        "PHP"),
    ("kotlin",     "Kotlin"),
    ("swift",      "Swift"),
    ("html",       "HTML"),
    ("css",        "CSS"),
]
REQUEST_DAYS = 30   # testimonial links stop working after this many days
MAX_LINKS_AT_ONCE = 20   # how many testimonial links can be made in one go
STAR_MIN = 5          # ⭐ only shown from this many stars (so nobody shows "⭐ 0")
RECENT_DAYS = 183     # "Updated …" only shown if the last push was within ~6 months

# the "How do you know them?" choices — the server only accepts these
RELATIONSHIPS = ["Client", "Colleague", "Manager", "Teacher / mentor", "Classmate", "Other"]

# the sites a testimonial writer can verify with — Discord and LinkedIn get added here later
OAUTH_PROVIDERS = {
    "github": {
        "label": "GitHub",
        "client_id": os.getenv("GITHUB_CLIENT_ID"),
        "client_secret": os.getenv("GITHUB_CLIENT_SECRET"),
        "authorize_url": "https://github.com/login/oauth/authorize",   # where Sarah signs in
        "token_url": "https://github.com/login/oauth/access_token",    # where we swap code → token
        "user_url": "https://api.github.com/user",                     # "who is this?"
        "scope": "",          # no extra permissions — public profile only
    },

        "discord": {
        "label": "Discord",
        "client_id": os.getenv("DISCORD_CLIENT_ID"),
        "client_secret": os.getenv("DISCORD_CLIENT_SECRET"),
        "authorize_url": "https://discord.com/oauth2/authorize",
        "token_url": "https://discord.com/api/oauth2/token",
        "user_url": "https://discord.com/api/users/@me",
        "scope": "identify",  # username + avatar only — NOT their email, servers or messages
    },

        "linkedin": {
        "label": "LinkedIn",
        "client_id": os.getenv("LINKEDIN_CLIENT_ID"),
        "client_secret": os.getenv("LINKEDIN_CLIENT_SECRET"),
        "authorize_url": "https://www.linkedin.com/oauth/v2/authorization",
        "token_url": "https://www.linkedin.com/oauth/v2/accessToken",
        "user_url": "https://api.linkedin.com/v2/userinfo",
        "scope": "openid profile",   # name + photo only — NOT email, connections or posts
    },
}

# what the ✔ tag says for each way of verifying
VERIFY_LABELS = {key: settings["label"] for key, settings in OAUTH_PROVIDERS.items()}
VERIFY_LABELS["email"] = "email"

# makes "languages" available in EVERY template, so the topbar and projects page can use it
@app.context_processor
def inject_languages():
    return {"languages": LANGUAGES}

# makes "pending_count" available in every template, for the badge on the Testimonials nav link
@app.context_processor
def inject_pending_count():
    if "user_id" not in session:
        return {"pending_count": 0}

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT COUNT(*) FROM social_proof "
        "WHERE User_id = %s AND Type = 'testimonial' AND Status = 'pending'",
        (session["user_id"],)
    )
    count = cursor.fetchone()[0]      # a plain cursor gives a tuple, e.g. (2,) → 2
    cursor.close()
    conn.close()
    return {"pending_count": count}

# {{ some_date|timeago }}  →  "today", "yesterday", "5 days ago", "2 months ago", "1 year ago"
@app.template_filter("timeago")
def timeago(when):
    if not when:
        return ""
    now = datetime.now(timezone.utc).replace(tzinfo=None)   # GitHub's dates are UTC
    days = (now - when).days
    if days < 1:
        return "today"
    if days == 1:
        return "yesterday"
    if days < 30:
        return f"{days} days ago"
    if days < 365:
        months = days // 30
        return f"{months} month{'s' if months > 1 else ''} ago"
    years = days // 365
    return f"{years} year{'s' if years > 1 else ''} ago"

# runs before EVERY request: if you're "logged in" as an account that's been deleted, log you out
@app.before_request
def drop_deleted_accounts():
    if "user_id" not in session or request.endpoint == "static":
        return   # not logged in, or just loading a CSS/JS file → nothing to check

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT Username, Session_version FROM users WHERE User_id = %s",
                   (session["user_id"],))
    row = cursor.fetchone()
    cursor.close()
    conn.close()

    if row is None:
        session.clear()
        flash("That account no longer exists. Please log in.", "error")
        return redirect(url_for("login"))

    # "log out everywhere" happened after this browser logged in → this login no longer counts
    if session.get("version") != row[1]:
        session.clear()
        flash("You've been logged out. Please log in again.", "info")
        return redirect(url_for("login"))

    if session.get("username") != row[0]:
        session["username"] = row[0]        # renamed on another device

# sends a logged-out visitor to the login page, remembering the page they wanted
# (only for normal page visits — after a form submit there's no page to go back to)
def login_redirect():
    flash("Please log in first.", "info")
    next_page = request.full_path.rstrip("?") if request.method == "GET" else None
    return redirect(url_for("login", next=next_page))


# only allows "next" to be a page on OUR site, e.g. "/projects?lang=python"
# blocks "https://evil.com", "//evil.com" (the browser reads that as another site) and "/\evil.com"
def safe_next(target):
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return None
    if urlparse(target).path in ("/login", "/logout", "/signup"):
        return None                  # going "back" to these makes no sense after logging in
    return target


# shows the signup page
@app.route("/signup")
def signup():
    # A6: already logged in → no need to sign up again
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return render_template("signup.html", form={})

# receives the submitted form and saves it
@app.route("/submit_signup", methods=["POST"])
def submit_signup():
    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    confirm = request.form.get("confirmPassword", "")

    # what they typed, to refill the form after an error — NEVER the passwords
    typed = {"username": username, "email": email}

    # the browser checks these too, but anyone can skip JavaScript — the server must check again
    errors = []
    if not re.fullmatch(r"[A-Za-z0-9_.]{3,30}", username):
        errors.append("Usernames are 3–30 characters: letters, numbers, _ and . (no spaces).")
    if len(email) > 255 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        errors.append("Please enter a valid email address.")
    if (len(password) < 8 or not re.search(r"[0-9]", password)
            or not re.search(r"[A-Z]", password) or not re.search(r"[^A-Za-z0-9]", password)):
        errors.append("Passwords need 8+ characters, a number, a capital letter and a special character.")
    if password != confirm:
        errors.append("The two passwords don't match.")

    if errors:
        for error in errors:
            flash(error, "error")
        # show the form again WITH their username/email, instead of redirecting to an empty one
        return render_template("signup.html", form=typed), 400

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO users (Username, Email, Password_hash, Created_at) "
            "VALUES (%s, %s, %s, NOW())",
            (username, email, generate_password_hash(password))
        )
        conn.commit()
    except mysql.connector.IntegrityError as err:
        # the UNIQUE rule refused it — MySQL's message names which rule: Username_UNIQUE or Email_UNIQUE
        cursor.close()
        conn.close()
        if "Email_UNIQUE" in str(err):
            # we say this on purpose: otherwise people who already have an account get stuck
            return render_template("signup.html", form=typed, email_taken=True), 409
        flash("That username is taken. Please try another one.", "error")
        return render_template("signup.html", form=typed), 409

    new_user_id = cursor.lastrowid   # the User_id MySQL just gave this account
    cursor.close()
    conn.close()

    # log the new user straight in, and mark them as brand new
    session.clear()
    session["user_id"] = new_user_id
    session["username"] = username
    session["version"] = 0              # a new account starts at 0
    session["new_user"] = True
    return redirect(url_for("dashboard"))

LOCK_MINUTES = 15
MAX_FAILS_ACCOUNT_IP = 5     # one person guessing one account
MAX_FAILS_IP = 20            # one computer trying many accounts
MAX_FAILS_ACCOUNT = 50       # many computers attacking one account


# True if this account / computer has failed too often in the last 15 minutes
def login_locked(key, ip):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT SUM(Login_key = %s AND Ip = %s), SUM(Ip = %s), SUM(Login_key = %s) "
        "FROM login_failures WHERE Created_at > NOW() - INTERVAL %s MINUTE",
        (key, ip, ip, key, LOCK_MINUTES)
    )
    account_ip, by_ip, by_account = [int(n or 0) for n in cursor.fetchone()]
    cursor.close()
    conn.close()
    return (account_ip >= MAX_FAILS_ACCOUNT_IP or by_ip >= MAX_FAILS_IP
            or by_account >= MAX_FAILS_ACCOUNT)


def record_login_failure(key, ip):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("INSERT INTO login_failures (Login_key, Ip) VALUES (%s, %s)", (key, ip))
    # nothing older than a day is needed — don't keep it
    cursor.execute("DELETE FROM login_failures WHERE Created_at < NOW() - INTERVAL 1 DAY")
    conn.commit()
    cursor.close()
    conn.close()


def clear_login_failures(key, ip):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM login_failures WHERE Login_key = %s AND Ip = %s", (key, ip))
    conn.commit()
    cursor.close()
    conn.close()

RESET_MINUTES = 60      # a reset link stops working after this


# links are stored scrambled, so reading the database doesn't give anyone a working link
def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


# the same password rules as signup
def password_problems(password, confirm):
    problems = []
    if (len(password) < 8 or not re.search(r"[0-9]", password)
            or not re.search(r"[A-Z]", password) or not re.search(r"[^A-Za-z0-9]", password)):
        problems.append("Passwords need 8+ characters, a number, a capital letter and a special character.")
    if password != confirm:
        problems.append("The two passwords don't match.")
    return problems


# a reset link that exists, hasn't been used and is under an hour old → who it's for
def find_reset(token):
    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT r.User_id, u.Username FROM password_resets r "
        "JOIN users u ON u.User_id = r.User_id "
        "WHERE r.Token_hash = %s AND r.Used_at IS NULL "
        "AND r.Created_at > NOW() - INTERVAL %s MINUTE",
        (token_hash(token), RESET_MINUTES)
    )
    reset = cursor.fetchone()
    cursor.close()
    conn.close()
    return reset


# "Forgot your password?" — emails a reset link
@app.route("/forgot", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        identifier = request.form.get("username", "").strip()
        ip = request.remote_addr or "unknown"

        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT User_id, Username, Email FROM users WHERE Username = %s OR Email = %s",
            (identifier, identifier.lower())
        )
        user = cursor.fetchone()
        if user:
            user_id, username, email = user
            cursor.execute(
                "SELECT SUM(User_id = %s), SUM(Ip = %s) FROM password_resets "
                "WHERE Created_at > NOW() - INTERVAL 1 HOUR",
                (user_id, ip)
            )
            per_user, per_ip = [int(n or 0) for n in cursor.fetchone()]
            if per_user < 3 and per_ip < 10:
                token = secrets.token_urlsafe(32)
                cursor.execute(
                    "INSERT INTO password_resets (Token_hash, User_id, Ip) VALUES (%s, %s, %s)",
                    (token_hash(token), user_id, ip)
                )
                cursor.execute("DELETE FROM password_resets WHERE Created_at < NOW() - INTERVAL 1 DAY")
                conn.commit()
                link = url_for("reset_password", token=token, _external=True)
                send_email(email, "Your Myfolio password reset link",
                           f"Hi {username},\n\n"
                           "No worries, it happens to everyone!\n\n"
                           f"Click the link below to choose a new password. It works for {RESET_MINUTES} minutes:\n\n"
                           f"{link}\n\n"
                           "Didn't ask for this? You can safely ignore this email; your password won't change.\n\n"
                           "The Myfolio team")
        cursor.close()
        conn.close()
        # the SAME answer either way, so this page can't reveal who has an account
        return render_template("password_reset.html", state="sent")

    return render_template("password_reset.html", state="ask")


# the link from the email: choose a new password
@app.route("/reset/<token>", methods=["GET", "POST"])
def reset_password(token):
    reset = find_reset(token)
    if reset is None:
        return render_template("password_reset.html", state="invalid"), 404

    if request.method == "POST":
        password = request.form.get("password", "")
        problems = password_problems(password, request.form.get("confirmPassword", ""))
        if problems:
            for problem in problems:
                flash(problem)
            return render_template("password_reset.html", state="form",
                                   username=reset["Username"]), 400

        conn = get_db()
        cursor = conn.cursor()
        # "claim" the link: only works if it hasn't been used in the meantime
        cursor.execute(
            "UPDATE password_resets SET Used_at = NOW() WHERE Token_hash = %s AND Used_at IS NULL",
            (token_hash(token),)
        )
        if cursor.rowcount == 0:
            conn.rollback()
            cursor.close()
            conn.close()
            return render_template("password_reset.html", state="invalid"), 404

                # new password + a new login version → every device logged in with the old one is logged out
        cursor.execute(
            "UPDATE users SET Password_hash = %s, Session_version = Session_version + 1 "
            "WHERE User_id = %s",
            (generate_password_hash(password), reset["User_id"])
        )
        # any other reset links for this account stop working too
        cursor.execute("UPDATE password_resets SET Used_at = NOW() WHERE User_id = %s AND Used_at IS NULL",
                       (reset["User_id"],))
        # if they were locked out by failed logins, they can log in straight away
        cursor.execute("DELETE FROM login_failures WHERE Login_key = %s", (f"user:{reset['User_id']}",))
        conn.commit()
        cursor.close()
        conn.close()

        session.clear()
        flash("Your password has been changed. You can log in now.", "success")
        return redirect(url_for("login"))

    return render_template("password_reset.html", state="form", username=reset["Username"])

# shows the login page AND handles the login submit
@app.route("/login", methods=["GET", "POST"])
def login():
    # A8: the page they were trying to open (from ?next=... or the hidden form field), if it's safe
    next_page = safe_next(request.values.get("next"))

    if request.method == "POST":
        # A3 + A4: username OR email, extra spaces removed (passwords are never trimmed)
        identifier = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db()
        cursor = conn.cursor(dictionary=True)
        # usernames can't contain "@", so one box can safely mean either
        cursor.execute(
            "SELECT * FROM users WHERE Username = %s OR Email = %s",
            (identifier, identifier.lower())
        )
        user = cursor.fetchone()
        cursor.close()
        conn.close()

        # who is being tried, and from where. A real account is the same key
        # whether they typed the username or the email
        ip = request.remote_addr or "unknown"
        key = f"user:{user['User_id']}" if user else "name:" + identifier.lower()[:240]

        # checked BEFORE the password, so the right password can't sneak through a lock
        if login_locked(key, ip):
            flash(f"Too many failed attempts. Please wait {LOCK_MINUTES} minutes and try again.", "error")
            return redirect(url_for("login", next=next_page))

        if user and user["Password_hash"] and check_password_hash(user["Password_hash"], password):
            clear_login_failures(key, ip)
            session.clear()
            # remember who logged in
            session["user_id"] = user["User_id"]
            session["username"] = user["Username"]
            session["version"] = user["Session_version"]
            return redirect(next_page or url_for("dashboard"))

        record_login_failure(key, ip)
        # same message whatever was wrong, so strangers can't test which accounts exist
        flash("Invalid username or password.", "error")
        return redirect(url_for("login", next=next_page))
    # A6: already logged in → no need for the login form
    if "user_id" in session:
        return redirect(next_page or url_for("dashboard"))

    return render_template("login.html", next_page=next_page)


# only works if you're logged in
@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return login_redirect()
    # stays True until logout clears the session, so refreshing keeps the "new account" greeting
    new_user = session.get("new_user", False)

    # look up what this user has filled in so far
    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM users WHERE User_id = %s", (session["user_id"],))
    user = cursor.fetchone()
    cursor.execute("SELECT COUNT(*) AS total FROM projects WHERE User_id = %s", (session["user_id"],))
    project_count = cursor.fetchone()["total"]
        # only APPROVED testimonials count — a pending one isn't on your portfolio yet
    cursor.execute(
        "SELECT COUNT(*) AS total FROM social_proof "
        "WHERE User_id = %s AND Type = 'testimonial' AND Status = 'approved'",
        (session["user_id"],)
    )
    testimonial_count = cursor.fetchone()["total"]
    cursor.close()
    conn.close()

    # each step: (what to show, is it done?, where to go to do it)
    steps = [
        ("Add your full name",       bool(user["Full_name"]),     "/profile"),
        ("Write a headline",         bool(user["Role_headline"]), "/profile"),
        ("Write your bio",           bool(user["Bio"]),           "/profile"),
        ("List your skills",         bool(user["Skills"]),        "/profile"),
        ("Add your first project",   project_count > 0,           "/projects"),
        ("Add a testimonial",        testimonial_count > 0,       "/testimonials"),
    ]
    done = sum(1 for step in steps if step[1])
    percent = round(done / len(steps) * 100)

    return render_template("dashboard.html", username=session["username"], new_user=new_user,
                           steps=steps, done=done, percent=percent)


# tidies a pasted link: adds https:// if missing and checks the website
# domain="github.com" → must be on GitHub;  domain=None → any real website
# returns (clean_link, error_message) — one of them is always None
def clean_link(value, domain=None):
    value = value.strip()
    if not value:
        return None, None                   # left empty → fine, it's optional

    if not value.lower().startswith(("http://", "https://")):
        value = "https://" + value          # "linkedin.com/in/me" → "https://linkedin.com/in/me"

    host = urlparse(value).netloc.lower()   # "https://www.linkedin.com/in/me" → "www.linkedin.com"
    if domain:
        if host != domain and not host.endswith("." + domain):
            return None, f"That doesn't look like a {domain} link."
    elif "." not in host:
        return None, "That doesn't look like a web address."

    return value, None

# tidies a phone number: "+234 (801) 234-5678" → "+2348012345678"
# returns (clean_phone, error_message), like clean_link
def clean_phone(value):
    value = value.strip()
    if not value:
        return None, None                  # left empty → fine, it's optional

    number = re.sub(r"[ ().\-]", "", value)            # drop spaces, brackets, dots and dashes
    if not re.fullmatch(r"\+[1-9][0-9]{7,14}", number):
        return None, "Please enter your phone number with its country code, like +234 801 234 5678."
    return number, None

# a YouTube / Vimeo / Loom link → the address that plays it inside a page, or None
#   youtube.com/watch?v=ID, youtu.be/ID, youtube.com/shorts/ID  → youtube-nocookie.com/embed/ID
#   vimeo.com/123456789                                         → player.vimeo.com/video/123456789
#   loom.com/share/<id>                                         → loom.com/embed/<id>
def video_embed(link):
    if not link:
        return None
    parts = urlparse(link)
    host = parts.netloc.lower().removeprefix("www.").removeprefix("m.")
    path = parts.path.strip("/")
    if host == "youtube.com":
        video_id = parse_qs(parts.query).get("v", [""])[0] if path == "watch" else path.split("/")[-1]
        if path == "watch" or path.startswith(("shorts/", "embed/")):
            if re.fullmatch(r"[A-Za-z0-9_-]{11}", video_id):
                return f"https://www.youtube-nocookie.com/embed/{video_id}"
    if host == "youtu.be" and re.fullmatch(r"[A-Za-z0-9_-]{11}", path):
        return f"https://www.youtube-nocookie.com/embed/{path}"
    if host == "vimeo.com" and re.fullmatch(r"[0-9]{6,12}", path):
        return f"https://player.vimeo.com/video/{path}"
    if host == "loom.com" and re.fullmatch(r"share/[0-9a-f]{32}", path):
        return f"https://www.loom.com/embed/{path.split('/')[1]}"
    return None


# the Demo video box: tidies the link and checks we can play it
def clean_video(value):
    link, error = clean_link(value)
    if error or not link:
        return None, error
    if video_embed(link) is None:
        return None, "Please use a YouTube, Vimeo or Loom video link."
    return link, None

# GitHub's language names match our labels ("Python", "C#"), so flip LANGUAGES around:
# {"Python": "python", "C#": "csharp", ...}
GITHUB_TO_SLUG = {label: slug for slug, label in LANGUAGES}

# SCSS and Less are CSS with extra features, so they count as CSS
GITHUB_TO_SLUG["SCSS"] = "css"
GITHUB_TO_SLUG["Less"] = "css"

# "https://github.com/ony-eazy/myfolio" → ("ony-eazy", "myfolio")
# returns None if it isn't a github.com/owner/repo link
def parse_github_repo(github_url):
    link, error = clean_link(github_url, "github.com")
    if not link:
        return None

    parts = urlparse(link).path.strip("/").split("/")
    if len(parts) < 2:
        return None

    owner, repo = parts[0], parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]   # drop a trailing ".git"
    return owner, repo


# asks GitHub's API about a PUBLIC repository
# returns a dictionary of details, or None if GitHub can't find it
def fetch_github_repo(github_url):
    parsed = parse_github_repo(github_url)
    if not parsed:
        return None
    owner, repo = parsed

    api = f"https://api.github.com/repos/{owner}/{repo}"
    headers = {"Accept": "application/vnd.github+json"}

    try:
        info = requests.get(api, headers=headers, timeout=5)
        if info.status_code != 200:
            return None
        langs = requests.get(api + "/languages", headers=headers, timeout=5)
    except requests.RequestException:
        return None

    data = info.json()
    lang_data = langs.json() if langs.status_code == 200 else {}

    # GitHub lists them biggest first; SCSS + CSS would both become "css", so drop repeats
    languages = [GITHUB_TO_SLUG.get(name, name.lower().replace(" ", "-")) for name in lang_data]
    languages = list(dict.fromkeys(languages))

    return {
        "title": data["name"],
        "description": data["description"],              # can be None if the repo has none
        "homepage": data["homepage"],                    # the repo's "website" link, if set
        "stars": data["stargazers_count"],
        "github_url": data["html_url"],                  # the clean, official link
        "languages": languages,
        "topics": data.get("topics", []),                # the repo's tags, e.g. ["flask", "mysql"]
    }

def github_stats(github_url):
    parsed = parse_github_repo(github_url) if github_url else None
    if not parsed:
        return None, None
    owner, repo = parsed

    try:
        reply = requests.get(
            f"https://api.github.com/repos/{owner}/{repo}",
            headers={"Accept": "application/vnd.github+json"},
            timeout=5,
        )
        if reply.status_code != 200:
            return None, None
        data = reply.json()
    except (requests.RequestException, ValueError):
        return None, None  # GitHub down, slow, or sent back something odd

    pushed_at = None
    if data.get("pushed_at"):
                # GitHub's text "2026-11-20T14:03:11Z" → a real Python date MySQL can store
        pushed_at = datetime.strptime(data["pushed_at"], "%Y-%m-%dT%H:%M:%SZ")
    return data.get("stargazers_count"), pushed_at

# finds an open testimonial link: exists, unused, under 30 days old
# also brings back who it's for, their GitHub/Discord (for the "can't verify as yourself" check)
def find_open_request(token):
    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT r.Token, r.User_id, r.Project_id, u.Username, u.Full_name, "
        "u.Full_name AS Owner_name, u.Email AS Owner_email, "
        "u.Github_url AS Owner_github, u.Discord_username AS Owner_discord, "
        "p.Title AS Project_title "
        "FROM testimonial_requests r "
        "JOIN users u ON u.User_id = r.User_id "
        "LEFT JOIN projects p ON p.Project_id = r.Project_id "
        "WHERE r.Token = %s AND r.Used_at IS NULL "
        "AND r.Created_at > NOW() - INTERVAL %s DAY",
        (token, REQUEST_DAYS)
    )
    req = cursor.fetchone()
    cursor.close()
    conn.close()
    return req


# swaps the one-time code for a token, then asks the site who signed in
# returns {"via", "id", "handle", "name", "avatar", "url"} — or None if anything fails
def fetch_identity(provider, code):
    settings = OAUTH_PROVIDERS[provider]
    try:
        token_reply = requests.post(
            settings["token_url"],
            data={
                "client_id": settings["client_id"],
                "client_secret": settings["client_secret"],
                "code": code,
                "grant_type": "authorization_code",
                "redirect_uri": url_for("oauth_callback", provider=provider, _external=True),
            },
            headers={"Accept": "application/json"},
            timeout=5,
        )
        access_token = token_reply.json().get("access_token")
        if not access_token:
            return None

        user_reply = requests.get(
            settings["user_url"],
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            timeout=5,
        )
        if user_reply.status_code != 200:
            return None
        data = user_reply.json()
    except (requests.RequestException, ValueError):
        return None          # site down, timed out, or sent back something that isn't JSON

    # each site describes people differently — turn its answer into OUR shape
    if provider == "github":
        return {
            "via": "github",
            "id": str(data["id"]),                    # permanent account number
            "handle": data["login"],                  # "sarahdev"
            "name": data.get("name") or data["login"],   # not everyone sets a display name
            "avatar": data.get("avatar_url"),
            "url": data.get("html_url"),              # "https://github.com/sarahdev"
        }
    if provider == "discord":
        user_id = data["id"]
        if data.get("avatar"):
            avatar = f"https://cdn.discordapp.com/avatars/{user_id}/{data['avatar']}.png"
        else:
            # no picture set → one of Discord's 6 default avatars, picked from the account number
            avatar = f"https://cdn.discordapp.com/embed/avatars/{(int(user_id) >> 22) % 6}.png"
        return {
            "via": "discord",
            "id": user_id,                                    # permanent account number
            "handle": data["username"],                       # "sarah_dev"
            "name": data.get("global_name") or data["username"],   # display name, if they set one
            "avatar": avatar,
            "url": None,                                      # no public profile link
        }
    if provider == "linkedin":
        return {
            "via": "linkedin",
            "id": data["sub"],                 # LinkedIn's permanent ID for this person
            "handle": None,                    # LinkedIn has no public username
            "name": data.get("name") or "LinkedIn member",
            "avatar": data.get("picture"),
            "url": None,                       # LinkedIn doesn't share profile links
        }
    return None


# True if the person verifying is the portfolio owner themselves
def is_owner_identity(identity, req):
    if identity["via"] == "github" and req["Owner_github"]:
        owner_login = urlparse(req["Owner_github"]).path.strip("/").split("/")[0]
        return identity["handle"].lower() == owner_login.lower()
    if identity["via"] == "discord" and req["Owner_discord"]:
        return identity["handle"].lower() == req["Owner_discord"].lower()
    if identity["via"] == "linkedin" and req["Owner_name"]:
        return identity["name"].strip().lower() == req["Owner_name"].strip().lower()
    return False

# what someone still needs before they can publish — an empty list means "ready"
# each item: (what to show, where to go to fix it)
def publish_missing(user, project_count):
    missing = []
    if not user["Full_name"]:
        missing.append(("Add your full name", "#full_name"))
    if project_count == 0:
        missing.append(("Add at least one project", "/projects/new"))
    return missing

# the rules for a username and email (same as signup; the email must be one we can send to)
def account_errors(username, email):
    errors = []
    if not re.fullmatch(r"[A-Za-z0-9_.]{3,30}", username):
        errors.append("Usernames are 3–30 characters: letters, numbers, _ and . (no spaces).")
    if not valid_email(email):
        errors.append("Please enter a valid email address.")
    return errors

# shows the logged-in user's profile AND saves it when the form is submitted
@app.route("/profile", methods=["GET", "POST"])
def profile():
    if "user_id" not in session:
        return login_redirect()

    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM users WHERE User_id = %s", (session["user_id"],))
    user = cursor.fetchone()
    cursor.execute("SELECT COUNT(*) AS total FROM projects WHERE User_id = %s", (session["user_id"],))
    missing = publish_missing(user, cursor.fetchone()["total"])

    # normal visit → show what's saved
    if request.method == "GET":
        cursor.close()
        conn.close()
        return render_template("profile.html", user=user, missing=missing)

    # the form was submitted → read it
    username = request.form.get("username", user["Username"]).strip()
    email = request.form.get("email", user["Email"]).strip().lower()
    full_name = request.form["full_name"].strip()
    # optional fields: an empty box becomes None, so the database stores NULL
    role_headline = request.form["role_headline"].strip() or None
    bio = request.form["bio"].strip() or None
    skills = request.form["skills"].strip() or None

    # links: tidied and checked by clean_link()
    github_url, github_error = clean_link(request.form["github_url"], "github.com")
    linkedin_url, linkedin_error = clean_link(request.form["linkedin_url"], "linkedin.com")

    # Discord: a username, not a link — drop a leading @ and store it in lowercase
    discord_username = request.form["discord_username"].strip().lstrip("@").lower() or None

    # phone and email are only public if they tick the box
    phone, phone_error = clean_phone(request.form.get("phone", ""))
    show_phone = 1 if phone and request.form.get("show_phone") else 0
    show_email = 1 if request.form.get("show_email") else 0

    # collect every problem so the user sees them all at once
    errors = []
    changing_login = username != user["Username"] or email != user["Email"].lower()
    if changing_login:
        errors += account_errors(username, email)
        if not check_password_hash(user["Password_hash"] or "", request.form.get("current_password", "")):
            errors.append("Enter your current password to change your username or email.")
    if not full_name:
        errors.append("Full name can't be empty.")
    elif len(full_name) > 100:
        errors.append("Your full name is too long (100 characters max).")
    if bio and len(bio) > 1000:
        errors.append("Your bio is too long — please keep it under 1000 characters.")
    if github_error:
        errors.append(github_error)
    if linkedin_error:
        errors.append(linkedin_error)
    if discord_username and not re.fullmatch(r"[a-z0-9_.]{2,32}", discord_username):
        errors.append("Discord usernames are 2–32 characters: letters, numbers, _ and .")
    if phone_error:
        errors.append(phone_error)

    if not errors:
        try:
            cursor.execute(
                "UPDATE users SET Username = %s, Email = %s, "
                "Full_name = %s, Role_headline = %s, Bio = %s, Skills = %s, "
                "Github_url = %s, Linkedin_url = %s, Discord_username = %s, "
                "Phone = %s, Show_phone = %s, Show_email = %s "
                "WHERE User_id = %s",
                (username, email, full_name, role_headline, bio, skills,
                 github_url, linkedin_url, discord_username,
                 phone, show_phone, show_email, session["user_id"])
            )
            conn.commit()
        except mysql.connector.IntegrityError as err:
            # the UNIQUE rule refused it: someone else already has that username or email
            conn.rollback()
            taken = "email" if "Email_UNIQUE" in str(err) else "username"
            errors.append(f"That {taken} is already taken.")
    cursor.close()
    conn.close()

    if errors:
        for error in errors:
            flash(error, "error")
        # show the form again WITH what they typed, so nothing is lost
        user.update(
            Username=username, Email=email, Full_name=full_name, Role_headline=role_headline,
            Bio=bio, Skills=skills, Github_url=request.form["github_url"],
            Linkedin_url=request.form["linkedin_url"], Discord_username=request.form["discord_username"],
            Phone=request.form.get("phone", ""),
            Show_phone=1 if request.form.get("show_phone") else 0, Show_email=show_email
        )
        return render_template("profile.html", user=user, missing=missing), 400

    session["username"] = username          # the topbar's name and "View portfolio" use this
    flash("Profile updated!", "success")
    return redirect(url_for("profile"))

# upload or replace the profile photo
@app.route("/profile/photo", methods=["POST"])
def upload_photo():
    if "user_id" not in session:
        return login_redirect()

    upload = request.files.get("photo")
    if not upload or not upload.filename:
        flash("Please choose an image.", "error")
        return redirect(url_for("profile") + "#photo")
    try:
        new_name = save_image(upload, "profile")          # all the checks from piece 2
    except ImageError as problem:
        flash(str(problem), "error")
        return redirect(url_for("profile") + "#photo")

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT Photo FROM users WHERE User_id = %s", (session["user_id"],))
    old_name = cursor.fetchone()[0]
    cursor.execute("UPDATE users SET Photo = %s WHERE User_id = %s", (new_name, session["user_id"]))
    conn.commit()
    cursor.close()
    conn.close()

    delete_image(old_name)        # only once the new one is safely saved
    flash("Profile photo updated!", "success")
    return redirect(url_for("profile") + "#photo")


# remove the profile photo (back to initials)
@app.route("/profile/photo/remove", methods=["POST"])
def remove_photo():
    if "user_id" not in session:
        return login_redirect()

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT Photo FROM users WHERE User_id = %s", (session["user_id"],))
    old_name = cursor.fetchone()[0]
    cursor.execute("UPDATE users SET Photo = NULL WHERE User_id = %s", (session["user_id"],))
    conn.commit()
    cursor.close()
    conn.close()

    delete_image(old_name)
    flash("Profile photo removed.", "success")
    return redirect(url_for("profile") + "#photo")

# turns the public portfolio on or off
@app.route("/profile/publish", methods=["POST"])
def publish_profile():
    if "user_id" not in session:
        return login_redirect()

    action = request.form.get("action")
    if action not in ("publish", "unpublish"):
        abort(400)                  # someone edited the form

    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    if action == "publish":
        # check the minimum HERE too — a disabled button can be re-enabled in the browser
        cursor.execute("SELECT Full_name FROM users WHERE User_id = %s", (session["user_id"],))
        user = cursor.fetchone()
        cursor.execute("SELECT COUNT(*) AS total FROM projects WHERE User_id = %s", (session["user_id"],))
        project_count = cursor.fetchone()["total"]
        missing = publish_missing(user, project_count)
        if missing:
            cursor.close()
            conn.close()
            flash("Before publishing: " + ", ".join(label.lower() for label, link in missing) + ".", "error")
            return redirect(url_for("profile"))

    cursor.execute(
        "UPDATE users SET Is_published = %s WHERE User_id = %s",
        (1 if action == "publish" else 0, session["user_id"])
    )
    conn.commit()
    cursor.close()
    conn.close()

    if action == "publish":
        flash("🎉 Your portfolio is live!", "success")
    else:
        flash("Your portfolio is private again.", "success")
    return redirect(url_for("profile"))

# shows the logged-in user's projects, optionally filtered by language
@app.route("/projects")
def projects():
    if "user_id" not in session:
        return login_redirect()
    # /projects?lang=python  →  "python"      /projects  →  None (show all)
    lang = request.args.get("lang")
    known_slugs = [slug for slug, label in LANGUAGES]  

    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    if lang in known_slugs:
        # projects that use this language (among others)
        cursor.execute(
            "SELECT DISTINCT p.* FROM projects p "
            "JOIN project_languages pl ON pl.Project_id = p.Project_id "
            "WHERE p.User_id = %s AND pl.Language = %s "
            "ORDER BY p.Created_at DESC",
            (session["user_id"], lang)
        )
    elif lang == "other":
        # projects with NO languages, or with at least one language not in the list
        placeholders = ", ".join(["%s"] * len(known_slugs))
        cursor.execute(
            f"SELECT p.* FROM projects p WHERE p.User_id = %s AND ("
            f"  NOT EXISTS (SELECT 1 FROM project_languages pl WHERE pl.Project_id = p.Project_id)"
            f"  OR EXISTS (SELECT 1 FROM project_languages pl"
            f"             WHERE pl.Project_id = p.Project_id AND pl.Language NOT IN ({placeholders}))"
            f") ORDER BY p.Created_at DESC",
            (session["user_id"], *known_slugs)
        )
    else:
        # no filter (or a made-up ?lang=) → show everything
        lang = None
        cursor.execute(
            "SELECT * FROM projects WHERE User_id = %s ORDER BY Created_at DESC",
            (session["user_id"],)
        )
    user_projects = cursor.fetchall()

    # every language of every one of this user's projects, for the badges
    cursor.execute(
        "SELECT pl.Project_id, pl.Language FROM project_languages pl "
        "JOIN projects p ON p.Project_id = pl.Project_id "
        "WHERE p.User_id = %s",
        (session["user_id"],)
    )
    langs_by_project = {}
    for row in cursor.fetchall():
                langs_by_project.setdefault(row["Project_id"], []).append(row["Language"])

    shots = images_by_project(cursor, [p["Project_id"] for p in user_projects])
    cursor.close()
    conn.close()

    # lets the page turn "csharp" back into "C#"

        # lets the page turn "csharp" back into "C#"
    labels = dict(LANGUAGES)
    labels["other"] = "Other"


    return render_template("projects.html", projects=user_projects, lang=lang,
                           labels=labels, langs_by_project=langs_by_project, shots=shots)

# reads the add/edit project form (used by both routes)
# returns (values, languages, errors)
def read_project_form():
    values = {
        "title": request.form["title"].strip(),
        "description": request.form["description"].strip() or None,
        "problem": request.form["problem"].strip() or None,
        "process": request.form["process"].strip() or None,
        "tools": request.form["tools"].strip() or None,
        "results": request.form["results"].strip() or None,
    }
    values["github_url"], github_error = clean_link(request.form["github_url"], "github.com")
    values["project_link"], link_error = clean_link(request.form["project_link"])   # any website
    values["video_url"], video_error = clean_video(request.form.get("video_url", "")) 

    # languages: the ticked boxes plus anything typed in "Other languages"
    languages = request.form.getlist("languages")
    name_to_slug = {label.lower(): slug for slug, label in LANGUAGES}
    for name in request.form["other_languages"].split(","):
        name = name.strip().lower()
        if name:
            languages.append(name_to_slug.get(name, name.replace(" ", "-")))
    languages = list(dict.fromkeys(languages))              # remove duplicates, keep order

    errors = []
    if not values["title"]:
        errors.append("Your project needs a title.")
    if github_error:
        errors.append(github_error)
    if link_error:
        errors.append(link_error)
    if video_error:
        errors.append(video_error)
    if any(len(slug) > 45 for slug in languages):
        errors.append("One of your languages is too long.")

    return values, languages, errors


# shows the add-project form AND saves the new project
@app.route("/projects/new", methods=["GET", "POST"])
def new_project():
    if "user_id" not in session:
        return login_redirect()

    if request.method == "POST":
        values, languages, errors = read_project_form()

        names = []
        if not errors:
            names, image_errors = save_screenshots(MAX_PROJECT_IMAGES)
            errors += image_errors
        if errors:
            for error in errors:
                flash(error, "error")
            # show the form again WITH what they typed, so nothing is lost
            return render_template("project_form.html", form=request.form, selected=languages, images=[])

        # ⭐ + last push from GitHub (None, None if there's no GitHub link)
        stars, pushed_at = github_stats(values["github_url"])


        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO projects (User_id, Title, Description, Github_url, Project_link, Video_url, "
            "Problem, Process, Tools, Results, Github_stars, Github_pushed_at, Created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW())",
            (session["user_id"], values["title"], values["description"], values["github_url"],
             values["project_link"], values["video_url"], values["problem"], values["process"],
             values["tools"], values["results"], stars, pushed_at)
        )
        project_id = cursor.lastrowid

        for slug in languages:
            cursor.execute(
                "INSERT INTO project_languages (Project_id, Language) VALUES (%s, %s)",
                (project_id, slug)
            )

        for position, name in enumerate(names):     # 0 = the cover
            cursor.execute(
                "INSERT INTO project_images (Project_id, File_name, Position) VALUES (%s, %s, %s)",
                (project_id, name, position)
            )

        conn.commit()
        cursor.close()
        conn.close()

        flash("Project added!", "success")
        return redirect(url_for("projects"))
    # normal visit → show the empty form
    return render_template("project_form.html", form={}, selected=[], images=[])


# shows a project's form filled in AND saves the changes
@app.route("/projects/<int:project_id>/edit", methods=["GET", "POST"])
def edit_project(project_id):
    if "user_id" not in session:
        return login_redirect()

    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    # only find the project if it belongs to the logged-in user
    cursor.execute(
        "SELECT * FROM projects WHERE Project_id = %s AND User_id = %s",
        (project_id, session["user_id"])
    )
    project = cursor.fetchone()
    if project is None:
        cursor.close()
        conn.close()
        abort(404)                      # doesn't exist, or isn't theirs

    cursor.execute(
        "SELECT Image_id, File_name FROM project_images WHERE Project_id = %s ORDER BY Position, Image_id",
        (project_id,)
    )
    images = cursor.fetchall()

    if request.method == "POST":
        values, languages, errors = read_project_form()

        # which current screenshots to remove (only ones that really belong to this project)
        own_ids = {img["Image_id"] for img in images}
        remove_ids = {i for i in request.form.getlist("remove_images", type=int) if i in own_ids}
        names = []
        if not errors:
            room = MAX_PROJECT_IMAGES - (len(images) - len(remove_ids))
            names, image_errors = save_screenshots(room)
            errors += image_errors
        if errors:
            cursor.close()
            conn.close()
            for error in errors:
                flash(error, "error")
            return render_template("project_form.html", form=request.form,
                                   selected=languages, editing=project, images=images)

        stars, pushed_at = github_stats(values["github_url"])
        # GitHub didn't answer, but the link is the same as before → keep the numbers we had
        if stars is None and values["github_url"] == project["Github_url"]:
            stars, pushed_at = project["Github_stars"], project["Github_pushed_at"]

        cursor.execute(
            "UPDATE projects SET Title = %s, Description = %s, Github_url = %s, Project_link = %s, "
            "Video_url = %s, Problem = %s, Process = %s, Tools = %s, Results = %s, "
            "Github_stars = %s, Github_pushed_at = %s "
            "WHERE Project_id = %s AND User_id = %s",
            (values["title"], values["description"], values["github_url"], values["project_link"],
             values["video_url"], values["problem"], values["process"], values["tools"], values["results"],
             stars, pushed_at, project_id, session["user_id"])
        )

        # replace the languages: remove the old list, then add the new one
        cursor.execute("DELETE FROM project_languages WHERE Project_id = %s", (project_id,))
        for slug in languages:
            cursor.execute(
                "INSERT INTO project_languages (Project_id, Language) VALUES (%s, %s)",
                (project_id, slug)
            )

        # screenshots: remove the ticked ones, add the new ones, then number them 0, 1, 2 again
        removed = [img["File_name"] for img in images if img["Image_id"] in remove_ids]
        for image_id in remove_ids:
            cursor.execute("DELETE FROM project_images WHERE Image_id = %s AND Project_id = %s",
                           (image_id, project_id))
        for name in names:
            cursor.execute("INSERT INTO project_images (Project_id, File_name, Position) VALUES (%s, %s, 99)",
                           (project_id, name))
        cursor.execute("SELECT Image_id FROM project_images WHERE Project_id = %s ORDER BY Position, Image_id",
                       (project_id,))
        for position, row in enumerate(cursor.fetchall()):
            cursor.execute("UPDATE project_images SET Position = %s WHERE Image_id = %s",
                           (position, row["Image_id"]))

        conn.commit()
        cursor.close()
        conn.close()

        for name in removed:          # only once the database change is saved
            delete_image(name)

        flash("Project updated!", "success")
        return redirect(url_for("projects"))

    # normal visit → fill the form with what's saved
    cursor.execute("SELECT Language FROM project_languages WHERE Project_id = %s", (project_id,))
    saved = [row["Language"] for row in cursor.fetchall()]
    cursor.close()
    conn.close()

    known = [slug for slug, label in LANGUAGES]
    form = {
        "title": project["Title"] or "",
        "github_url": project["Github_url"] or "",
        "project_link": project["Project_link"] or "",
        "description": project["Description"] or "",
        "problem": project["Problem"] or "",
        "process": project["Process"] or "",
        "tools": project["Tools"] or "",
        "results": project["Results"] or "",
        "video_url": project["Video_url"] or "",
        "github_stars": project["Github_stars"] or None,
        "github_pushed_at": project["Github_pushed_at"] or None,
        # languages without a checkbox (e.g. ruby) go back in the "Other languages" box
        "other_languages": ", ".join(slug for slug in saved if slug not in known),
    }
    return render_template("project_form.html", form=form, selected=saved, editing=project, images=images)

# deletes one of the logged-in user's projects
@app.route("/projects/<int:project_id>/delete", methods=["POST"])
def delete_project(project_id):
    if "user_id" not in session:
        return login_redirect()

    conn = get_db()
    cursor = conn.cursor()
    # the files have to be listed BEFORE the rows disappear
    cursor.execute(
        "SELECT i.File_name FROM project_images i JOIN projects p ON p.Project_id = i.Project_id "
        "WHERE p.Project_id = %s AND p.User_id = %s",
        (project_id, session["user_id"])
    )
    files = [row[0] for row in cursor.fetchall()]
    # AND User_id: you can only delete YOUR projects (same IDOR check as edit)
    cursor.execute(
        "DELETE FROM projects WHERE Project_id = %s AND User_id = %s",
        (project_id, session["user_id"])
    )
    deleted = cursor.rowcount        # how many rows were removed: 1, or 0 if it wasn't theirs
    conn.commit()
    cursor.close()
    conn.close()

    if deleted == 0:
        abort(404)

    for name in files:
        delete_image(name)

    flash("Project deleted.", "success")

    # that was their LAST project → a live portfolio with no projects breaks the minimum, so hide it
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE users SET Is_published = 0 "
        "WHERE User_id = %s AND Is_published = 1 "
        "AND NOT EXISTS (SELECT 1 FROM projects WHERE User_id = %s)",
        (session["user_id"], session["user_id"])
    )
    if cursor.rowcount:
        flash("Your portfolio is now private, because it has no projects. Add one to publish again.", "error")
    conn.commit()
    cursor.close()
    conn.close()

    return redirect(url_for("projects"))



# returns GitHub info as JSON — the add-project form's "Detect" button will use this
# try it:  /api/github?url=github.com/pallets/flask
@app.route("/api/github")
def api_github():
    if "user_id" not in session:
        return jsonify({"error": "Please log in first."}), 401

    repo = fetch_github_repo(request.args.get("url", ""))
    if repo is None:
        return jsonify({"error": "Couldn't find that public GitHub repository."}), 404

    return jsonify(repo)


# the owner's testimonials page: make links, see open links, see what people wrote
@app.route("/testimonials")
def testimonials():
    if "user_id" not in session:
        return login_redirect()

    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    # your projects, for the "About" dropdown
    cursor.execute(
        "SELECT Project_id, Title FROM projects WHERE User_id = %s ORDER BY Title",
        (session["user_id"],)
    )
    my_projects = cursor.fetchall()

    # links that haven't been used AND are less than 30 days old (+ the project's title, if any)
    cursor.execute(
        "SELECT r.Token, r.Label, r.Created_at, p.Title AS Project_title "
        "FROM testimonial_requests r "
        "LEFT JOIN projects p ON p.Project_id = r.Project_id "
        "WHERE r.User_id = %s AND r.Used_at IS NULL "
        "AND r.Created_at > NOW() - INTERVAL %s DAY "
        "ORDER BY r.Created_at DESC, r.Label",
        (session["user_id"], REQUEST_DAYS)
    )
    open_requests = cursor.fetchall()

    # what people wrote: pending first (needs your attention), then approved, then hidden
    cursor.execute(
        "SELECT s.*, p.Title AS Project_title "
        "FROM social_proof s "
        "LEFT JOIN projects p ON p.Project_id = s.Project_id "
        "WHERE s.User_id = %s AND s.Type = 'testimonial' "
        "ORDER BY FIELD(s.Status, 'pending', 'approved', 'hidden'), s.Created_at DESC",
        (session["user_id"],)
    )
    received = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template("testimonials.html", my_projects=my_projects,
                           open_requests=open_requests, received=received, days=REQUEST_DAYS,
                           max_links=MAX_LINKS_AT_ONCE,
                           provider_labels=VERIFY_LABELS)


# makes new single-use links: one for each name typed (one name per line)
@app.route("/testimonials/request", methods=["POST"])
def request_testimonial():
    if "user_id" not in session:
        return login_redirect()

    # one name per line; empty lines are skipped
    lines = request.form.get("labels", "").splitlines()
    labels = [line.strip()[:100] for line in lines if line.strip()]
    if not labels:
        labels = [None]                      # no names → one unlabelled link
    if len(labels) > MAX_LINKS_AT_ONCE:
        flash(f"You can create up to {MAX_LINKS_AT_ONCE} links at a time.", "error")
        return redirect(url_for("testimonials"))

    # "" (General) or anything that isn't a number → None
    project_id = request.form.get("project_id", type=int)

    conn = get_db()
    cursor = conn.cursor()

    # the dropdown can be edited in the browser, so check the project really is yours
    if project_id is not None:
        cursor.execute(
            "SELECT 1 FROM projects WHERE Project_id = %s AND User_id = %s",
            (project_id, session["user_id"])
        )
        if cursor.fetchone() is None:
            cursor.close()
            conn.close()
            flash("Please choose one of your own projects.", "error")
            return redirect(url_for("testimonials"))

    for label in labels:
        token = secrets.token_urlsafe(32)    # 43 random characters, e.g. "x7Kp2mQ9vLr..."
        cursor.execute(
            "INSERT INTO testimonial_requests (Token, User_id, Label, Project_id) "
            "VALUES (%s, %s, %s, %s)",
            (token, session["user_id"], label, project_id)
        )
    conn.commit()
    cursor.close()
    conn.close()

    if len(labels) == 1:
        flash("Link created! Copy it below and send it.", "success")
    else:
        flash(f"{len(labels)} links created! Copy them below and send one to each person.", "success")
    return redirect(url_for("testimonials"))


# cancels a link that hasn't been used (e.g. sent to the wrong person)
@app.route("/testimonials/request/<token>/cancel", methods=["POST"])
def cancel_request(token):
    if "user_id" not in session:
        return login_redirect()

    conn = get_db()
    cursor = conn.cursor()
    # AND User_id: only YOUR links.  AND Used_at IS NULL: used links are kept as a record
    cursor.execute(
        "DELETE FROM testimonial_requests "
        "WHERE Token = %s AND User_id = %s AND Used_at IS NULL",
        (token, session["user_id"])
    )
    conn.commit()
    cursor.close()
    conn.close()

    flash("Link cancelled.", "success")
    return redirect(url_for("testimonials"))

# approve or hide one of YOUR testimonials
@app.route("/testimonials/<int:proof_id>/status", methods=["POST"])
def set_testimonial_status(proof_id):
    if "user_id" not in session:
        return login_redirect()

    # the button sends "approved" or "hidden" — anything else is someone messing with the form
    new_status = request.form.get("status")
    if new_status not in ("approved", "hidden"):
        abort(400)

    conn = get_db()
    cursor = conn.cursor()

    # ownership check: is this testimonial yours?
    cursor.execute(
        "SELECT 1 FROM social_proof "
        "WHERE Proof_id = %s AND User_id = %s AND Type = 'testimonial'",
        (proof_id, session["user_id"])
    )
    if cursor.fetchone() is None:
        cursor.close()
        conn.close()
        abort(404)

    cursor.execute(
        "UPDATE social_proof SET Status = %s WHERE Proof_id = %s AND User_id = %s",
        (new_status, proof_id, session["user_id"])
    )
    conn.commit()
    cursor.close()
    conn.close()

    if new_status == "approved":
        flash("Approved! It will show on your portfolio.", "success")
    else:
        flash("Hidden. It won't show on your portfolio.", "success")
    return redirect(url_for("testimonials"))


# deletes a testimonial for good — only allowed once it's hidden
@app.route("/testimonials/<int:proof_id>/delete", methods=["POST"])
def delete_testimonial(proof_id):
    if "user_id" not in session:
        return login_redirect()

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "DELETE FROM social_proof "
        "WHERE Proof_id = %s AND User_id = %s AND Type = 'testimonial' AND Status = 'hidden'",
        (proof_id, session["user_id"])
    )
    deleted = cursor.rowcount
    conn.commit()
    cursor.close()
    conn.close()

    if deleted == 0:
        flash("Only your hidden testimonials can be deleted. Hide it first.", "error")
    else:
        flash("Testimonial deleted.", "success")
    return redirect(url_for("testimonials"))

# the PUBLIC page where someone writes a testimonial — no login needed
@app.route("/t/<token>", methods=["GET", "POST"])
def write_testimonial(token):
    req = find_open_request(token)
    if req is None:
        return render_template("testimonial_write.html", state="invalid"), 404

    owner_name = req["Full_name"] or req["Username"]

    # the owner opened their own link (e.g. to test it) — don't let them review themselves
    if session.get("user_id") == req["User_id"]:
        return render_template("testimonial_write.html", state="own_link",
                               owner_name=owner_name, req=req)

    # who they verified as (from the session, never the form) — only counts for THIS link
    verified = session.get("verified")
    if not verified or verified.get("token") != token:
        verified = None
    verified_label = VERIFY_LABELS[verified["via"]] if verified else None

    # Verify buttons: only sites whose keys are in .env
    providers = [(key, s["label"]) for key, s in OAUTH_PROVIDERS.items() if s["client_id"]]

    # everything the form needs, in one place (used for both normal visits and errors)
    page = dict(state="form", req=req, owner_name=owner_name, relationships=RELATIONSHIPS,
                verified=verified, verified_label=verified_label, providers=providers,
                code_sent=session.get("code_sent") == token)

    if request.method == "POST":
        # GitHub/Discord/LinkedIn confirm a name, so it can't be changed. An email doesn't, so it's typed
        if verified and verified["name"]:
            author_name = verified["name"][:100]
        else:
            author_name = request.form.get("author_name", "").strip()
        author_role = request.form.get("author_role", "").strip() or None
        relationship = request.form.get("relationship", "")
        content = request.form.get("content", "").strip()

        # optional: an address recruiters may use. Empty = stay private
        contact_email = request.form.get("contact_email", "").strip().lower() or None

        errors = []
        if contact_email and not valid_email(contact_email):
            errors.append("Please enter a valid contact email, or leave it empty.")
        elif contact_email and inbox(contact_email) == inbox(req["Owner_email"]):
            errors.append("The contact email must be yours, not the portfolio owner's.")
        if not author_name:
            errors.append("Please add your name.")
        elif len(author_name) > 100:
            errors.append("Your name is too long (100 characters max).")
        if author_role and len(author_role) > 150:
            errors.append("Your role is too long (150 characters max).")
        if relationship not in RELATIONSHIPS:
            errors.append("Please choose how you know them.")
        if len(content) < 20:
            errors.append("Please write at least a sentence or two (20+ characters).")
        elif len(content) > 1000:
            errors.append("Please keep it under 1000 characters.")

        if errors:
            for error in errors:
                flash(error, "error")
            return render_template("testimonial_write.html", form=request.form, **page)

        conn = get_db()
        cursor = conn.cursor()

        # "claim" the link first: only succeeds if nobody has used it yet
        cursor.execute(
            "UPDATE testimonial_requests SET Used_at = NOW() "
            "WHERE Token = %s AND Used_at IS NULL",
            (token,)
        )
        if cursor.rowcount == 0:
            # someone else used it in the split second since we checked
            conn.rollback()
            cursor.close()
            conn.close()
            return render_template("testimonial_write.html", state="invalid"), 404

        v = verified or {}     # empty dict → every .get() below gives None (= not verified)
        cursor.execute(
            "INSERT INTO social_proof (User_id, Project_id, Type, Content, Source, "
            "Author_name, Author_role, Relationship, Status, "
            "Verified_via, Verified_id, Verified_handle, Verified_url, Image_url, "
            "Verified_email,Contact_email,Created_at) "
            "VALUES (%s, %s, 'testimonial', %s, 'request', %s, %s, %s, 'pending', "
            "%s, %s, %s, %s, %s, %s, %s, NOW())",
            (req["User_id"], req["Project_id"], content,
             author_name, author_role, relationship,
             v.get("via"), v.get("id"), v.get("handle"), v.get("url"), v.get("avatar"),
             v.get("email"), contact_email)
        )
        conn.commit()          # both changes are saved together, or neither is
        cursor.close()
        conn.close()

        session.pop("verified", None)              # done with it
        session["thanked_owner"] = owner_name      # so the thank-you page can say who
        return redirect(url_for("testimonial_thanks"))

    # normal visit → empty form
    return render_template("testimonial_write.html", form={}, **page)


# shown after sending a testimonial
@app.route("/t/thanks")
def testimonial_thanks():
    owner_name = session.pop("thanked_owner", None)
    return render_template("testimonial_write.html", state="thanks", owner_name=owner_name)

# who owns /u/<username> — and may THIS visitor see it?
# returns (owner, is_owner). owner is None if the user doesn't exist OR is private to this visitor
def find_visible_owner(cursor, username):
    # only the PUBLIC columns — never Email or Password_hash, so they can't leak into a page
    cursor.execute(
        "SELECT User_id, Username, Full_name, Role_headline, Bio, Skills, "
        "Github_url, Linkedin_url, Discord_username, Is_published, Photo, "
        "CASE WHEN Show_phone = 1 THEN Phone END AS Phone, "
        "CASE WHEN Show_email = 1 THEN Email END AS Email "
        "FROM users WHERE Username = %s",
        (username,)
    )
    owner = cursor.fetchone()
    is_owner = owner is not None and session.get("user_id") == owner["User_id"]
    if owner is None or (not owner["Is_published"] and not is_owner):
        return None, False
    return owner, is_owner


# ⭐ and "Updated …" only when they make the project look good (the STAR_MIN / RECENT_DAYS rules)
def add_repo_flags(project):
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    project["show_stars"] = project["Github_stars"] is not None and project["Github_stars"] >= STAR_MIN
    project["show_updated"] = (project["Github_pushed_at"] is not None
                               and (now - project["Github_pushed_at"]).days <= RECENT_DAYS)


# {project id: [screenshot file names, cover first]} for a list of project ids
def images_by_project(cursor, project_ids):
    if not project_ids:
        return {}
    marks = ", ".join(["%s"] * len(project_ids))
    cursor.execute(
        f"SELECT Project_id, File_name FROM project_images WHERE Project_id IN ({marks}) "
        "ORDER BY Project_id, Position, Image_id",
        tuple(project_ids)
    )
    found = {}
    for row in cursor.fetchall():
        found.setdefault(row["Project_id"], []).append(row["File_name"])
    return found

# the PUBLIC portfolio page — what recruiters and clients see
@app.route("/u/<username>")
def portfolio(username):
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    owner, is_owner = find_visible_owner(cursor, username)
    if owner is None:
        cursor.close()
        conn.close()
        return render_template("portfolio.html", unavailable=True), 404

    # /u/DANIEL finds "daniel" (usernames ignore capitals) → send them to the one true address
    if owner["Username"] != username:
        cursor.close()
        conn.close()
        return redirect(url_for("portfolio", username=owner["Username"]), 301)

    cursor.execute(
        "SELECT Project_id, Title, Description, Image_url, Github_url, Project_link, "
        "Github_stars, Github_pushed_at "
        "FROM projects WHERE User_id = %s ORDER BY Created_at DESC",
        (owner["User_id"],)
    )
    all_projects = cursor.fetchall()

    cursor.execute(
        "SELECT pl.Project_id, pl.Language FROM project_languages pl "
        "JOIN projects p ON p.Project_id = pl.Project_id WHERE p.User_id = %s",
        (owner["User_id"],)
    )
    langs_by_project = {}
    for row in cursor.fetchall():
        langs_by_project.setdefault(row["Project_id"], []).append(row["Language"])
    shots = images_by_project(cursor, [p["Project_id"] for p in all_projects])

    # APPROVED testimonials only — verified ones first, then newest first

    # APPROVED testimonials only — verified ones first, then newest first
    cursor.execute(
        "SELECT s.Content, s.Author_name, s.Author_role, s.Relationship, s.Project_id, "
        "s.Verified_via, s.Verified_handle, s.Verified_url, s.Image_url, s.Proof_id, (s.Contact_email IS NOT NULL) AS Can_message,"
        "p.Title AS Project_title "
        "FROM social_proof s "
        "LEFT JOIN projects p ON p.Project_id = s.Project_id "
        "WHERE s.User_id = %s AND s.Type = 'testimonial' AND s.Status = 'approved' "
        "ORDER BY (s.Verified_via IS NULL), s.Created_at DESC",
        (owner["User_id"],)
    )
    testimonials = cursor.fetchall()
    cursor.close()
    conn.close()

    # ⭐ and "Updated …" only when they make the project look good
    for p in all_projects:
        add_repo_flags(p)

    # filter chips: only languages this person actually uses (list order first, then the rest A–Z)
    used = {slug for slugs in langs_by_project.values() for slug in slugs}
    lang_chips = [slug for slug, label in LANGUAGES if slug in used]
    lang_chips += sorted(used - set(lang_chips))

    lang = request.args.get("lang")
    if lang in used:
        shown = [p for p in all_projects if lang in langs_by_project.get(p["Project_id"], [])]
    else:
        lang, shown = None, all_projects          # no filter, or a made-up one → show all

    name = owner["Full_name"] or owner["Username"]
    initials = "".join(word[0] for word in name.split()[:2]).upper()      # "Daniel Onyia" → "DO"
    skills = [s.strip() for s in (owner["Skills"] or "").split(",") if s.strip()]

    return render_template(
        "portfolio.html", owner=owner, is_owner=is_owner, name=name, initials=initials,
        skills=skills, projects=shown, lang=lang, lang_chips=lang_chips,
                langs_by_project=langs_by_project, labels=dict(LANGUAGES), testimonials=testimonials,
        provider_labels=VERIFY_LABELS, shots=shots,
    )

# serves an uploaded image: /media/a3f9…c1.webp
@app.route("/media/<name>")
def media(name):
    # only names WE create: 32 hex letters + .webp — nothing else can be asked for
    if not re.fullmatch(r"[0-9a-f]{32}\.webp", name):
        abort(404)
    response = send_from_directory(UPLOAD_FOLDER, name, mimetype="image/webp")
    response.headers["X-Content-Type-Options"] = "nosniff"      # browsers must treat it as an image, nothing else
    response.headers["Cache-Control"] = "public, max-age=31536000, immutable"   # names never change, so cache for a year
    return response

# one project's full case study: /u/daniel/projects/5
@app.route("/u/<username>/projects/<int:project_id>")
def portfolio_project(username, project_id):
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    owner, is_owner = find_visible_owner(cursor, username)
    if owner is None:
        cursor.close()
        conn.close()
        return render_template("portfolio.html", unavailable=True), 404

    if owner["Username"] != username:
        cursor.close()
        conn.close()
        return redirect(url_for("portfolio_project", username=owner["Username"],
                                project_id=project_id), 301)

    # AND User_id: the project must belong to THIS portfolio — /u/alice/projects/<bob's id> → 404
    cursor.execute(
        "SELECT Project_id, Title, Description, Image_url, Github_url, Project_link, "
                "Problem, Process, Tools, Results, Github_stars, Github_pushed_at, Video_url "
        "FROM projects WHERE Project_id = %s AND User_id = %s",
        (project_id, owner["User_id"])
    )
    project = cursor.fetchone()
    name = owner["Full_name"] or owner["Username"]

    if project is None:
        cursor.close()
        conn.close()
        return render_template("portfolio_project.html", unavailable=True,
                               owner=owner, name=name), 404

    cursor.execute("SELECT Language FROM project_languages WHERE Project_id = %s", (project_id,))
    langs = [row["Language"] for row in cursor.fetchall()]
    shots = images_by_project(cursor, [project_id]).get(project_id, [])
    video = video_embed(project["Video_url"])        # the player address, or None

    # approved testimonials about THIS project — verified first
    cursor.execute(
        "SELECT s.Content, s.Author_name, s.Author_role, s.Relationship, s.Project_id, "
        "s.Verified_via, s.Verified_handle, s.Verified_url, s.Image_url, "
        "s.Proof_id, (s.Contact_email IS NOT NULL) AS Can_message, "
        "p.Title AS Project_title "
        "FROM social_proof s "
        "LEFT JOIN projects p ON p.Project_id = s.Project_id "
        "WHERE s.User_id = %s AND s.Project_id = %s "
        "AND s.Type = 'testimonial' AND s.Status = 'approved' "
        "ORDER BY (s.Verified_via IS NULL), s.Created_at DESC",
        (owner["User_id"], project_id)
    )
    testimonials = cursor.fetchall()
    cursor.close()
    conn.close()

    add_repo_flags(project)
    tools = [t.strip() for t in (project["Tools"] or "").split(",") if t.strip()]

    return render_template(
        "portfolio_project.html", owner=owner, is_owner=is_owner, name=name,
        project=project, langs=langs, tools=tools, testimonials=testimonials,
        labels=dict(LANGUAGES),
        provider_labels=VERIFY_LABELS, shots=shots, video=video,
    )

# EVERYTHING on one white page, made for "Save as PDF": /u/daniel/pdf
@app.route("/u/<username>/pdf")
def portfolio_pdf(username):
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    # same rule as the portfolio: private → only the owner
    owner, is_owner = find_visible_owner(cursor, username)
    if owner is None:
        cursor.close()
        conn.close()
        return render_template("portfolio.html", unavailable=True), 404

    if owner["Username"] != username:
        cursor.close()
        conn.close()
        return redirect(url_for("portfolio_pdf", username=owner["Username"]), 301)

    cursor.execute(
        "SELECT Project_id, Title, Description, Image_url, Github_url, Project_link, "
        "Problem, Process, Tools, Results, Github_stars, Github_pushed_at, Video_url "
        "FROM projects WHERE User_id = %s ORDER BY Created_at DESC",
        (owner["User_id"],)
    )
    projects = cursor.fetchall()

    cursor.execute(
        "SELECT pl.Project_id, pl.Language FROM project_languages pl "
        "JOIN projects p ON p.Project_id = pl.Project_id WHERE p.User_id = %s",
        (owner["User_id"],)
    )
    langs_by_project = {}
    for row in cursor.fetchall():
        langs_by_project.setdefault(row["Project_id"], []).append(row["Language"])
    shots =         images_by_project(cursor, [p["Project_id"] for p in projects])

    # approved only, verified first
    cursor.execute(
        "SELECT s.Content, s.Author_name, s.Author_role, s.Relationship, s.Project_id, "
        "s.Verified_via, s.Verified_handle, s.Verified_url, s.Image_url, "
        "s.Proof_id, (s.Contact_email IS NOT NULL) AS Can_message "
        "FROM social_proof s "
        "WHERE s.User_id = %s AND s.Type = 'testimonial' AND s.Status = 'approved' "
        "ORDER BY (s.Verified_via IS NULL), s.Created_at DESC",
        (owner["User_id"],)
    )
    quotes_by_project = {}          # {project id: [...]}, general ones are under None
    for t in cursor.fetchall():
        quotes_by_project.setdefault(t["Project_id"], []).append(t)
    cursor.close()
    conn.close()

    for p in projects:
        add_repo_flags(p)
        p["tool_list"] = [t.strip() for t in (p["Tools"] or "").split(",") if t.strip()]

    return render_template(
        "portfolio_pdf.html", owner=owner, name=owner["Full_name"] or owner["Username"],
        skills=[s.strip() for s in (owner["Skills"] or "").split(",") if s.strip()],
        projects=projects, langs_by_project=langs_by_project,
        quotes_by_project=quotes_by_project, labels=dict(LANGUAGES),
        provider_labels=VERIFY_LABELS, shots=shots
    )

MESSAGES_PER_IP = 5        # an hour, from one computer
MESSAGES_PER_QUOTE = 10    # a day, to one testimonial writer


# a recruiter messages a testimonial writer; the writer's address stays hidden
@app.route("/u/<username>/message/<int:proof_id>", methods=["GET", "POST"])
def portfolio_message(username, proof_id):
    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    owner, is_owner = find_visible_owner(cursor, username)
    if owner is None:
        cursor.close()
        conn.close()
        return render_template("portfolio.html", unavailable=True), 404

    # an APPROVED testimonial on THIS portfolio, whose writer said yes to messages
    cursor.execute(
        "SELECT s.Author_name, s.Contact_email, p.Title AS Project_title "
        "FROM social_proof s LEFT JOIN projects p ON p.Project_id = s.Project_id "
        "WHERE s.Proof_id = %s AND s.User_id = %s AND s.Type = 'testimonial' "
        "AND s.Status = 'approved' AND s.Contact_email IS NOT NULL",
        (proof_id, owner["User_id"])
    )
    quote = cursor.fetchone()
    name = owner["Full_name"] or owner["Username"]
    if quote is None:
        cursor.close()
        conn.close()
        return render_template("portfolio_message.html", state="unavailable",
                               owner=owner, name=name), 404

    page = dict(owner=owner, name=name, writer=quote["Author_name"], project=quote["Project_title"])

    if request.method == "POST":
        sender = request.form.get("sender_name", "").strip()
        sender_email = request.form.get("sender_email", "").strip().lower()
        text = request.form.get("message", "").strip()
        ip = request.remote_addr or "unknown"

        # the trap box: people never see it, bots fill it in → pretend it worked
        if request.form.get("website"):
            cursor.close()
            conn.close()
            return render_template("portfolio_message.html", state="sent", **page)

        errors = []
        if not sender or len(sender) > 100:
            errors.append("Please add your name (100 characters max).")
        if not valid_email(sender_email):
            errors.append("Please enter a valid email, so they can reply to you.")
        if len(text) < 20:
            errors.append("Please write a little more (20+ characters).")
        elif len(text) > 2000:
            errors.append("Please keep it under 2000 characters.")

        if not errors:
            cursor.execute(
                "SELECT SUM(Ip = %s AND Created_at > NOW() - INTERVAL 1 HOUR), "
                "SUM(Proof_id = %s) FROM contact_messages WHERE Created_at > NOW() - INTERVAL 1 DAY",
                (ip, proof_id)
            )
            row = cursor.fetchone()
            per_ip, per_quote = [int(n or 0) for n in row.values()]
            if per_ip >= MESSAGES_PER_IP or per_quote >= MESSAGES_PER_QUOTE:
                errors.append("Too many messages have been sent. Please try again later.")

        if errors:
            cursor.close()
            conn.close()
            for error in errors:
                flash(error, "error")
            return render_template("portfolio_message.html", state="form", form=request.form, **page), 400

        about = f" (about {quote['Project_title']})" if quote["Project_title"] else ""
        sent = send_email(
            quote["Contact_email"],
            f"A message about your testimonial for {name}",
            # plain-text version: for email programs that don't show the styled one
            f"{sender} sent you a message through Myfolio about the testimonial "
            f"you wrote for {name}{about}:\n\n"
            "----------------------------------------\n"
            f"{text}\n"
            "----------------------------------------\n\n"
            f"To answer, just reply to this email: it goes straight to {sender_email}.\n\n"
            "Your email address hasn't been shared with them, and only will be if you reply. "
            f"You're getting this because you allowed messages when you wrote the testimonial. "
            f"To stop them, ask {name} to hide it.",
            reply_to=sender_email,
            html=render_template("email_message.html", sender=sender, sender_email=sender_email,
                                 text=text, name=name, project=quote["Project_title"]),
        )
        if not sent:
            cursor.close()
            conn.close()
            flash("We couldn't send your message right now. Please try again later.", "error")
            return render_template("portfolio_message.html", state="form", form=request.form, **page), 503

        # only WHEN and FROM WHERE are kept — never the message itself
        cursor.execute("INSERT INTO contact_messages (Proof_id, Ip) VALUES (%s, %s)", (proof_id, ip))
        cursor.execute("DELETE FROM contact_messages WHERE Created_at < NOW() - INTERVAL 2 DAY")
        conn.commit()
        cursor.close()
        conn.close()
        return render_template("portfolio_message.html", state="sent", **page)

    cursor.close()
    conn.close()
    return render_template("portfolio_message.html", state="form", form={}, **page)

# step 1: send the testimonial writer to GitHub (or Discord / LinkedIn later)
@app.route("/t/<token>/verify/<provider>")
def start_verify(token, provider):
    settings = OAUTH_PROVIDERS.get(provider)
    if settings is None or not settings["client_id"]:
        abort(404)                       # unknown site, or its keys aren't in .env
    if find_open_request(token) is None:
        return render_template("testimonial_write.html", state="invalid"), 404

    # a random value we expect to get back — proves the reply is for THIS sign-in
    state = secrets.token_urlsafe(16)
    session["oauth"] = {"state": state, "token": token, "provider": provider}

    params = {
        "client_id": settings["client_id"],
        "redirect_uri": url_for("oauth_callback", provider=provider, _external=True),
        "state": state,
        "scope": settings["scope"],
        "response_type": "code",
    }
    return redirect(settings["authorize_url"] + "?" + urlencode(params))


# step 2: the site sends them back here
@app.route("/oauth/callback/<provider>")
def oauth_callback(provider):
    pending = session.pop("oauth", None)     # read it AND remove it — each state works once
    if pending is None:
        # no sign-in in progress (reloaded, or a different browser) — explain on its own page
        return render_template("testimonial_write.html", state="signin_expired"), 400

    back_to_form = url_for("write_testimonial", token=pending["token"])

    # they clicked "Cancel" on GitHub's page
    if request.args.get("error"):
        flash("Verification cancelled. You can still send your testimonial unverified.", "error")
        return redirect(back_to_form)

    # the state must match what we sent — otherwise this reply isn't for this sign-in
    if (provider != pending["provider"] or provider not in OAUTH_PROVIDERS
                        or not secrets.compare_digest(request.args.get("state", "").encode(),
                                          pending["state"].encode())):
        flash("Verification failed. Please try again.", "error")
        return redirect(back_to_form)

    req = find_open_request(pending["token"])
    if req is None:
        return render_template("testimonial_write.html", state="invalid"), 404

    identity = fetch_identity(provider, request.args.get("code", ""))
    if identity is None:
        flash("We couldn't verify you right now. Please try again.", "error")
        return redirect(back_to_form)

    if is_owner_identity(identity, req):
        flash("You can't verify as the portfolio owner.", "error")
        return redirect(back_to_form)

    # remember who they are — tied to THIS link only
    session["verified"] = dict(identity, token=pending["token"])
    label = OAUTH_PROVIDERS[provider]["label"]
    who = "@" + identity["handle"] if identity["handle"] else identity["name"]
    flash(f"Verified as {who} via {label}.", "success")
    return redirect(back_to_form)

# emails a code to the person writing the testimonial
@app.route("/t/<token>/email/send", methods=["POST"])
def send_writer_code(token):
    req = find_open_request(token)
    if req is None:
        return render_template("testimonial_write.html", state="invalid"), 404

    back = redirect(url_for("write_testimonial", token=token))
    if session.get("user_id") == req["User_id"]:
        return back                        # shows "This is your own link"

    email = request.form.get("email", "").strip().lower()
    if not valid_email(email):
        flash("Please enter a valid email address.", "error")
    elif inbox(email) == inbox(req["Owner_email"]):
        flash("You can't verify as the portfolio owner.", "error")
    else:
        error = send_code(req["User_id"], token, email)
        if error:
            flash(error, "error")
        else:
            session["code_sent"] = token   # show the code box for THIS link
            flash("We sent a 6-digit code to that email.", "success")
    return back


# checks the code the writer typed
@app.route("/t/<token>/email/confirm", methods=["POST"])
def confirm_writer_code(token):
    req = find_open_request(token)
    if req is None:
        return render_template("testimonial_write.html", state="invalid"), 404

    back = redirect(url_for("write_testimonial", token=token))
    if session.get("user_id") == req["User_id"]:
        return back

    email = check_code(token, request.form.get("code", "").strip())
    if email is None:
        flash("That code is wrong or has expired.", "error")
    else:
        session.pop("code_sent", None)
        session["verified"] = {"via": "email", "id": None, "handle": None, "name": None,
                               "avatar": None, "url": None, "email": email, "token": token}
        flash("Your email is verified.", "success")
    return back


# "Not you?" — forget the verification (e.g. signed in with the wrong account)
@app.route("/t/<token>/unverify")
def unverify(token):
    session.pop("verified", None)
    return redirect(url_for("write_testimonial", token=token))

# "Log out of all other devices" — this one stays logged in
@app.route("/account/logout-everywhere", methods=["POST"])
def logout_everywhere():
    if "user_id" not in session:
        return login_redirect()

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET Session_version = Session_version + 1 WHERE User_id = %s",
                   (session["user_id"],))
    cursor.execute("SELECT Session_version FROM users WHERE User_id = %s", (session["user_id"],))
    session["version"] = cursor.fetchone()[0]   # THIS browser gets the new number, so it stays in
    conn.commit()
    cursor.close()
    conn.close()

    flash("You've been logged out of all other devices.", "success")
    return redirect(url_for("profile"))

# confirm page + the actual delete — needs your password
@app.route("/account/delete", methods=["GET", "POST"])
def delete_account():
    if "user_id" not in session:
        return login_redirect()

    if request.method == "POST":
        password = request.form.get("password", "")

        conn = get_db()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT Password_hash FROM users WHERE User_id = %s", (session["user_id"],))
        user = cursor.fetchone()

        if not user or not user["Password_hash"] or not check_password_hash(user["Password_hash"], password):
            cursor.close()
            conn.close()
            flash("That password isn't right.", "error")
            return redirect(url_for("delete_account"))

        # the database cascade can't delete FILES — so list this account's images first
        cursor.execute("SELECT Photo FROM users WHERE User_id = %s", (session["user_id"],))
        files = [cursor.fetchone()["Photo"]]
        cursor.execute(
            "SELECT i.File_name FROM project_images i "
            "JOIN projects p ON p.Project_id = i.Project_id WHERE p.User_id = %s",
            (session["user_id"],)
        )
        files += [row["File_name"] for row in cursor.fetchall()]

        # ON DELETE CASCADE removes projects, languages, testimonials and links too
        cursor.execute("DELETE FROM users WHERE User_id = %s", (session["user_id"],))
        conn.commit()
        cursor.close()
        conn.close()

        for name in files:            # only once the account is really gone
            delete_image(name)

        session.clear()
        flash("Your account and everything in it has been deleted.", "success")
        return redirect(url_for("login"))

    return render_template("delete_account.html")

@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))

# runs when a form is sent without a valid token (e.g. the page was open too long)
# runs when a form is sent without a valid token (e.g. the page was open too long)
@app.errorhandler(CSRFError)
def handle_csrf_error(error):
    flash("Your form expired. Please try again.", "error")
    back = request.referrer
    # only send people back to a page on OUR site
    if not back or not back.startswith(request.host_url):
        back = url_for("dashboard")
    return redirect(back)


@app.route("/")
def index():
    return redirect(url_for("about"))   # the main address goes to the homepage


@app.route("/home")
def about():
    return render_template("home.html")


    



if __name__ == "__main__":
    # debug mode ONLY when .env says FLASK_DEBUG=1 — never on the live site
    app.run(debug=os.getenv("FLASK_DEBUG") == "1")