"""
End-to-end test for Myfolio.

What it does:
  Creates a throwaway account (zz_test_xxxxxx), goes through every feature —
  signup, login, profile, projects, CSRF, testimonials, delete project,
  delete account — then checks nothing is left behind in the database.
  If the test crashes halfway, the cleanup at the end still removes the account.

How to run it (from the MYFOLIO folder, with (.venv) active):
  python tests/e2e_test.py

It uses your real database (mydb), but only ever touches its own test account.
The Flask server does NOT need to be running — it talks to app.py directly.
"""
import io, os, re, sys, shutil, tempfile, secrets as _s
from pathlib import Path
from urllib.parse import urlparse, parse_qs

# find the project folder (the one above tests/) so "import app" works from anywhere
PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT))
os.chdir(PROJECT)
import app as m
import mysql.connector

def db():
    return mysql.connector.connect(host="localhost", user="root",
                                   password=os.getenv("DB_PASSWORD"), database="mydb")

def q(sql, args=()):
    c = db(); cur = c.cursor(); cur.execute(sql, args); rows = cur.fetchall(); c.close(); return rows

results = []
def check(name, ok, detail=""):
    results.append((ok, name, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""))

def token_of(client, path="/login"):
    html = client.get(path).data.decode()
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)

def post(client, path, data, page=None, follow=True):
    data = dict(data); data["csrf_token"] = token_of(client, page or path)
    return client.post(path, data=data, follow_redirects=follow)

U = "zz_test_" + _s.token_hex(3)
E = U + "@example.com"
PW = "Testpass1!"
uid = None
# restored at the end: the verify checks use pretend sign-ins instead of the real sites
real_post, real_get = m.requests.post, m.requests.get
# uploaded test images go to a temporary folder — never your real uploads/
real_uploads = m.UPLOAD_FOLDER
m.UPLOAD_FOLDER = tempfile.mkdtemp()
real_ids = {k: v["client_id"] for k, v in m.OAUTH_PROVIDERS.items()}
try:
    a = m.app.test_client()

    # ---------- signup validation ----------
    before = q("SELECT COUNT(*) FROM users")[0][0]
    r = post(a, "/submit_signup", {"username": "bad name/x", "email": "nope", "password": "weak",
                                   "confirmPassword": "different"}, page="/signup")
    body = r.data.decode()
    check("signup: bad input shows errors", "Usernames are 3" in body and "valid email" in body
          and "Passwords need" in body and "match" in body)
    check("signup: bad input creates no account", q("SELECT COUNT(*) FROM users")[0][0] == before)
    check("signup: after an error, username + email are refilled",
          'value="bad name/x"' in body and 'value="nope"' in body)
    check("signup: after an error, passwords are NOT refilled", 'value="weak"' not in body
          and 'value="different"' not in body)
    check("signup: username rules shown on the page", "3–30 characters" in body and "/u/" in body)

    # ---------- good signup ----------
    r = post(a, "/submit_signup", {"username": U, "email": E.upper(), "password": PW,
                                   "confirmPassword": PW}, page="/signup")
    check("signup: good input lands on dashboard", r.status_code == 200 and b"Account created" in r.data)
    row = q("SELECT User_id, Email, Created_at FROM users WHERE Username = %s", (U,))
    uid = row[0][0] if row else None
    check("signup: user saved", uid is not None)
    check("signup: email stored lowercase", row and row[0][1] == E)
    check("signup: Created_at filled in", row and row[0][2] is not None)

    # ---------- duplicate signup ----------
    b = m.app.test_client()
    r = post(b, "/submit_signup", {"username": U, "email": "other_" + E, "password": PW,
                                   "confirmPassword": PW}, page="/signup")
    body = r.data.decode()
    check("signup: taken username -> 'username is taken', no crash",
          r.status_code == 409 and "That username is taken" in body and "may already exist" not in body)
    check("signup: taken username keeps the email they typed", f'value="other_{E}"' in body)
    r = post(b, "/submit_signup", {"username": "zz_other_" + U[-6:], "email": E, "password": PW,
                                   "confirmPassword": PW}, page="/signup")
    body = r.data.decode()
    check("signup: taken email -> 'may already exist' + Log in link",
          r.status_code == 409 and "may already exist" in body and 'href="/login"' in body
          and "Log in instead" in body)
    check("signup: taken email creates no second account",
          q("SELECT COUNT(*) FROM users WHERE Email = %s", (E,))[0][0] == 1
          and q("SELECT COUNT(*) FROM users WHERE Username = %s", ("zz_other_" + U[-6:],))[0][0] == 0)

    # ---------- logout / login ----------
    r = a.get("/logout", follow_redirects=True)
    check("logout works", b"logged out" in r.data)
    r = post(a, "/login", {"username": U, "password": "wrong"})
    check("login: wrong password refused", b"Invalid username or password" in r.data)
    r = post(a, "/login", {"username": U, "password": PW})
    check("login: right password -> dashboard", b"Welcome back" in r.data)
    check("login: old 'new user' greeting cleared", b"Account created" not in r.data)

    # ---------- batch 2: login fixes ----------
    r = a.get("/login")
    check("A6: logged in + /login -> dashboard", r.status_code == 302 and r.headers["Location"].endswith("/dashboard"))
    r = a.get("/signup")
    check("A6: logged in + /signup -> dashboard", r.status_code == 302 and r.headers["Location"].endswith("/dashboard"))
    a.get("/logout")
    r = post(a, "/login", {"username": "  " + E.upper() + " ", "password": PW})
    check("A3+A4: log in with EMAIL (any capitals, extra spaces)", b"Welcome back" in r.data)
    a.get("/logout")
    r = post(a, "/login", {"username": "  " + U + "  ", "password": PW})
    check("A4: username with extra spaces works", b"Welcome back" in r.data)
    a.get("/logout")
    r = post(a, "/login", {"username": U, "password": " " + PW})
    check("passwords are NOT trimmed (a space makes it wrong)", b"Invalid username or password" in r.data)
    r = post(a, "/login", {"username": E, "password": "wrong"})
    check("wrong password with email -> same vague message", b"Invalid username or password" in r.data)

    r = a.get("/projects?lang=python")
    check("A8: logged-out visit remembers the page in ?next=",
          r.status_code == 302 and "next=/projects?lang%3Dpython" in r.headers["Location"].replace("%2F", "/").replace("%3F", "?"),
          r.headers.get("Location"))
    h = a.get("/login?next=/projects?lang=python").data.decode()
    check("A8: login form carries the page in a hidden field", 'name="next" value="/projects?lang=python"' in h)
    r = post(a, "/login", {"username": U, "password": PW, "next": "/projects?lang=python"},
             page="/login?next=/projects?lang=python", follow=False)
    check("A8: after login -> back to the page they wanted",
          r.status_code == 302 and r.headers["Location"].endswith("/projects?lang=python"), r.headers.get("Location"))
    a.get("/logout")
    for bad in ("https://evil.example/", "//evil.example/", "/\\evil.example", "/logout"):
        r = post(a, "/login", {"username": U, "password": PW, "next": bad}, page="/login", follow=False)
        check(f"A8: unsafe next {bad!r} ignored -> dashboard",
              r.status_code == 302 and r.headers["Location"].endswith("/dashboard"), r.headers.get("Location"))
        a.get("/logout")
    r = post(a, "/projects/1/delete", {}, page="/login", follow=False)
    check("A8: a form submit while logged out has no ?next=",
          r.status_code == 302 and r.headers["Location"].endswith("/login"), r.headers.get("Location"))
    h = a.get("/login").data.decode()
    check("A3: login label says 'Username or email'", "Username or email" in h)
    check("A7: password helper script on login + signup", "password_tools.js" in h
          and "password_tools.js" in a.get("/signup").data.decode())
    post(a, "/login", {"username": U, "password": PW})     # logged in again for the rest of the test

    # ---------- limiting login attempts (pretend computers, never 127.0.0.1) ----------
    def from_ip(ip):
        client = m.app.test_client()
        client.environ_base["REMOTE_ADDR"] = ip
        return client
    def try_login(client, name, password):
        return post(client, "/login", {"username": name, "password": password}).data.decode()
    LOCKED = "Too many failed attempts"
    one, other = from_ip("10.250.0.1"), from_ip("10.250.0.2")
    for n in range(4):
        h = try_login(one, U, "wrong")
    check("lock: 4 wrong passwords -> still the normal message", "Invalid username or password" in h and LOCKED not in h)
    try_login(one, U, "wrong")
    check("lock: after 5 -> locked, even with the RIGHT password", LOCKED in try_login(one, E, PW))
    check("lock: typing the email instead of the username doesn't get around it", LOCKED in try_login(one, E.upper(), PW))
    h = try_login(other, U, PW)
    check("lock: the same account from ANOTHER computer still works", "Welcome back" in h)
    other.get("/logout")
    for n in range(5):
        try_login(one, "zz_nobody_" + U[-6:], "wrong")
    check("lock: made-up usernames get the same lock message",
          LOCKED in try_login(one, "zz_nobody_" + U[-6:], "wrong"))
    many = from_ip("10.250.0.3")
    for n in range(20):
        try_login(many, f"zz_ghost{n}_{U[-6:]}", "wrong")
    check("lock: 20 failures from one computer lock it for every account", LOCKED in try_login(many, U, PW))
    fresh = from_ip("10.250.0.4")
    for n in range(3):
        try_login(fresh, U, "wrong")
    try_login(fresh, U, PW); fresh.get("/logout")
    for n in range(4):
        try_login(fresh, U, "wrong")
    check("lock: a successful login clears the count", LOCKED not in try_login(fresh, U, PW))

    # ---------- password reset (pretend inbox, pretend computers) ----------
    mail, real_mail = [], m.send_email
    m.send_email = lambda to, subject, body: (mail.append((to, body)), True)[1]
    try:
        def link_in(body):
            return re.search(r"http://localhost(/reset/[A-Za-z0-9_-]+)", body).group(1)
        rs = from_ip("10.250.0.5")
        h = rs.get("/login").data.decode()
        check("reset: login page has 'Forgot your password?'", 'href="/forgot"' in h)
        h = post(rs, "/forgot", {"username": "zz_nobody_" + U[-6:]}).data.decode()
        same_page = "If that account exists" in h
        check("reset: unknown account -> same 'check your email' page, no email", same_page and not mail)
        h = post(rs, "/forgot", {"username": E.upper()}).data.decode()
        check("reset: real account (by email) -> same page + email to the account's address",
              "If that account exists" in h and len(mail) == 1 and mail[0][0] == E)
        link = link_in(mail[0][1])
        token = link.rsplit("/", 1)[1]
        stored = q("SELECT Token_hash FROM password_resets WHERE User_id=%s", (uid,))
        check("reset: link stored scrambled, never as itself", stored and token not in str(stored) and len(stored[0][0]) == 64)
        h = rs.get(link).data.decode()
        check("reset: link opens the form for this account", "Choose a new password" in h and U in h
              and 'name="referrer" content="no-referrer"' in h)
        h = post(rs, link, {"password": "weak", "confirmPassword": "other"}).data.decode()
        check("reset: weak + mismatched password refused", "Passwords need 8+" in h and "match" in h)
        for n in range(5):
            try_login(rs, U, "wrong")
        check("reset: (account now locked on this computer)", "Too many failed" in try_login(rs, U, PW))
        NEW = "Newpass9!"
        r = post(rs, link, {"password": NEW, "confirmPassword": NEW}, follow=False)
        check("reset: new password saved -> sent to login", r.status_code == 302 and r.headers["Location"].endswith("/login"))
        check("reset: old password no longer works", "Invalid username or password" in try_login(from_ip("10.250.0.6"), U, PW))
        check("reset: new password works, and the lock was cleared", "Welcome back" in try_login(rs, U, NEW))
        rs.get("/logout")
        check("reset: link works only once", rs.get(link).status_code == 404)
        post(rs, "/forgot", {"username": U})
        post(rs, "/forgot", {"username": U})
        first, second = link_in(mail[-2][1]), link_in(mail[-1][1])
        post(rs, second, {"password": PW, "confirmPassword": PW})
        check("reset: using one link cancels the others", rs.get(first).status_code == 404)
        sent = len(mail)
        post(rs, "/forgot", {"username": U})
        check("reset: 4th link in an hour isn't sent (same page shown)", len(mail) == sent)
        c = db(); cur = c.cursor()
        cur.execute("DELETE FROM password_resets WHERE User_id=%s", (uid,)); c.commit(); c.close()
        post(rs, "/forgot", {"username": U})
        old = link_in(mail[-1][1])
        c = db(); cur = c.cursor()
        cur.execute("UPDATE password_resets SET Created_at = NOW() - INTERVAL 61 MINUTE WHERE User_id=%s", (uid,))
        c.commit(); c.close()
        check("reset: link expires after an hour", rs.get(old).status_code == 404)
        check("reset: a made-up link -> 404", rs.get("/reset/not-a-real-link").status_code == 404)
        check("reset: back to the original password", "Welcome back" in try_login(from_ip("10.250.0.7"), U, PW))
        m.app.test_client().get("/logout")
    finally:
        m.send_email = real_mail

    # ---------- log out everywhere ----------
    # the resets above logged out EVERY device of this account, including the main test browser
    h = a.get("/dashboard", follow_redirects=True).data.decode()
    check("logout-all: a password reset logged out the other browser too",
          "logged out. Please log in again" in h and "Welcome back" not in h)
    post(a, "/login", {"username": U, "password": PW})
    check("logout-all: logging in again works", "Welcome back" in a.get("/dashboard").data.decode())
    laptop, library = from_ip("10.250.0.10"), from_ip("10.250.0.11")
    try_login(laptop, U, PW)
    try_login(library, U, PW)
    r = laptop.post("/account/logout-everywhere")
    check("logout-all: refused without the CSRF token", "Welcome back" in library.get("/dashboard").data.decode())
    r = post(laptop, "/account/logout-everywhere", {}, page="/profile")
    check("logout-all: the device that clicked stays logged in", "logged out of all other devices" in r.data.decode()
          and "Welcome back" in laptop.get("/dashboard").data.decode())
    check("logout-all: every other device is logged out", "Welcome back" not in library.get("/dashboard", follow_redirects=True).data.decode()
          and "Welcome back" not in a.get("/dashboard", follow_redirects=True).data.decode())
    check("logout-all: Edit Profile has the button", 'action="/account/logout-everywhere"' in laptop.get("/profile").data.decode())
    post(a, "/login", {"username": U, "password": PW})    # the main test browser, back in for the rest

    # ---------- publish: before the minimum is met ----------
    def published(): return q("SELECT Is_published FROM users WHERE User_id=%s", (uid,))[0][0]
    r = a.get("/profile")
    h = r.data.decode()
    check("publish: new account (no full name) -> /profile loads, no crash", r.status_code == 200, r.status_code)
    check("publish: checklist shows BOTH missing items", "Add your full name" in h and "Add at least one project" in h)
    check("publish: button greyed out", 'id="publishBtn" disabled' in h)
    check("publish: starts private", published() == 0 and "Your portfolio is private" in h)
    r = post(a, "/profile/publish", {"action": "publish"}, page="/profile")
    check("publish: refused on the server too (button re-enabled by hand)",
          published() == 0 and "Before publishing" in r.data.decode())

    # ---------- profile ----------
    r = post(a, "/profile", {"full_name": "Zz Tester", "role_headline": "Test dev", "bio": "Bio",
                             "skills": "Python", "github_url": "github.com/zz", "linkedin_url": "",
                             "discord_username": "@ZZ_test"})
    check("profile: saves", b"Profile updated" in r.data)
    p = q("SELECT Full_name, Github_url, Discord_username FROM users WHERE User_id=%s", (uid,))[0]
    check("profile: values tidied", p == ("Zz Tester", "https://github.com/zz", "zz_test"), str(p))
    r = post(a, "/profile", {"full_name": "Zz Tester", "role_headline": "", "bio": "", "skills": "",
                             "github_url": "gitlab.com/x", "linkedin_url": "", "discord_username": ""})
    check("profile: wrong-site GitHub link refused", b"github.com link" in r.data)

    # ---------- projects ----------
    proj = {"title": "ZZ Project", "description": "Desc", "problem": "", "process": "", "tools": "",
            "results": "", "github_url": "", "project_link": "zz.example.com",
            "other_languages": "Ruby, python", "languages": ["python", "html"]}
    r = post(a, "/projects/new", proj, page="/projects/new")
    check("projects: add", b"Project added" in r.data)
    pid = q("SELECT Project_id FROM projects WHERE User_id=%s", (uid,))[0][0]
    langs = sorted(x[0] for x in q("SELECT Language FROM project_languages WHERE Project_id=%s", (pid,)))
    check("projects: languages saved + deduped", langs == ["html", "python", "ruby"], str(langs))
    check("projects: python filter shows it", b"ZZ Project" in a.get("/projects?lang=python").data)
    check("projects: other filter shows it (ruby)", b"ZZ Project" in a.get("/projects?lang=other").data)
    check("projects: java filter hides it", b"ZZ Project" not in a.get("/projects?lang=java").data)
    r = a.get(f"/projects/{pid}/edit")
    check("projects: edit form prefilled", b"ZZ Project" in r.data and b"ruby" in r.data and b"Save changes" in r.data)
    r = post(a, f"/projects/{pid}/edit", dict(proj, title="ZZ Renamed", languages=["css"],
             other_languages=""), page=f"/projects/{pid}/edit")
    check("projects: edit saves", b"Project updated" in r.data and b"ZZ Renamed" in r.data)
    langs = [x[0] for x in q("SELECT Language FROM project_languages WHERE Project_id=%s", (pid,))]
    check("projects: edit replaces languages", langs == ["css"], str(langs))

    # ---------- screenshots + demo video (a throwaway project, temp upload folder) ----------
    from PIL import Image as PILImage
    def shot(color="green", fmt="PNG"):
        buf = io.BytesIO(); PILImage.new("RGB", (800, 500), color).save(buf, fmt); return buf.getvalue()
    def shots(*colors): return [(io.BytesIO(shot(c)), f"{c}.png") for c in colors]
    def shot_rows(project):
        return q("SELECT Image_id, File_name, Position FROM project_images WHERE Project_id=%s ORDER BY Position", (project,))
    def folder(): return sorted(os.listdir(m.UPLOAD_FOLDER))
    YT = "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
    before = folder()
    h = post(a, "/projects/new", dict(proj, title="ZZ Shots", screenshots=shots("red", "green", "blue", "gray")),
             page="/projects/new").data.decode()
    check("shots: 4 screenshots -> refused, nothing saved", "at most 3 screenshots" in h and folder() == before
          and not q("SELECT 1 FROM projects WHERE User_id=%s AND Title='ZZ Shots'", (uid,)))
    bad = shots("red") + [(io.BytesIO(b"not an image"), "fake.png")]
    h = post(a, "/projects/new", dict(proj, title="ZZ Shots", screenshots=bad), page="/projects/new").data.decode()
    check("shots: one bad file -> NONE kept, no project", "fake.png" in h and folder() == before
          and not q("SELECT 1 FROM projects WHERE User_id=%s AND Title='ZZ Shots'", (uid,)))
    h = post(a, "/projects/new", dict(proj, title="ZZ Shots", video_url="https://example.com/clip.mp4"),
             page="/projects/new").data.decode()
    check("shots: non-video link refused", "YouTube, Vimeo or Loom" in h
          and not q("SELECT 1 FROM projects WHERE User_id=%s AND Title='ZZ Shots'", (uid,)))
    post(a, "/projects/new", dict(proj, title="ZZ Shots", video_url="youtu.be/dQw4w9WgXcQ",
                                  screenshots=shots("red", "green")), page="/projects/new")
    sp = q("SELECT Project_id, Video_url FROM projects WHERE User_id=%s AND Title='ZZ Shots'", (uid,))
    spid = sp[0][0] if sp else 0
    rows = shot_rows(spid)
    check("shots: 2 screenshots + video saved, in order", len(rows) == 2 and [r[2] for r in rows] == [0, 1]
          and sp[0][1] == "https://youtu.be/dQw4w9WgXcQ" and len(folder()) == len(before) + 2, str(rows))
    langs_new = q("SELECT COUNT(*) FROM project_languages WHERE Project_id=%s", (spid,))[0][0]
    check("shots: the new project still saves its languages", langs_new == 3, langs_new)
    r = m.app.test_client().get(f"/media/{rows[0][1]}"); check("shots: served as images", r.status_code == 200); r.close()
    h = a.get(f"/projects/{spid}/edit").data.decode()
    check("shots: Edit shows both, the first marked Cover, and the video", h.count('class="shot-item"') == 2
          and "· Cover" in h and 'value="https://youtu.be/dQw4w9WgXcQ"' in h)
    cover, second = rows[0], rows[1]
    edit = dict(proj, title="ZZ Shots", video_url=YT)
    post(a, f"/projects/{spid}/edit", dict(edit, remove_images=[str(cover[0]), "99999999"],
                                            screenshots=shots("blue", "gray")), page=f"/projects/{spid}/edit")
    rows = shot_rows(spid)
    check("shots: remove the cover + add 2 -> 3, the old 2nd is the new cover", len(rows) == 3
          and rows[0][1] == second[1] and [r[2] for r in rows] == [0, 1, 2], str(rows))
    check("shots: the removed screenshot's FILE is deleted", cover[1] not in folder() and len(folder()) == len(before) + 3)
    check("shots: video link changed", q("SELECT Video_url FROM projects WHERE Project_id=%s", (spid,))[0][0] == YT)
    h = post(a, f"/projects/{spid}/edit", dict(edit, screenshots=shots("purple")), page=f"/projects/{spid}/edit").data.decode()
    check("shots: a 4th on Edit -> refused, nothing changed", "at most 3 screenshots" in h and len(shot_rows(spid)) == 3
          and len(folder()) == len(before) + 3)
    post(a, f"/projects/{spid}/edit", dict(edit, video_url=""), page=f"/projects/{spid}/edit")
    check("shots: emptying the video box removes the link",
          q("SELECT Video_url FROM projects WHERE Project_id=%s", (spid,))[0][0] is None)
    r = post(a, f"/projects/{spid}/delete", {}, page="/projects/new")
    check("shots: deleting the project deletes its screenshot FILES", folder() == before
          and not shot_rows(spid), folder())
    r = post(a, "/projects/new", dict(proj, title=""), page="/projects/new")
    check("projects: empty title refused", b"needs a title" in r.data)
    other = q("SELECT Project_id FROM projects WHERE User_id <> %s LIMIT 1", (uid,))
    other_id = other[0][0] if other else 999999
    check("projects: someone else's edit page -> 404", a.get(f"/projects/{other_id}/edit").status_code == 404)
    r = post(a, f"/projects/{other_id}/delete", {}, page="/projects/new", follow=False)
    check("projects: deleting someone else's -> 404", r.status_code == 404)
    check("projects: their project untouched", other_id == 999999 or
          q("SELECT COUNT(*) FROM projects WHERE Project_id=%s", (other_id,))[0][0] == 1)

    # second project, to test "delete project keeps testimonial as General"
    post(a, "/projects/new", dict(proj, title="ZZ Second", languages=[], other_languages=""), page="/projects/new")
    pid2 = q("SELECT Project_id FROM projects WHERE User_id=%s AND Title='ZZ Second'", (uid,))[0][0]

    # ---------- publish: minimum met ----------
    h = a.get("/profile").data.decode()
    check("publish: full name + projects -> no checklist, button enabled",
          "Before you can publish" not in h and 'id="publishBtn" disabled' not in h and 'id="publishBtn"' in h)
    r = post(a, "/profile/publish", {"action": "banana"}, page="/profile", follow=False)
    check("publish: made-up action -> 400", r.status_code == 400)
    r = post(a, "/profile/publish", {"action": "publish"}, page="/profile")
    h = r.data.decode()
    check("publish: publishes + shows the live link", published() == 1 and "Your portfolio is live" in h
          and f"/u/{U}" in h and 'id="unpublishBtn"' in h)
    r = post(a, "/profile/publish", {"action": "unpublish"}, page="/profile")
    check("publish: unpublish", published() == 0 and "private again" in r.data.decode())
    post(a, "/profile/publish", {"action": "publish"}, page="/profile")
    check("publish: published again (for the delete-last-project check later)", published() == 1)

    # ---------- the public portfolio page ----------
    v = m.app.test_client()                   # a stranger, not logged in
    r = v.get(f"/u/{U}")
    h = r.data.decode()
    check("portfolio: published -> stranger sees it", r.status_code == 200 and "Zz Tester" in h and "ZZ Renamed" in h)
    check("portfolio: no email anywhere on the public page", E not in h and "@example.com" not in h)
    check("portfolio: stranger sees no owner bar", "owner-banner" not in h)
    check("portfolio: capitals redirect to the exact address",
          v.get(f"/u/{U.upper()}").status_code == 301)
    check("portfolio: unknown user -> 404", v.get("/u/zz_nobody_here_123").status_code == 404)
    h = v.get(f"/u/{U}").data.decode()
    check("public top bar: NO Dashboard link for visitors", "public-dashboard-link" not in h)
    h = a.get(f"/u/{U}").data.decode()
    check("public top bar: Dashboard link when logged in", 'href="/dashboard" class="public-dashboard-link"' in h)
    h = v.get("/home").data.decode()
    check("homepage logged out: Create an account + Log in", 'href="/signup"' in h and 'href="/login"' in h
          and "Go to your dashboard" not in h)
    h = a.get("/home").data.decode()
    check("homepage logged in: Go to dashboard + Log out (no login/signup)", "Go to your dashboard" in h
          and 'href="/logout"' in h and 'href="/signup"' not in h and 'href="/login"' not in h)
    r = v.get(f"/u/{U}/projects/{pid}")
    check("project page: stranger sees the case study", r.status_code == 200 and b"ZZ Renamed" in r.data)
    check("project page: 'Read more' on the portfolio links to it",
          f'href="/u/{U}/projects/{pid}">Read more'.encode() in v.get(f"/u/{U}").data)
    check("project page: someone else's project under this name -> 404",
          v.get(f"/u/{U}/projects/{other_id}").status_code == 404)
    h = v.get(f"/u/{U}").data.decode()
    check("link preview: og:title + full og:url on the portfolio",
          '<meta property="og:title" content="Zz Tester — Test dev">' in h and f'/u/{U}">' in h and 'property="og:url" content="http' in h)
    check("link preview: published portfolio is NOT noindex", 'name="robots"' not in h)

    # ---------- the PDF page ----------
    c = db(); cur = c.cursor()
    cur.execute("UPDATE projects SET Problem='ZZ PROBLEM', Results='ZZ RESULTS' WHERE Project_id=%s", (pid,))
    c.commit(); c.close()
    r = v.get(f"/u/{U}/pdf"); h = r.data.decode()
    check("pdf: stranger sees every project with its full case study", r.status_code == 200
          and "ZZ Renamed" in h and "ZZ Second" in h and "ZZ PROBLEM" in h and "ZZ RESULTS" in h)
    check("pdf: no email on it, and search engines skip it", E not in h and 'content="noindex"' in h)
    check("pdf: the portfolio links to it", f'href="/u/{U}/pdf"' in v.get(f"/u/{U}").data.decode())
    check("pdf: capitals redirect, unknown user -> 404", v.get(f"/u/{U.upper()}/pdf").status_code == 301
          and v.get("/u/zz_nobody_here_123/pdf").status_code == 404)

    r = post(a, "/profile", {"full_name": "x" * 101, "role_headline": "", "bio": "", "skills": "",
                             "github_url": "", "linkedin_url": "", "discord_username": ""})
    check("profile: 101-character full name refused, no crash", "too long" in r.data.decode()
          and q("SELECT Full_name FROM users WHERE User_id=%s", (uid,))[0][0] == "Zz Tester")

    # ---------- phone number (optional, private unless switched on) ----------
    base = {"full_name": "Zz Tester", "role_headline": "Test dev", "bio": "Bio", "skills": "Python",
            "github_url": "github.com/zz", "linkedin_url": "", "discord_username": "@ZZ_test"}
    def phone(): return q("SELECT Phone, Show_phone FROM users WHERE User_id=%s", (uid,))[0]
    def public(): return v.get(f"/u/{U}").data.decode() + v.get(f"/u/{U}/pdf").data.decode()
    check("phone: starts empty and private", phone() == (None, 0), str(phone()))
    post(a, "/profile", dict(base, phone="+234 (801) 234-5678"))
    check("phone: saved tidied, private by default", phone() == ("+2348012345678", 0), str(phone()))
    check("phone: private -> on no public page", "2348012345678" not in public())
    check("phone: private -> hidden from the owner's own preview too",
          "2348012345678" not in a.get(f"/u/{U}").data.decode())
    post(a, "/profile", dict(base, phone="+2348012345678", show_phone="1"))
    check("phone: switched on -> call link on the portfolio + number in the PDF",
          'href="tel:+2348012345678"' in v.get(f"/u/{U}").data.decode()
          and "+2348012345678" in v.get(f"/u/{U}/pdf").data.decode())
    meta = " ".join(re.findall(r"<meta[^>]*>", v.get(f"/u/{U}").data.decode()))
    check("phone: never in link previews", "2348012345678" not in meta)
    check("phone: Edit Profile shows the number and the tick", 'value="+2348012345678"' in a.get("/profile").data.decode()
          and re.search(r'name="show_phone"[^>]*checked', a.get("/profile").data.decode()) is not None)
    for wrong in ("08012345678", "+12", "+234abc5678901", "+1234567890123456", "javascript:alert(1)", "+0123456789"):
        r = post(a, "/profile", dict(base, phone=wrong, show_phone="1"))
        check(f"phone: {wrong!r} refused, old number kept", "country code" in r.data.decode()
              and phone() == ("+2348012345678", 1), str(phone()))
    post(a, "/profile", dict(base, phone="+2348012345678"))
    check("phone: box unticked -> private again", phone() == ("+2348012345678", 0) and "2348012345678" not in public())
    post(a, "/profile", dict(base, phone="", show_phone="1"))
    check("phone: emptied -> removed, switch off", phone() == (None, 0), str(phone()))

    # ---------- "Show my email on my portfolio" ----------
    def show_email(): return q("SELECT Show_email FROM users WHERE User_id=%s", (uid,))[0][0]
    check("email box: starts off, email on no public page", show_email() == 0 and E not in public())
    check("email box: off -> hidden from the owner's own preview too", E not in a.get(f"/u/{U}").data.decode())
    post(a, "/profile", dict(base, show_email="1"))
    h = v.get(f"/u/{U}").data.decode()
    check("email box: ticked -> email link on the portfolio", show_email() == 1
          and f'href="mailto:{E}"' in h)
    check("email box: ticked -> email in the PDF", f'href="mailto:{E}"' in v.get(f"/u/{U}/pdf").data.decode())
    check("email box: never in link previews", E not in " ".join(re.findall(r"<meta[^>]*>", h)))
    check("email box: showing the email doesn't show the phone", "tel:" not in h)
    check("email box: password hash never on the page", "scrypt:" not in h and "pbkdf2:" not in h)
    h = a.get("/profile").data.decode()
    check("email box: Edit Profile shows the tick", re.search(r'name="show_email"[^>]*checked', h) is not None)

    # ---------- changing your username / email on Edit Profile ----------
    def login_row(): return q("SELECT Username, Email, Full_name FROM users WHERE User_id=%s", (uid,))[0]
    h = a.get("/profile").data.decode()
    check("rename: username + email boxes are editable and filled in",
          re.search(r'id="username" name="username" value="' + U, h) is not None
          and re.search(r'id="email" name="email" value="' + re.escape(E), h) is not None
          and 'name="current_password"' in h)
    U2, E2 = U + "n", "new_" + E
    r = post(a, "/profile", dict(base, username=U2, email=E2, full_name="Kept Name", show_email="1"))
    h = r.data.decode()
    check("rename: no current password -> refused, nothing saved", r.status_code == 400
          and "current password" in h and login_row() == (U, E, "Zz Tester"))
    check("rename: after a mistake, what they typed is kept", 'value="Kept Name"' in h and f'value="{U2}"' in h)
    check("rename: the live link still shows the SAVED name", f"/u/{U2}" not in h.split('id="publish"')[1])
    r = post(a, "/profile", dict(base, username=U2, email=E2, current_password="Wrong1!x"))
    check("rename: wrong current password -> refused", "current password" in r.data.decode() and login_row()[0] == U)
    for bad_u, bad_e in (("bad name", E2), (U2, "a@x.com,b@y.com"), ("x", E2)):
        r = post(a, "/profile", dict(base, username=bad_u, email=bad_e, current_password=PW))
        check(f"rename: {bad_u!r} / {bad_e!r} refused", r.status_code == 400 and login_row()[0] == U)
    OTHER = "zz_other_" + U[-6:]
    c = db(); cur = c.cursor()
    cur.execute("INSERT INTO users (Username, Email, Password_hash) VALUES (%s, %s, 'x')", (OTHER, OTHER + "@example.com"))
    c.commit(); c.close()
    r = post(a, "/profile", dict(base, username=OTHER.upper(), current_password=PW))
    check("rename: someone else's username (any capitals) -> 'already taken'", "username is already taken" in r.data.decode()
          and login_row()[0] == U)
    r = post(a, "/profile", dict(base, email=OTHER + "@example.com", current_password=PW))
    check("rename: someone else's email -> 'already taken'", "email is already taken" in r.data.decode() and login_row()[1] == E)
    post(a, "/profile", dict(base, email=E.upper()))
    check("rename: same email in capitals isn't a change (no password needed)", login_row()[1] == E)
    tablet = from_ip("10.250.0.8")
    try_login(tablet, U, PW)                        # the same account logged in on another device
    r = post(a, "/profile", dict(base, username=U2, email=E2.upper(), current_password=PW))
    check("rename: with the password -> saved (email in lowercase)", login_row()[:2] == (U2, E2))
    h = a.get("/dashboard").data.decode()
    check("rename: top bar shows the new name", f"👤 {U2}" in h and f'href="/u/{U2}"' in h)
    check("rename: other device updates on its next click", f"👤 {U2}" in tablet.get("/projects").data.decode())
    check("rename: portfolio moves to the new address", v.get(f"/u/{U2}").status_code == 200
          and v.get(f"/u/{U}").status_code == 404)
    fresh = from_ip("10.250.0.9")
    check("rename: old username can't log in", "Invalid username or password" in try_login(fresh, U, PW))
    check("rename: new email logs in", "Welcome back" in try_login(fresh, E2, PW))
    post(a, "/profile", dict(base, username=U, email=E, current_password=PW))
    check("rename: changed back for the rest of the test", login_row()[:2] == (U, E))
    post(a, "/profile", dict(base, phone="+2348012345678", show_phone="1", show_email="1"))
    h = v.get(f"/u/{U}").data.decode()
    check("email + phone can both be shown", f"mailto:{E}" in h and "tel:+2348012345678" in h)
    post(a, "/profile", base)
    check("email box: unticked -> hidden again", show_email() == 0 and E not in public())

    # ---------- project screenshots + demo video ----------
    from PIL import Image as _Img
    def shot(color="red", fmt="PNG"):
        buf = io.BytesIO(); _Img.new("RGB", (640, 400), color).save(buf, fmt); return buf.getvalue()
    def shots(*items):                      # several files in one "screenshots" box
        return [(io.BytesIO(data), name) for name, data in items]
    def images_of(project):
        return [r[0] for r in q("SELECT File_name FROM project_images WHERE Project_id=%s ORDER BY Position", (project,))]
    def on_disk(): return sorted(os.listdir(m.UPLOAD_FOLDER))
    base_p = dict(proj, title="ZZ Shots", languages=["python"], other_languages="")
    r = post(a, "/projects/new", dict(base_p, screenshots=shots(("a.png", shot("red")), ("b.jpg", shot("green", "JPEG")),
                                                              ("c.png", shot("blue")))), page="/projects/new")
    sp = q("SELECT Project_id FROM projects WHERE User_id=%s AND Title='ZZ Shots'", (uid,))[0][0]
    first3 = images_of(sp)
    check("shots: new project saves 3 screenshots, in order, on disk", "Project added" in r.data.decode()
          and len(first3) == 3 and sorted(first3) == on_disk())
    check("shots: languages still saved with screenshots", q("SELECT Language FROM project_languages WHERE Project_id=%s", (sp,)) == [("python",)])
    before = q("SELECT COUNT(*) FROM projects WHERE User_id=%s", (uid,))[0][0]
    r = post(a, "/projects/new", dict(base_p, title="ZZ Four", screenshots=shots(*[(f"{n}.png", shot()) for n in "wxyz"])), page="/projects/new")
    check("shots: 4 at once -> refused, nothing saved", "at most 3 screenshots" in r.data.decode()
          and q("SELECT COUNT(*) FROM projects WHERE User_id=%s", (uid,))[0][0] == before and len(on_disk()) == 3)
    r = post(a, "/projects/new", dict(base_p, title="ZZ Mixed", screenshots=shots(("ok.png", shot()), ("bad.png", b"not an image"))), page="/projects/new")
    check("shots: one bad file -> NONE of that batch kept", "bad.png" in r.data.decode() and len(on_disk()) == 3)
    r = post(a, "/projects/new", dict(base_p, title="", screenshots=shots(("ok.png", shot()))), page="/projects/new")
    check("shots: form error (no title) -> images not even processed", "needs a title" in r.data.decode() and len(on_disk()) == 3)
    h = a.get(f"/projects/{sp}/edit").data.decode()
    check("shots: edit form shows the 3, first marked Cover", all(f"/media/{n}" in h for n in first3)
          and h.count('name="remove_images"') == 3 and "· Cover" in h and 'enctype="multipart/form-data"' in h)
    ids = [r[0] for r in q("SELECT Image_id FROM project_images WHERE Project_id=%s ORDER BY Position", (sp,))]
    r = post(a, f"/projects/{sp}/edit", dict(base_p, screenshots=shots(("d.png", shot("black")))), page=f"/projects/{sp}/edit")
    check("shots: already 3 + 1 more -> refused", "at most 3" in r.data.decode() and images_of(sp) == first3)
    r = post(a, f"/projects/{sp}/edit", dict(base_p, remove_images=[str(ids[0])], screenshots=shots(("d.png", shot("black")))),
             page=f"/projects/{sp}/edit")
    after = images_of(sp)
    check("shots: remove the cover + add one -> next becomes cover, new one last, cover FILE deleted",
          "Project updated" in r.data.decode() and after[:2] == first3[1:] and len(after) == 3
          and first3[0] not in on_disk() and sorted(after) == on_disk())
    check("shots: positions renumbered 0,1,2", [r[0] for r in q("SELECT Position FROM project_images WHERE Project_id=%s ORDER BY Position", (sp,))] == [0, 1, 2])
    c = db(); cur = c.cursor()
    cur.execute("INSERT INTO users (Username, Email, Password_hash) VALUES (%s, %s, 'x')", ("zz_img_" + U[-6:], "zz_img_" + U[-6:] + "@example.com"))
    other_uid = cur.lastrowid
    cur.execute("INSERT INTO projects (User_id, Title, Created_at) VALUES (%s, 'Not yours', NOW())", (other_uid,))
    other_pid = cur.lastrowid
    cur.execute("INSERT INTO project_images (Project_id, File_name, Position) VALUES (%s, %s, 0)", (other_pid, "e" * 32 + ".webp"))
    other_img = cur.lastrowid
    c.commit(); c.close()
    post(a, f"/projects/{sp}/edit", dict(base_p, remove_images=[str(other_img)]), page=f"/projects/{sp}/edit")
    check("shots: can't remove someone else's screenshot by its number",
          q("SELECT COUNT(*) FROM project_images WHERE Image_id=%s", (other_img,))[0][0] == 1 and len(images_of(sp)) == 3)
    c = db(); cur = c.cursor(); cur.execute("DELETE FROM users WHERE User_id=%s", (other_uid,)); c.commit(); c.close()

    for link in ("youtube.com/watch?v=dQw4w9WgXcQ", "https://youtu.be/dQw4w9WgXcQ", "vimeo.com/76979871",
                 "https://www.loom.com/share/" + "ab" * 16):
        post(a, f"/projects/{sp}/edit", dict(base_p, video_url=link), page=f"/projects/{sp}/edit")
        saved = q("SELECT Video_url FROM projects WHERE Project_id=%s", (sp,))[0][0]
        check(f"video: {link[:30]} accepted", saved and m.video_embed(saved) is not None, saved)
    r = post(a, f"/projects/{sp}/edit", dict(base_p, video_url="https://example.com/clip.mp4"), page=f"/projects/{sp}/edit")
    check("video: other site -> error shown, old link kept", "YouTube, Vimeo or Loom" in r.data.decode()
          and "loom.com" in q("SELECT Video_url FROM projects WHERE Project_id=%s", (sp,))[0][0])
    check("video: edit form shows the saved link", "loom.com/share/" in a.get(f"/projects/{sp}/edit").data.decode())
    post(a, f"/projects/{sp}/edit", dict(base_p, video_url=""), page=f"/projects/{sp}/edit")
    check("video: emptied -> removed", q("SELECT Video_url FROM projects WHERE Project_id=%s", (sp,))[0][0] is None)

    # ---------- piece 5: showing screenshots + video ----------
    post(a, f"/projects/{sp}/edit", dict(base_p, video_url="youtube.com/watch?v=dQw4w9WgXcQ"), page=f"/projects/{sp}/edit")
    now3 = images_of(sp)
    cover = f"/media/{now3[0]}"
    h = a.get("/projects").data.decode()
    check("show: cover on your Projects list", f'src="{cover}"' in h)
    h = a.get(f"/u/{U}").data.decode()
    check("show: cover on the portfolio card (and only the cover)", f'src="{cover}"' in h
          and f"/media/{now3[1]}" not in h)
    h = a.get(f"/u/{U}/projects/{sp}").data.decode()
    check("show: project page has every screenshot, cover first", all(f"/media/{n}" in h for n in now3)
          and h.index(f"/media/{now3[0]}") < h.index(f"/media/{now3[1]}") < h.index(f"/media/{now3[2]}"))
    frames = re.findall(r'<iframe src="([^"]+)"', h)
    check("show: video plays from YouTube's privacy player only", frames == ["https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ"], frames)
    check("show: project link preview uses the cover", f'property="og:image" content="http://localhost{cover}"' in h)
    c = db(); cur = c.cursor()
    cur.execute("UPDATE projects SET Video_url=%s WHERE Project_id=%s", ('https://evil.example/"><script>alert(1)</script>', sp))
    c.commit(); c.close()
    h = a.get(f"/u/{U}/projects/{sp}").data.decode()
    check("show: a bad link saved some other way never becomes a player", "<iframe" not in h and "evil.example" not in h)
    post(a, f"/projects/{sp}/edit", dict(base_p, video_url="vimeo.com/76979871"), page=f"/projects/{sp}/edit")
    h = a.get(f"/u/{U}/pdf").data.decode()
    check("show: PDF has all screenshots + the video link written out", all(f"/media/{n}" in h for n in now3)
          and "Demo video:" in h and "vimeo.com/76979871" in h and "<iframe" not in h)
    h = a.get(f"/u/{U}/projects/{pid}").data.decode()
    check("show: a project with no screenshots or video still works", "<iframe" not in h and "more-shots" not in h
          and "project-image" not in h and 'property="og:image"' not in h)

    r = post(a, f"/projects/{sp}/delete", {}, page="/projects/new")
    check("shots: deleting the project deletes its screenshot FILES", "Project deleted" in r.data.decode() and on_disk() == [])

    # ---------- profile photo ----------
    from PIL import Image
    def picture(fmt="PNG", size=(300, 200), color="orange"):
        buf = io.BytesIO(); Image.new("RGB", size, color).save(buf, fmt); return buf.getvalue()
    def upload(client, data, name="me.png"):
        return post(client, "/profile/photo", {"photo": (io.BytesIO(data), name)}, page="/profile").data.decode()
    def photo(): return q("SELECT Photo FROM users WHERE User_id=%s", (uid,))[0][0]
    def files(): return sorted(os.listdir(m.UPLOAD_FOLDER))
    h = a.get("/profile").data.decode()
    check("photo: none yet -> initials circle", "photo-empty" in h and ">\n            ZT\n" in h.replace("\r\n", "\n"))
    h = upload(a, picture())
    first = photo()
    check("photo: upload saved + shown on Edit Profile", "Profile photo updated" in h and first and files() == [first]
          and f'src="/media/{first}"' in a.get("/profile").data.decode())
    r = v.get(f"/media/{first}")
    check("photo: served as a WebP image", r.status_code == 200 and r.headers["Content-Type"] == "image/webp")
    r.close()
    upload(a, picture("JPEG", (900, 600), "blue"), "new.jpg")
    second = photo()
    check("photo: replacing deletes the OLD file", second != first and files() == [second])
    h = upload(a, b"not a picture at all", "virus.jpg")
    check("photo: fake image refused, old photo kept", "picture we can read" in h and photo() == second and files() == [second])
    h = upload(a, b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>', "x.svg")
    check("photo: SVG refused", "JPG, PNG or WebP" in h and photo() is not None)
    h = post(a, "/profile/photo", {}, page="/profile").data.decode()
    check("photo: no file chosen -> 'Please choose an image'", "choose an image" in h and photo() == second)
    h = post(a, "/profile/photo", {"photo": (io.BytesIO(b"x" * (17 * 1024 * 1024)), "huge.png")}, page="/profile").data.decode()
    check("photo: over the size limit -> friendly 'too big' message", "too big" in h and photo() == second)
    a.post("/profile/photo", data={"photo": (io.BytesIO(picture()), "me.png")})
    check("photo: no CSRF token -> refused", photo() == second and files() == [second])
    r = m.app.test_client().post("/profile/photo", data={"photo": (io.BytesIO(picture()), "me.png")})
    check("photo: logged out -> refused", r.status_code in (302, 400) and photo() == second and files() == [second])
    h = post(a, "/profile/photo/remove", {}, page="/profile").data.decode()
    check("photo: remove -> file deleted, initials back", "photo removed" in h and photo() is None and files() == []
          and "photo-empty" in h)
    def noise_png(mb):                  # a real picture of random dots, about `mb` megabytes big
        side = int((mb * 1024 * 1024 / 3) ** 0.5)
        buf = io.BytesIO()
        Image.frombytes("RGB", (side, side), os.urandom(side * side * 3)).save(buf, "PNG", compress_level=0)
        return buf.getvalue()
    nine, eleven = noise_png(9), noise_png(11)
    h = upload(a, eleven)
    check("photo: 11 MB photo -> refused ('limit is 10 MB')", "limit is 10 MB" in h and photo() is None)
    h = upload(a, nine)
    check("photo: 9 MB photo -> accepted (and still saved small)", "Profile photo updated" in h and len(files()) == 1
          and os.path.getsize(os.path.join(m.UPLOAD_FOLDER, files()[0])) < 2 * 1024 * 1024)
    class Picked:
        def __init__(self, data): self.stream = io.BytesIO(data)
        def read(self, n=-1): return self.stream.read(n)
    try:
        m.save_image(Picked(noise_png(6)), "screenshot"); shot = "accepted"
    except m.ImageError as problem:
        shot = str(problem)
    check("photo: screenshots still stop at 5 MB", "limit is 5 MB" in shot, shot)
    check("photo: (uploaded again, for the delete-account check)", photo() is not None and len(files()) == 1)
    mine = f"/media/{photo()}"
    h = v.get(f"/u/{U}").data.decode()
    check("photo: shown on the portfolio instead of the initials", f'src="{mine}"' in h and "avatar-initials" not in h)
    check("photo: on the share card, as a full address", f'property="og:image" content="http://localhost{mine}"' in h)
    check("photo: at the top of the PDF", f'src="{mine}" alt="" class="pdf-photo"' in v.get(f"/u/{U}/pdf").data.decode())
    check("photo: owner preview + project page still load", a.get(f"/u/{U}").status_code == 200
          and v.get(f"/u/{U}/projects/{pid}").status_code == 200)

    # ---------- CSRF ----------
    r = a.post("/projects/new", data=proj, follow_redirects=True)
    check("csrf: form without token blocked", b"form expired" in r.data)
    check("csrf: nothing saved without token", q("SELECT COUNT(*) FROM projects WHERE User_id=%s", (uid,))[0][0] == 2)
    r = a.post("/projects/new", data=proj, headers={"Referer": "https://evil.example/"})
    check("csrf: never redirects to another site", "evil.example" not in r.headers.get("Location", ""))

    # ---------- testimonials: request links ----------
    r = post(a, "/testimonials/request", {"labels": "Sarah", "project_id": str(pid)}, page="/testimonials")
    check("testimonials: link created", b"Link created" in r.data and b"About: ZZ Renamed" in r.data)
    tok = re.search(rb"/t/([A-Za-z0-9_-]{40,})", r.data).group(1).decode()
    r = post(a, "/testimonials/request", {"labels": "x", "project_id": str(other_id)}, page="/testimonials")
    check("testimonials: can't request about someone else's project", b"your own projects" in r.data)
    post(a, "/testimonials/request", {"labels": "Cancel me", "project_id": ""}, page="/testimonials")
    tok_c = q("SELECT Token FROM testimonial_requests WHERE User_id=%s AND Label='Cancel me'", (uid,))[0][0]
    r = post(a, f"/testimonials/request/{tok_c}/cancel", {}, page="/testimonials")
    check("testimonials: cancel link", b"Link cancelled" in r.data and
          q("SELECT COUNT(*) FROM testimonial_requests WHERE Token=%s", (tok_c,))[0][0] == 0)
    # several names at once: one link each, empty lines skipped
    r = post(a, "/testimonials/request", {"labels": "Multi A\r\n\r\n  Multi B  \r\nMulti C", "project_id": str(pid)},
             page="/testimonials")
    many = q("SELECT Label, Token, Project_id FROM testimonial_requests WHERE User_id=%s AND Label LIKE 'Multi%%' "
             "ORDER BY Label", (uid,))
    check("testimonials: several links at once", b"3 links created" in r.data and b"Copy all" in r.data
          and [x[0] for x in many] == ["Multi A", "Multi B", "Multi C"]
          and len({x[1] for x in many}) == 3 and all(x[2] == pid for x in many), str(many))
    count = "SELECT COUNT(*) FROM testimonial_requests WHERE User_id=%s"
    had = q(count, (uid,))[0][0]
    r = post(a, "/testimonials/request", {"labels": "\n".join(["Too many"] * (m.MAX_LINKS_AT_ONCE + 1)), "project_id": ""},
             page="/testimonials")
    check("testimonials: too many links at once -> none made", b"links at a time" in r.data
          and q(count, (uid,))[0][0] == had)
    for x in many:
        post(a, f"/testimonials/request/{x[1]}/cancel", {}, page="/testimonials")
    check("testimonials: owner opening own link is blocked", b"your own link" in a.get(f"/t/{tok}").data)

    # ---------- testimonials: a stranger writes one ----------
    s = m.app.test_client()
    check("stranger: fake link -> 404", s.get("/t/not-real").status_code == 404)
    r = s.get(f"/t/{tok}")
    check("stranger: form shows owner + project", b"Zz Tester" in r.data and b"ZZ Renamed" in r.data)
    w = {"author_name": "Sarah <b>Bold</b>", "author_role": "PM", "relationship": "Banana", "content": "short"}
    r = post(s, f"/t/{tok}", w)
    check("stranger: bad input refused", b"how you know them" in r.data and b"20+ characters" in r.data)
    check("stranger: typed input kept", b"Sarah &lt;b&gt;Bold&lt;/b&gt;" in r.data)
    w.update(relationship="Client", content="Great to work with, delivered on time! 🔥")
    r = post(s, f"/t/{tok}", w)
    check("stranger: valid testimonial -> thank-you page", b"Thank you" in r.data and b"Zz Tester" in r.data)
    check("stranger: link now single-use", s.get(f"/t/{tok}").status_code == 404)
    row = q("SELECT Proof_id, Status, Content, Project_id, Source FROM social_proof WHERE User_id=%s", (uid,))
    check("stranger: saved as pending, emoji intact, linked to project",
          len(row) == 1 and row[0][1] == "pending" and "🔥" in row[0][2] and row[0][3] == pid
          and row[0][4] == "request", str(row))
    proof = row[0][0]

    # ---------- owner reviews ----------
    r = a.get("/testimonials")
    check("owner: pending badge in nav", b'class="nav-badge"' in r.data)
    check("owner: testimonial text escaped (no HTML injection)", b"<b>Bold</b>" not in r.data)
    check("owner: used link gone from Open links", tok.encode() not in r.data)
    d = a.get("/dashboard").data
    check("dashboard: pending does NOT tick the step", b"5 of 6" in d)
    r = post(a, f"/testimonials/{proof}/status", {"status": "banana"}, page="/testimonials", follow=False)
    check("owner: made-up status -> 400", r.status_code == 400)
    r = post(a, f"/testimonials/{proof}/delete", {}, page="/testimonials")
    check("owner: can't delete before hiding", b"Hide it first" in r.data)
    r = post(a, f"/testimonials/{proof}/status", {"status": "approved"}, page="/testimonials")
    check("owner: approve", b"Approved" in r.data and b'class="nav-badge"' not in r.data)
    check("dashboard: approved ticks the step (100%)", b"6 of 6" in a.get("/dashboard").data)
    r = post(a, f"/testimonials/{proof}/status", {"status": "hidden"}, page="/testimonials")
    check("owner: hide", b"Hidden" in r.data)

    # second testimonial about project 2, then delete project 2 -> becomes General
    post(a, "/testimonials/request", {"labels": "P2", "project_id": str(pid2)}, page="/testimonials")
    tok2 = q("SELECT Token FROM testimonial_requests WHERE User_id=%s AND Label='P2'", (uid,))[0][0]
    post(s, f"/t/{tok2}", dict(w, author_name="Tom"))
    r = post(a, f"/projects/{pid2}/delete", {}, page="/projects/new")
    check("projects: delete own project", b"Project deleted" in r.data)
    pj = q("SELECT Project_id FROM social_proof WHERE User_id=%s AND Author_name='Tom'", (uid,))
    check("projects: its testimonial kept as General (SET NULL)", pj == [(None,)], str(pj))

    r = post(a, f"/testimonials/{proof}/delete", {}, page="/testimonials")
    check("owner: delete hidden testimonial", b"Testimonial deleted" in r.data)

    # ---------- verified testimonials (pretend sign-ins, nothing is sent to the real sites) ----------
    for k in m.OAUTH_PROVIDERS:
        m.OAUTH_PROVIDERS[k]["client_id"] = "test-id"

    class Reply:
        def __init__(self, data, code=200): self.data, self.status_code = data, code
        def json(self): return self.data

    def pretend(person, access="token"):            # what the site answers about who signed in
        m.requests.post = lambda *args, **kw: Reply({"access_token": access} if access else {"error": "bad"})
        m.requests.get = lambda *args, **kw: Reply(person)

    def new_link(label):
        post(a, "/testimonials/request", {"labels": label, "project_id": ""}, page="/testimonials")
        return q("SELECT Token FROM testimonial_requests WHERE User_id=%s AND Label=%s", (uid, label))[0][0]

    def sign_in(client, token, site, **change):
        there = client.get(f"/t/{token}/verify/{site}").headers["Location"]
        query = {"code": "code", "state": parse_qs(urlparse(there).query)["state"][0]}
        query.update(change)
        return client.get(f"/oauth/callback/{site}", query_string=query, follow_redirects=True).data.decode()

    L1, L2, L3 = new_link("V1"), new_link("V2"), new_link("V3")
    people = {
        "github": {"id": 7, "login": "sarahdev", "name": "Sarah Dev", "avatar_url": "https://example.com/a.png",
                   "html_url": "https://github.com/sarahdev"},
        "discord": {"id": "80351110224678912", "username": "sarah_dev", "global_name": "Sarah D", "avatar": None},
        "linkedin": {"sub": "abc", "name": "Sarah Link", "picture": None},
    }
    homes = {"github": "github.com", "discord": "discord.com", "linkedin": "www.linkedin.com"}
    shown = {"github": "@sarahdev", "discord": "@sarah_dev", "linkedin": "Sarah Link"}
    w2 = m.app.test_client()                        # the person writing
    h = w2.get(f"/t/{L1}").data.decode()
    check("verify: all three buttons on the form", all(f"/t/{L1}/verify/{k}" in h for k in homes))
    for site, host in homes.items():
        there = urlparse(w2.get(f"/t/{L1}/verify/{site}").headers["Location"])
        query = parse_qs(there.query)
        check(f"verify: {site} button goes to {host} with its own callback", there.scheme == "https"
              and there.netloc == host and query["redirect_uri"][0].endswith(f"/oauth/callback/{site}")
              and len(query["state"][0]) > 15)
        pretend(people[site])
        check(f"verify: {site} sign-in accepted", f"Verified as {shown[site]} via" in sign_in(w2, L1, site))
    check("verify: unknown site or fake link -> 404", w2.get(f"/t/{L1}/verify/myspace").status_code == 404
          and w2.get("/t/not-real/verify/github").status_code == 404)

    # attacks
    bad = m.app.test_client()
    pretend(people["github"])
    check("verify: wrong state refused", "Verification failed" in sign_in(bad, L1, "github", state="WRONG"))
    there = bad.get(f"/t/{L1}/verify/github").headers["Location"]
    st = parse_qs(urlparse(there).query)["state"][0]
    bad.get(f"/oauth/callback/github?code=c&state={st}")
    check("verify: a state can't be used twice", bad.get(f"/oauth/callback/github?code=c&state={st}").status_code == 400)
    there = bad.get(f"/t/{L1}/verify/github").headers["Location"]
    st = parse_qs(urlparse(there).query)["state"][0]
    h = bad.get(f"/oauth/callback/discord?code=c&state={st}", follow_redirects=True).data.decode()
    check("verify: started with GitHub, answered as Discord -> refused", "Verification failed" in h)
    try:
        h = sign_in(bad, L1, "github", state="éé")
    except Exception as e:
        h = f"{type(e).__name__}: {e}"
    check("verify: state with non-English letters refused, no crash", "Verification failed" in h, h[:90])
    check("verify: cancel keeps the form usable", "Verification cancelled" in sign_in(bad, L1, "github", error="access_denied"))
    pretend(people["github"], access=None)
    check("verify: site refuses the code -> friendly message", "verify you right now" in sign_in(bad, L1, "github"))
    owner_as = {"github": dict(people["github"], login="ZZ"), "discord": dict(people["discord"], username="ZZ_test"),
                "linkedin": dict(people["linkedin"], name="zz tester")}
    for site, person in owner_as.items():
        pretend(person)
        check(f"verify: owner can't verify as themselves ({site}, any capitals)",
              "verify as the portfolio owner" in sign_in(m.app.test_client(), L1, site))

    # saving
    pretend(people["github"])
    sign_in(w2, L1, "github")
    check("verify: a sign-in for one link doesn't count on another",
          "Verified as" not in w2.get(f"/t/{L2}").data.decode())
    form = {"author_name": "Elon Musk", "author_role": "", "relationship": "Client",
            "content": "A verified testimonial with enough words."}
    post(w2, f"/t/{L1}", form)
    row = q("SELECT Author_name, Verified_via, Verified_id, Verified_handle, Verified_url, Status FROM social_proof "
            "WHERE User_id=%s AND Content=%s", (uid, form["content"]))
    check("verify: saves the GitHub name, not the one typed in the form",
          row == [("Sarah Dev", "github", "7", "sarahdev", "https://github.com/sarahdev", "pending")], str(row))
    post(w2, f"/t/{L2}", dict(form, author_name="Plain Pat", content="Unverified words, long enough to send."))
    row = q("SELECT Verified_via, Verified_id, Verified_handle FROM social_proof "
            "WHERE User_id=%s AND Author_name='Plain Pat'", (uid,))
    check("verify: the sign-in is used up, so the next one is unverified", row == [(None, None, None)], str(row))
    sign_in(w2, L3, "github")
    w2.get(f"/t/{L3}/unverify")
    check("verify: 'Not you?' removes it", 'name="author_name"' in w2.get(f"/t/{L3}").data.decode())
    h = a.get("/testimonials").data.decode()
    check("verify: owner sees the Verified and Not verified tags", "Verified via GitHub" in h and "Not verified" in h)
    m.requests.post, m.requests.get = real_post, real_get

    # ---------- testimonials verified by email (pretend inbox, nothing is really sent) ----------
    inbox_list, real_send = [], m.send_email
    def catch(to, subject, body):
        inbox_list.append((to, re.search(r"[0-9]{6}", body).group()))
        return True
    m.send_email = catch
    try:
        def ask(client, token, email):
            return post(client, f"/t/{token}/email/send", {"email": email}, page=f"/t/{token}").data.decode()
        def answer(client, token, code):
            return post(client, f"/t/{token}/email/confirm", {"code": code}, page=f"/t/{token}").data.decode()
        M1, M2 = new_link("M1"), new_link("M2")
        wr = m.app.test_client()
        h = wr.get(f"/t/{M1}").data.decode()
        check("email verify: box on the form, no code box yet", f'action="/t/{M1}/email/send"' in h and "/email/confirm" not in h)
        for wrong in ("nope", "a@x.com,b@y.com", "a b@x.com", "a@b"):
            check(f"email verify: {wrong!r} refused", "valid email" in ask(wr, M1, wrong) and not inbox_list)
        check("email verify: owner's own email refused (capitals, +tag)", "portfolio owner" in ask(wr, M1, E.upper())
              and "portfolio owner" in ask(wr, M1, E.replace("@", "+x@")) and not inbox_list)
        check("email verify: gmail dots and +tags are one inbox", m.inbox("A.b+c@gmail.com") == m.inbox("ab@googlemail.com"))
        W = U + "_w@example.org"
        h = ask(wr, M1, W)
        check("email verify: code sent, code box appears", inbox_list[-1][0] == W and f'action="/t/{M1}/email/confirm"' in h)
        stored = q("SELECT Code_hash FROM email_codes WHERE Token=%s", (M1,))[0][0]
        check("email verify: code stored scrambled", inbox_list[-1][1] not in stored)
        good = inbox_list[-1][1]
        wrong = "000000" if good != "000000" else "111111"
        check("email verify: code for one link fails on another", "wrong or has expired" in answer(wr, M2, good))
        for _ in range(5): h = answer(wr, M1, wrong)
        check("email verify: 5 wrong tries lock the code", "wrong or has expired" in h and "wrong or has expired" in answer(wr, M1, good))
        ask(wr, M1, W)
        older = inbox_list[-1][1]
        ask(wr, M1, W)
        check("email verify: a new code cancels the old one", older == inbox_list[-1][1] or "wrong or has expired" in answer(wr, M1, older))
        sent = len(inbox_list)
        check("email verify: 4th email in an hour refused", "Too many codes" in ask(wr, M1, W) and len(inbox_list) == sent)
        check("email verify: …and from another link too", "Too many codes" in ask(wr, M2, W) and len(inbox_list) == sent)
        h = answer(wr, M1, inbox_list[-1][1])
        check("email verify: right code accepted, name stays editable", "Verified as " + W in h and 'name="author_name"' in h)
        check("email verify: code can't be used twice", m.check_code(M1, inbox_list[-1][1]) is None)
        post(wr, f"/t/{M1}", {"author_name": "Mail Mary", "author_role": "", "relationship": "Client",
                              "content": "Verified by email, long enough to send."})
        row = q("SELECT Proof_id, Verified_via, Verified_email, Verified_handle FROM social_proof "
                "WHERE User_id=%s AND Author_name='Mail Mary'", (uid,))
        check("email verify: saved with the testimonial", len(row) == 1 and row[0][1:] == ("email", W, None), str(row))
        h = a.get("/testimonials").data.decode()
        check("email verify: owner sees the tag and the address", "Verified via email" in h and W in h)
        post(a, f"/testimonials/{row[0][0]}/status", {"status": "approved"}, page="/testimonials")
        pages = v.get(f"/u/{U}").data.decode() + v.get(f"/u/{U}/pdf").data.decode()
        check("email verify: public sees the tag, NEVER the address", "Mail Mary" in pages
              and "Verified via email" in pages and W not in pages)
        ask(wr, M2, U + "_x@example.org")
        c = db(); cur = c.cursor()
        cur.execute("UPDATE email_codes SET Created_at = NOW() - INTERVAL 16 MINUTE WHERE Token=%s", (M2,)); c.commit(); c.close()
        check("email verify: code expires after 15 minutes", "wrong or has expired" in answer(wr, M2, inbox_list[-1][1]))
        before = q("SELECT COUNT(*) FROM email_codes WHERE User_id=%s", (uid,))[0][0]
        post(a, f"/testimonials/request/{M2}/cancel", {}, page="/testimonials")
        check("email verify: cancelling a link doesn't reset the limits",
              q("SELECT COUNT(*) FROM email_codes WHERE User_id=%s", (uid,))[0][0] == before)
        m.send_email = lambda *x: False
        check("email verify: sending fails -> friendly message", "couldn't send" in
              ask(wr, new_link("M3"), U + "_y@example.org").replace("&#39;", "'"))
        # ---------- "let recruiters message you" (optional; the address is NEVER public) ----------
        def write(token, **fields):
            data = {"author_name": "Cora Contact", "author_role": "", "relationship": "Colleague",
                    "content": "A testimonial that is long enough to send."}
            data.update(fields)
            return post(m.app.test_client(), f"/t/{token}", data).data.decode()
        C1, C2, C3, C4 = new_link("C1"), new_link("C2"), new_link("C3"), new_link("C4")
        check("contact: box on the form, empty by default", 'name="contact_email"' in m.app.test_client().get(f"/t/{C1}").data.decode()
              and 'name="contact_email" maxlength="255"\n               value=""' in m.app.test_client().get(f"/t/{C1}").data.decode().replace("\r\n", "\n"))
        h = write(C1, contact_email="not-an-email")
        check("contact: bad address refused, nothing saved", "valid contact email" in h and
              q("SELECT COUNT(*) FROM social_proof WHERE User_id=%s AND Author_name='Cora Contact'", (uid,))[0][0] == 0)
        check("contact: owner's own address refused", "not the portfolio owner" in write(C1, contact_email=E.upper()))
        CE = U + "_cora@example.net"
        write(C1, contact_email=CE.upper())
        write(C2, author_name="Quiet Quinn")
        rows = dict(q("SELECT Author_name, Contact_email FROM social_proof WHERE User_id=%s "
                      "AND Author_name IN ('Cora Contact','Quiet Quinn')", (uid,)))
        check("contact: saved in lowercase; empty stays private (NULL)", rows == {"Cora Contact": CE, "Quiet Quinn": None}, str(rows))
        h = a.get("/testimonials").data.decode()
        check("contact: owner sees it on Testimonials", f"recruiters can message them ({CE})" in h)
        check("contact: nothing public before approval", CE not in public())
        for name in ("Cora Contact", "Quiet Quinn"):
            pid_ = q("SELECT Proof_id FROM social_proof WHERE User_id=%s AND Author_name=%s", (uid, name))[0][0]
            post(a, f"/testimonials/{pid_}/status", {"status": "approved"}, page="/testimonials")
        cora = q("SELECT Proof_id FROM social_proof WHERE User_id=%s AND Author_name='Cora Contact'", (uid,))[0][0]
        quinn = q("SELECT Proof_id FROM social_proof WHERE User_id=%s AND Author_name='Quiet Quinn'", (uid,))[0][0]
        msg_url = f"/u/{U}/message/{cora}"
        everything = public() + v.get(f"/u/{U}/projects/{pid}").data.decode()
        check("message: the writer's address is on NO public page or PDF", CE not in everything)
        h = v.get(f"/u/{U}").data.decode()
        check("message: ✉ Message button only for the writer who said yes",
              f'href="{msg_url}">✉ Message' in h and h.count("✉ Message") == 1 and "mailto:" + CE not in h)
        check("message: the PDF links to the form", f"Message them: http://localhost{msg_url}" in v.get(f"/u/{U}/pdf").data.decode())
        h = v.get(msg_url).data.decode()
        check("message: form opens, names the writer, hides the address", "Message Cora Contact" in h and CE not in h
              and 'name="website"' in h and 'content="noindex"' in h)
        check("message: writer who said no -> 404", v.get(f"/u/{U}/message/{quinn}").status_code == 404)
        write(C3, author_name="Pending Pat", contact_email=U + "_pat@example.net")
        pat = q("SELECT Proof_id FROM social_proof WHERE User_id=%s AND Author_name='Pending Pat'", (uid,))[0][0]
        check("message: not approved yet -> 404", v.get(f"/u/{U}/message/{pat}").status_code == 404)
        check("message: made-up testimonial number -> 404", v.get(f"/u/{U}/message/99999999").status_code == 404)
        letters = []
        styled = []
        def catch_msg(to, subject, body, reply_to=None, html=None):
            letters.append((to, subject, body, reply_to))
            styled.append(html)
            return True
        m.send_email = catch_msg
        rec = from_ip("10.250.0.12")
        def send_msg(client, **fields):
            data = {"sender_name": "Rita Recruiter", "sender_email": "rita@hiring.example",
                    "message": "Hello! I'd love to hear more about working together."}
            data.update(fields)
            return post(client, msg_url, data)
        r = send_msg(rec, sender_email="a@x.com,b@y.com", message="short")
        check("message: bad email + too short -> refused, nothing sent", r.status_code == 400
              and "valid email" in r.data.decode() and "20+ characters" in r.data.decode() and not letters)
        r = send_msg(rec, website="http://spam.example")
        check("message: the bot trap -> looks sent, but nothing is sent or counted", "Message sent" in r.data.decode()
              and not letters and q("SELECT COUNT(*) FROM contact_messages WHERE Proof_id=%s", (cora,))[0][0] == 0)
        r = send_msg(rec, sender_email="Rita@Hiring.example")
        h = r.data.decode()
        check("message: sent -> to the writer, Reply-To the recruiter", "Message sent" in h and len(letters) == 1
              and letters[0][0] == CE and letters[0][3] == "rita@hiring.example"
              and "I'd love to hear more" in letters[0][2] and "Zz Tester" in letters[0][1])
        check("message: the sent page doesn't show the address either", CE not in h)
        check("message: styled version has the message in its own box, fine print small",
              styled[0] and "I&#39;d love to hear more" in styled[0] and "border-left: 4px solid" in styled[0]
              and "font-size: 12px" in styled[0])
        check("message: plain-text version sets the message apart", "-----\nHello! I'd love" in letters[0][2])
        letters.clear(); styled.clear()
        send_msg(from_ip("10.250.0.15"), sender_name="<b>Eve</b>", message="<script>alert(1)</script> hello there friend")
        check("message: HTML typed by a recruiter is escaped in the styled email",
              "<script>" not in styled[0] and "&lt;script&gt;" in styled[0] and "<b>Eve</b>" not in styled[0])
        letters.clear(); styled.clear()
        send_msg(rec)
        check("message: only when + where is kept, not the message",
              q("SELECT COUNT(*) FROM contact_messages WHERE Proof_id=%s AND Ip='10.250.0.12'", (cora,))[0][0] == 2)   # 2 sends so far
        for n in range(3):
            send_msg(rec)
        r = send_msg(rec)
        check("message: 6th from one computer in an hour -> refused", "Too many messages" in r.data.decode() and len(letters) == 4)
        check("message: another computer can still send", "Message sent" in send_msg(from_ip("10.250.0.13")).data.decode())
        m.send_email = lambda *x, **k: False
        r = send_msg(from_ip("10.250.0.14"))
        check("message: email can't be sent -> friendly error", r.status_code == 503 and "couldn" in r.data.decode())
        check("contact: the PROOF email is still never public", W not in public())
        T5 = new_link("C5")
        c = db(); cur = c.cursor()       # this test already used up the 10-codes-an-hour limit
        cur.execute("DELETE FROM email_codes WHERE User_id=%s", (uid,)); c.commit(); c.close()
        m.send_email = catch             # the check before this one made sending fail on purpose
        ask(wr, T5, U + "_proof@example.org")
        answer(wr, T5, inbox_list[-1][1])
        h = wr.get(f"/t/{T5}").data.decode().replace("\r\n", "\n")
        check("contact: email-verified writer gets it pre-filled", f'value="{U}_proof@example.org"' in h)
    finally:
        m.send_email = real_send

    # ---------- publish: deleting the LAST project unpublishes ----------
    check("publish: still live while a project is left", published() == 1)
    r = post(a, f"/projects/{pid}/delete", {}, page="/projects/new")
    check("publish: last project deleted -> private again + explained",
          published() == 0 and "now private" in r.data.decode())
    check("portfolio: private again -> stranger gets 404", m.app.test_client().get(f"/u/{U}").status_code == 404)
    check("pdf: private -> stranger gets 404, owner still sees it",
          m.app.test_client().get(f"/u/{U}/pdf").status_code == 404 and a.get(f"/u/{U}/pdf").status_code == 200)
    check("portfolio: owner still sees it, with the 'Only you' bar",
          "Only you can see this" in a.get(f"/u/{U}").data.decode())

    # ---------- delete account ----------
    phone = m.app.test_client()          # same account logged in on "another device"
    post(phone, "/login", {"username": U, "password": PW})
    r = post(a, "/account/delete", {"password": "wrong"}, page="/account/delete")
    check("delete account: wrong password refused", b"password isn" in r.data)
    check("delete account: still exists after wrong password", q("SELECT COUNT(*) FROM users WHERE User_id=%s", (uid,))[0][0] == 1)
    r = post(a, "/account/delete", {"password": PW}, page="/account/delete")
    check("delete account: right password deletes + logs out", b"has been deleted" in r.data)
    r = phone.get("/dashboard", follow_redirects=True)
    check("other device: logged out cleanly, no crash", r.status_code == 200 and b"no longer exists" in r.data)
    left = {t: q(f"SELECT COUNT(*) FROM {t} WHERE User_id=%s", (uid,))[0][0]
            for t in ("users", "projects", "social_proof", "testimonial_requests", "email_codes", "password_resets")}
    left["project_languages"] = q("SELECT COUNT(*) FROM project_languages WHERE Project_id IN (%s,%s)", (pid, pid2))[0][0]
    check("delete account: nothing left in any table", all(v == 0 for v in left.values()), str(left))
    check("delete account: the profile photo FILE is deleted too", os.listdir(m.UPLOAD_FOLDER) == [],
          os.listdir(m.UPLOAD_FOLDER))

    # ---------- public pages ----------
    v = m.app.test_client()
    for path, code in [("/", 302), ("/home", 200), ("/login", 200), ("/signup", 200), ("/dashboard", 302)]:
        check(f"public: {path} -> {code}", v.get(path).status_code == code)
finally:
    # forget the failed logins this test made, so it can never lock out 127.0.0.1
    if uid:
        c = db(); cur = c.cursor()
        cur.execute("DELETE FROM login_failures WHERE Ip LIKE '10.250.0.%' OR Login_key = %s "
                    "OR Login_key LIKE 'name:zz\\_%'", (f"user:{uid}",))
        c.commit(); c.close()
    m.requests.post, m.requests.get = real_post, real_get
    shutil.rmtree(m.UPLOAD_FOLDER, ignore_errors=True)
    m.UPLOAD_FOLDER = real_uploads
    for k, v in real_ids.items():
        m.OAUTH_PROVIDERS[k]["client_id"] = v
    if uid and q("SELECT COUNT(*) FROM users WHERE User_id=%s", (uid,))[0][0]:
        c = db(); cur = c.cursor(); cur.execute("DELETE FROM users WHERE User_id=%s", (uid,)); c.commit(); c.close()
        print("cleanup: removed leftover test account")
    # in case the "taken email" check ever wrongly created a second account
    c = db(); cur = c.cursor()
    cur.execute("DELETE FROM users WHERE Username = %s", ("zz_other_" + U[-6:],))
    if cur.rowcount:
        print("cleanup: removed a stray second test account")
    c.commit(); c.close()

failed = [r for r in results if not r[0]]
print(f"\n{len(results) - len(failed)} passed, {len(failed)} failed")
