import hashlib
import hmac
import html
import os
import re
import secrets
import sqlite3
import sys
from contextlib import contextmanager
from datetime import UTC, datetime
from http import cookies
from urllib.parse import parse_qs
from wsgiref.simple_server import make_server


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
STATIC_DIR = os.path.join(BASE_DIR, "static")
DB_PATH = os.path.join(DATA_DIR, "job_portal.db")
SECRET_KEY = os.environ.get("JOB_PORTAL_SECRET", "change-this-secret-in-production")
SESSION_COOKIE = "job_portal_session"


def ensure_directories():
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(STATIC_DIR, exist_ok=True)


def now_iso():
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")


def format_date(value):
    if not value:
        return "Not provided"
    try:
        if len(value) == 10:
            return datetime.strptime(value, "%Y-%m-%d").strftime("%b %d, %Y")
        return datetime.strptime(value, "%Y-%m-%d %H:%M:%S").strftime("%b %d, %Y")
    except ValueError:
        return value


def escape(value):
    return html.escape(str(value or ""))


def normalize_text(value):
    return " ".join((value or "").strip().split())


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200_000)
    return f"{salt}${digest.hex()}"


def verify_password(password, stored):
    if not stored or "$" not in stored:
        return False
    salt, expected = stored.split("$", 1)
    return hmac.compare_digest(hash_password(password, salt), f"{salt}${expected}")


def sign_session(user_id, role):
    payload = f"{user_id}:{role}"
    signature = hmac.new(SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}:{signature}"


def parse_session(raw_cookie):
    if not raw_cookie:
        return None
    parts = raw_cookie.split(":")
    if len(parts) != 3:
        return None
    user_id, role, signature = parts
    payload = f"{user_id}:{role}"
    expected = hmac.new(SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return None
    if not user_id.isdigit():
        return None
    return {"user_id": int(user_id), "role": role}


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    ensure_directories()
    with get_db() as conn:
        conn.executescript(
            """
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                role TEXT NOT NULL CHECK(role IN ('job_seeker', 'employer')),
                full_name TEXT,
                company_name TEXT,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                contact_phone TEXT,
                location TEXT,
                skills TEXT,
                work_history TEXT,
                bio TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                employer_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                requirements TEXT NOT NULL,
                location TEXT NOT NULL,
                job_type TEXT NOT NULL,
                deadline TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open', 'filled')),
                created_at TEXT NOT NULL,
                FOREIGN KEY (employer_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS applications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id INTEGER NOT NULL,
                seeker_id INTEGER NOT NULL,
                cover_letter TEXT,
                status TEXT NOT NULL DEFAULT 'submitted' CHECK(status IN ('submitted', 'reviewing', 'shortlisted', 'rejected')),
                created_at TEXT NOT NULL,
                UNIQUE(job_id, seeker_id),
                FOREIGN KEY (job_id) REFERENCES jobs(id) ON DELETE CASCADE,
                FOREIGN KEY (seeker_id) REFERENCES users(id) ON DELETE CASCADE
            );
            """
        )


def fetch_user(user_id):
    with get_db() as conn:
        return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def parse_form(environ):
    try:
        size = int(environ.get("CONTENT_LENGTH") or 0)
    except ValueError:
        size = 0
    raw = environ["wsgi.input"].read(size).decode("utf-8")
    data = parse_qs(raw, keep_blank_values=True)
    return {key: values[0] if values else "" for key, values in data.items()}


def redirect(location, extra_headers=None):
    headers = [("Location", location)]
    if extra_headers:
        headers.extend(extra_headers)
    return "302 Found", headers, b""


def response_html(body, status="200 OK", headers=None):
    base_headers = [("Content-Type", "text/html; charset=utf-8")]
    if headers:
        base_headers.extend(headers)
    return status, base_headers, body.encode("utf-8")


def response_text(body, status="200 OK", headers=None):
    base_headers = [("Content-Type", "text/plain; charset=utf-8")]
    if headers:
        base_headers.extend(headers)
    return status, base_headers, body.encode("utf-8")


def response_not_found():
    return response_html(layout("Page not found", "<section class='empty-state'><h1>Page not found</h1><p>The page you requested does not exist.</p></section>"), "404 Not Found")


def session_headers(user):
    value = sign_session(user["id"], user["role"])
    cookie = cookies.SimpleCookie()
    cookie[SESSION_COOKIE] = value
    cookie[SESSION_COOKIE]["path"] = "/"
    cookie[SESSION_COOKIE]["httponly"] = True
    cookie[SESSION_COOKIE]["samesite"] = "Lax"
    return [("Set-Cookie", morsel.OutputString()) for morsel in cookie.values()]


def clear_session_headers():
    cookie = cookies.SimpleCookie()
    cookie[SESSION_COOKIE] = ""
    cookie[SESSION_COOKIE]["path"] = "/"
    cookie[SESSION_COOKIE]["expires"] = "Thu, 01 Jan 1970 00:00:00 GMT"
    cookie[SESSION_COOKIE]["httponly"] = True
    cookie[SESSION_COOKIE]["samesite"] = "Lax"
    return [("Set-Cookie", morsel.OutputString()) for morsel in cookie.values()]


def current_user(environ):
    jar = cookies.SimpleCookie(environ.get("HTTP_COOKIE", ""))
    morsel = jar.get(SESSION_COOKIE)
    if not morsel:
        return None
    session = parse_session(morsel.value)
    if not session:
        return None
    user = fetch_user(session["user_id"])
    if not user or user["role"] != session["role"]:
        return None
    return user


def nav_links(user):
    if user:
        profile_label = "Company Profile" if user["role"] == "employer" else "My Profile"
        auth_links = """
            <a href="/jobs">Browse Jobs</a>
            <a href="/dashboard">Dashboard</a>
            <a href="/profile">{profile_label}</a>
            <form method="post" action="/logout" class="inline-form"><button class="ghost-button" type="submit">Log Out</button></form>
        """.format(profile_label=profile_label)
    else:
        auth_links = """
            <a href="/jobs">Browse Jobs</a>
            <a href="/login">Login</a>
            <a class="button small" href="/register">Create Account</a>
        """
    return auth_links


def flash_banner(message, kind="info"):
    if not message:
        return ""
    return f"<div class='flash {escape(kind)}'>{escape(message)}</div>"


def layout(title, content, user=None, message=None, kind="info"):
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{escape(title)} | Open Source Job Portal</title>
  <link rel="stylesheet" href="/static/style.css">
</head>
<body>
  <div class="page-shell">
    <header class="topbar">
      <a class="brand" href="/">Open Source Job Portal</a>
      <nav class="nav-links">
        {nav_links(user)}
      </nav>
    </header>
    <main class="content">
      {flash_banner(message, kind)}
      {content}
    </main>
  </div>
</body>
</html>"""


def hero_metrics():
    with get_db() as conn:
        counts = conn.execute(
            """
            SELECT
                (SELECT COUNT(*) FROM jobs WHERE status = 'open') AS open_jobs,
                (SELECT COUNT(*) FROM users WHERE role = 'job_seeker') AS seekers,
                (SELECT COUNT(*) FROM users WHERE role = 'employer') AS employers,
                (SELECT COUNT(*) FROM applications) AS applications
            """
        ).fetchone()
    return counts


def render_home(user):
    metrics = hero_metrics()
    latest_jobs = fetch_jobs(limit=6)
    job_cards = "".join(render_job_card(job, user) for job in latest_jobs) or "<p class='muted'>No jobs posted yet.</p>"
    content = f"""
    <section class="hero">
      <div class="hero-copy">
        <p class="eyebrow">Open opportunities, transparent hiring</p>
        <h1>Connect job seekers with meaningful roles in the open-source ecosystem.</h1>
        <p class="lede">Employers can publish openings, manage applicants, and keep listings current. Job seekers can search, filter, apply, and track every application from one dashboard.</p>
        <div class="hero-actions">
          <a class="button" href="/jobs">Explore Jobs</a>
          <a class="button secondary" href="/register">Join the Portal</a>
        </div>
      </div>
      <div class="hero-panel">
        <div class="stat-grid">
          <article><strong>{metrics['open_jobs']}</strong><span>Open Jobs</span></article>
          <article><strong>{metrics['seekers']}</strong><span>Job Seekers</span></article>
          <article><strong>{metrics['employers']}</strong><span>Employers</span></article>
          <article><strong>{metrics['applications']}</strong><span>Applications</span></article>
        </div>
      </div>
    </section>
    <section class="feature-grid">
      <article><h2>Role-based access</h2><p>Separate job seeker and employer accounts with protected dashboards and profile editing.</p></article>
      <article><h2>Fast search</h2><p>Filter jobs by keyword, location, and job type to find the right fit quickly.</p></article>
      <article><h2>Application tracking</h2><p>Job seekers can review submitted applications while employers monitor pipeline activity.</p></article>
    </section>
    <section class="section-heading">
      <div>
        <p class="eyebrow">Latest listings</p>
        <h2>Fresh roles from the portal</h2>
      </div>
      <a class="text-link" href="/jobs">View all jobs</a>
    </section>
    <section class="card-grid">{job_cards}</section>
    """
    return response_html(layout("Home", content, user=user))


def fetch_jobs(filters=None, limit=None, employer_id=None):
    filters = filters or {}
    query = """
        SELECT jobs.*, users.company_name, users.full_name,
               EXISTS(
                 SELECT 1 FROM applications
                 WHERE applications.job_id = jobs.id
                   AND applications.seeker_id = ?
               ) AS already_applied
        FROM jobs
        JOIN users ON users.id = jobs.employer_id
        WHERE 1=1
    """
    params = [filters.get("viewer_id", 0)]
    if employer_id:
        query += " AND jobs.employer_id = ?"
        params.append(employer_id)
    if filters.get("keyword"):
        query += " AND (jobs.title LIKE ? OR jobs.description LIKE ? OR jobs.requirements LIKE ?)"
        keyword = f"%{filters['keyword']}%"
        params.extend([keyword, keyword, keyword])
    if filters.get("location"):
        query += " AND jobs.location LIKE ?"
        params.append(f"%{filters['location']}%")
    if filters.get("job_type"):
        query += " AND jobs.job_type = ?"
        params.append(filters["job_type"])
    if filters.get("status"):
        query += " AND jobs.status = ?"
        params.append(filters["status"])
    else:
        query += " AND jobs.status = 'open'"
    query += " ORDER BY jobs.created_at DESC"
    if limit:
        query += " LIMIT ?"
        params.append(limit)
    with get_db() as conn:
        return conn.execute(query, params).fetchall()


def fetch_job(job_id, seeker_id=None):
    with get_db() as conn:
        return conn.execute(
            """
            SELECT jobs.*, users.company_name, users.full_name,
                   EXISTS(
                     SELECT 1 FROM applications
                     WHERE applications.job_id = jobs.id
                       AND applications.seeker_id = ?
                   ) AS already_applied
            FROM jobs
            JOIN users ON users.id = jobs.employer_id
            WHERE jobs.id = ?
            """,
            (seeker_id or 0, job_id),
        ).fetchone()


def fetch_applications_for_seeker(seeker_id):
    with get_db() as conn:
        return conn.execute(
            """
            SELECT applications.*, jobs.title, jobs.location, jobs.job_type, users.company_name
            FROM applications
            JOIN jobs ON jobs.id = applications.job_id
            JOIN users ON users.id = jobs.employer_id
            WHERE applications.seeker_id = ?
            ORDER BY applications.created_at DESC
            """,
            (seeker_id,),
        ).fetchall()


def fetch_applications_for_employer(employer_id):
    with get_db() as conn:
        return conn.execute(
            """
            SELECT applications.*, jobs.title, seekers.full_name, seekers.email, seekers.skills, seekers.location
            FROM applications
            JOIN jobs ON jobs.id = applications.job_id
            JOIN users AS seekers ON seekers.id = applications.seeker_id
            WHERE jobs.employer_id = ?
            ORDER BY applications.created_at DESC
            """,
            (employer_id,),
        ).fetchall()


def render_job_card(job, user):
    company = job["company_name"] or job["full_name"] or "Unknown Employer"
    status_badge = "filled" if job["status"] == "filled" else "open"
    apply_text = ""
    if user and user["role"] == "job_seeker":
        apply_text = "<span class='pill muted-pill'>Applied</span>" if job["already_applied"] else "<span class='pill accent-pill'>Accepting applications</span>"
    return f"""
    <article class="job-card">
      <div class="job-card-header">
        <span class="pill {status_badge}">{escape(job['status'].title())}</span>
        {apply_text}
      </div>
      <h3>{escape(job['title'])}</h3>
      <p class="company">{escape(company)}</p>
      <p>{escape(job['description'])[:180]}...</p>
      <dl class="meta">
        <div><dt>Location</dt><dd>{escape(job['location'])}</dd></div>
        <div><dt>Type</dt><dd>{escape(job['job_type'])}</dd></div>
        <div><dt>Deadline</dt><dd>{escape(format_date(job['deadline']))}</dd></div>
      </dl>
      <a class="text-link" href="/jobs/{job['id']}">View details</a>
    </article>
    """


def register_page(user=None, errors=None, form=None):
    form = form or {}
    errors = errors or []
    error_block = "".join(f"<li>{escape(error)}</li>" for error in errors)
    content = f"""
    <section class="auth-shell">
      <div class="auth-card">
        <p class="eyebrow">Create account</p>
        <h1>Join as a job seeker or employer</h1>
        {'<ul class="error-list">' + error_block + '</ul>' if errors else ''}
        <form method="post" action="/register" class="form-grid">
          <label>Account type
            <select name="role" required>
              <option value="job_seeker" {'selected' if form.get('role', 'job_seeker') == 'job_seeker' else ''}>Job Seeker</option>
              <option value="employer" {'selected' if form.get('role') == 'employer' else ''}>Employer</option>
            </select>
          </label>
          <label>Full name or team lead
            <input type="text" name="full_name" value="{escape(form.get('full_name'))}" required>
          </label>
          <label>Company name
            <input type="text" name="company_name" value="{escape(form.get('company_name'))}">
          </label>
          <label>Email address
            <input type="email" name="email" value="{escape(form.get('email'))}" required>
          </label>
          <label>Password
            <input type="password" name="password" minlength="8" required>
          </label>
          <label>Location
            <input type="text" name="location" value="{escape(form.get('location'))}">
          </label>
          <label>Contact phone
            <input type="text" name="contact_phone" value="{escape(form.get('contact_phone'))}">
          </label>
          <label>Short bio
            <textarea name="bio" rows="4">{escape(form.get('bio'))}</textarea>
          </label>
          <button class="button" type="submit">Create account</button>
        </form>
        <p class="muted">Already registered? <a class="text-link" href="/login">Sign in</a></p>
      </div>
    </section>
    """
    return response_html(layout("Register", content, user=user))


def login_page(user=None, errors=None, form=None):
    errors = errors or []
    form = form or {}
    error_block = "".join(f"<li>{escape(error)}</li>" for error in errors)
    content = f"""
    <section class="auth-shell">
      <div class="auth-card">
        <p class="eyebrow">Welcome back</p>
        <h1>Log in to your portal</h1>
        {'<ul class="error-list">' + error_block + '</ul>' if errors else ''}
        <form method="post" action="/login" class="form-grid">
          <label>Email address
            <input type="email" name="email" value="{escape(form.get('email'))}" required>
          </label>
          <label>Password
            <input type="password" name="password" required>
          </label>
          <button class="button" type="submit">Login</button>
        </form>
      </div>
    </section>
    """
    return response_html(layout("Login", content, user=user))


def validate_email(value):
    return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", value or ""))


def handle_register(environ):
    form = parse_form(environ)
    role = form.get("role", "job_seeker")
    full_name = normalize_text(form.get("full_name"))
    company_name = normalize_text(form.get("company_name"))
    email = normalize_text(form.get("email")).lower()
    password = form.get("password", "")
    location = normalize_text(form.get("location"))
    contact_phone = normalize_text(form.get("contact_phone"))
    bio = form.get("bio", "").strip()
    errors = []

    if role not in {"job_seeker", "employer"}:
        errors.append("Choose a valid account type.")
    if not full_name:
        errors.append("A full name is required.")
    if role == "employer" and not company_name:
        errors.append("Employers should provide a company or organization name.")
    if not validate_email(email):
        errors.append("Enter a valid email address.")
    if len(password) < 8:
        errors.append("Password must be at least 8 characters long.")
    if errors:
        return register_page(errors=errors, form=form)

    try:
        with get_db() as conn:
            conn.execute(
                """
                INSERT INTO users (role, full_name, company_name, email, password_hash, contact_phone, location, bio, skills, work_history, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', '', ?)
                """,
                (role, full_name, company_name, email, hash_password(password), contact_phone, location, bio, now_iso()),
            )
            user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    except sqlite3.IntegrityError:
        return register_page(errors=["An account with that email already exists."], form=form)

    return redirect("/dashboard", session_headers(user))


def handle_login(environ):
    form = parse_form(environ)
    email = normalize_text(form.get("email")).lower()
    password = form.get("password", "")
    with get_db() as conn:
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if not user or not verify_password(password, user["password_hash"]):
        return login_page(errors=["Incorrect email or password."], form=form)
    return redirect("/dashboard", session_headers(user))


def profile_page(user, errors=None, message=None):
    errors = errors or []
    error_block = "".join(f"<li>{escape(error)}</li>" for error in errors)
    name_label = "Hiring manager name" if user["role"] == "employer" else "Full name"
    content = f"""
    <section class="page-header">
      <div>
        <p class="eyebrow">Profile</p>
        <h1>{'Employer profile' if user['role'] == 'employer' else 'Job seeker profile'}</h1>
      </div>
    </section>
    {'<ul class="error-list">' + error_block + '</ul>' if errors else ''}
    <section class="panel">
      <form method="post" action="/profile" class="form-grid">
        <label>{name_label}
          <input type="text" name="full_name" value="{escape(user['full_name'])}" required>
        </label>
        <label>Company name
          <input type="text" name="company_name" value="{escape(user['company_name'])}" {'required' if user['role'] == 'employer' else ''}>
        </label>
        <label>Email address
          <input type="email" value="{escape(user['email'])}" disabled>
        </label>
        <label>Location
          <input type="text" name="location" value="{escape(user['location'])}">
        </label>
        <label>Contact phone
          <input type="text" name="contact_phone" value="{escape(user['contact_phone'])}">
        </label>
        <label>Skills
          <textarea name="skills" rows="4" placeholder="Python, accessibility testing, project coordination">{escape(user['skills'])}</textarea>
        </label>
        <label>Work history
          <textarea name="work_history" rows="5" placeholder="Summarize achievements or open-source contributions">{escape(user['work_history'])}</textarea>
        </label>
        <label>Bio
          <textarea name="bio" rows="4">{escape(user['bio'])}</textarea>
        </label>
        <button class="button" type="submit">Save profile</button>
      </form>
    </section>
    """
    return response_html(layout("Profile", content, user=user, message=message))


def handle_profile_update(user, environ):
    form = parse_form(environ)
    full_name = normalize_text(form.get("full_name"))
    company_name = normalize_text(form.get("company_name"))
    location = normalize_text(form.get("location"))
    contact_phone = normalize_text(form.get("contact_phone"))
    skills = form.get("skills", "").strip()
    work_history = form.get("work_history", "").strip()
    bio = form.get("bio", "").strip()
    errors = []
    if not full_name:
        errors.append("Name is required.")
    if user["role"] == "employer" and not company_name:
        errors.append("Company name is required for employers.")
    if errors:
        refreshed = dict(user)
        refreshed.update({"full_name": full_name, "company_name": company_name, "location": location, "contact_phone": contact_phone, "skills": skills, "work_history": work_history, "bio": bio})
        return profile_page(refreshed, errors=errors)
    with get_db() as conn:
        conn.execute(
            """
            UPDATE users
            SET full_name = ?, company_name = ?, location = ?, contact_phone = ?, skills = ?, work_history = ?, bio = ?
            WHERE id = ?
            """,
            (full_name, company_name, location, contact_phone, skills, work_history, bio, user["id"]),
        )
    return redirect("/profile")


def jobs_page(user, filters=None):
    filters = filters or {}
    viewer_id = user["id"] if user and user["role"] == "job_seeker" else 0
    jobs = fetch_jobs({**filters, "viewer_id": viewer_id})
    cards = "".join(render_job_card(job, user) for job in jobs)
    if not cards:
        cards = "<div class='empty-state'><h2>No jobs match these filters</h2><p>Try broadening your search or check back later.</p></div>"
    new_job_link = '<a class="button" href="/jobs/new">Post a job</a>' if user and user["role"] == "employer" else ""
    content = f"""
    <section class="page-header">
      <div>
        <p class="eyebrow">Browse opportunities</p>
        <h1>Search open-source and mission-driven roles</h1>
      </div>
      {new_job_link}
    </section>
    <section class="panel">
      <form method="get" action="/jobs" class="search-grid">
        <label>Keyword
          <input type="text" name="keyword" value="{escape(filters.get('keyword'))}" placeholder="Python, frontend, DevOps">
        </label>
        <label>Location
          <input type="text" name="location" value="{escape(filters.get('location'))}" placeholder="Remote, Berlin, Dubai">
        </label>
        <label>Job type
          <select name="job_type">
            <option value="">All job types</option>
            {job_type_options(filters.get('job_type'))}
          </select>
        </label>
        <button class="button" type="submit">Apply filters</button>
      </form>
    </section>
    <section class="card-grid">{cards}</section>
    """
    return response_html(layout("Jobs", content, user=user))


def job_type_options(selected=None):
    types = ["Full Time", "Part Time", "Contract", "Internship", "Volunteer", "Remote"]
    return "".join(
        f"<option value='{escape(item)}' {'selected' if selected == item else ''}>{escape(item)}</option>"
        for item in types
    )


def require_login(user):
    if user:
        return None
    return redirect("/login")


def require_role(user, role):
    if not user:
        return redirect("/login")
    if user["role"] != role:
        return response_html(layout("Access denied", "<section class='empty-state'><h1>Access denied</h1><p>Your account does not have permission to access this area.</p></section>", user=user), "403 Forbidden")
    return None


def job_form_page(user, action, form=None, errors=None, editing=False):
    form = form or {}
    errors = errors or []
    error_block = "".join(f"<li>{escape(error)}</li>" for error in errors)
    heading = "Edit listing" if editing else "Create a new job listing"
    content = f"""
    <section class="page-header">
      <div>
        <p class="eyebrow">Employer dashboard</p>
        <h1>{heading}</h1>
      </div>
    </section>
    {'<ul class="error-list">' + error_block + '</ul>' if errors else ''}
    <section class="panel">
      <form method="post" action="{escape(action)}" class="form-grid">
        <label>Job title
          <input type="text" name="title" value="{escape(form.get('title'))}" required>
        </label>
        <label>Location
          <input type="text" name="location" value="{escape(form.get('location'))}" required>
        </label>
        <label>Job type
          <select name="job_type" required>
            <option value="">Select a type</option>
            {job_type_options(form.get('job_type'))}
          </select>
        </label>
        <label>Application deadline
          <input type="date" name="deadline" value="{escape(form.get('deadline'))}" required>
        </label>
        <label>Description
          <textarea name="description" rows="6" required>{escape(form.get('description'))}</textarea>
        </label>
        <label>Requirements
          <textarea name="requirements" rows="6" required>{escape(form.get('requirements'))}</textarea>
        </label>
        <button class="button" type="submit">{'Save changes' if editing else 'Publish job'}</button>
      </form>
    </section>
    """
    return response_html(layout("Job Form", content, user=user))


def validate_job_form(form):
    errors = []
    required_fields = ["title", "description", "requirements", "location", "job_type", "deadline"]
    cleaned = {field: form.get(field, "").strip() for field in required_fields}
    for field, value in cleaned.items():
        if not value:
            errors.append(f"{field.replace('_', ' ').title()} is required.")
    try:
        datetime.strptime(cleaned.get("deadline", ""), "%Y-%m-%d")
    except ValueError:
        errors.append("Deadline must be a valid date.")
    return cleaned, errors


def handle_job_create(user, environ):
    form = parse_form(environ)
    cleaned, errors = validate_job_form(form)
    if errors:
        return job_form_page(user, "/jobs/new", form=form, errors=errors)
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO jobs (employer_id, title, description, requirements, location, job_type, deadline, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?)
            """,
            (user["id"], cleaned["title"], cleaned["description"], cleaned["requirements"], cleaned["location"], cleaned["job_type"], cleaned["deadline"], now_iso()),
        )
    return redirect("/dashboard")


def handle_job_update(user, environ, job):
    form = parse_form(environ)
    cleaned, errors = validate_job_form(form)
    if errors:
        return job_form_page(user, f"/jobs/{job['id']}/edit", form=form, errors=errors, editing=True)
    with get_db() as conn:
        conn.execute(
            """
            UPDATE jobs
            SET title = ?, description = ?, requirements = ?, location = ?, job_type = ?, deadline = ?
            WHERE id = ? AND employer_id = ?
            """,
            (cleaned["title"], cleaned["description"], cleaned["requirements"], cleaned["location"], cleaned["job_type"], cleaned["deadline"], job["id"], user["id"]),
        )
    return redirect("/dashboard")


def render_job_detail(job, user):
    company = job["company_name"] or job["full_name"] or "Unknown Employer"
    action_block = ""
    if not user:
        action_block = "<a class='button' href='/login'>Log in to apply</a>"
    elif user["role"] == "job_seeker":
        if job["status"] == "filled":
            action_block = "<p class='muted'>This role has been marked as filled.</p>"
        elif job["already_applied"]:
            action_block = "<p class='muted'>You have already applied for this role.</p>"
        else:
            action_block = f"""
            <form method="post" action="/jobs/{job['id']}/apply" class="form-grid compact">
              <label>Cover letter
                <textarea name="cover_letter" rows="5" placeholder="Share why you're a strong fit for this role."></textarea>
              </label>
              <button class="button" type="submit">Apply now</button>
            </form>
            """
    elif user["role"] == "employer" and user["id"] == job["employer_id"]:
        action_block = f"""
        <div class="stack-row">
          <a class="button secondary" href="/jobs/{job['id']}/edit">Edit listing</a>
          <form method="post" action="/jobs/{job['id']}/toggle-status" class="inline-form">
            <button class="button" type="submit">{'Reopen role' if job['status'] == 'filled' else 'Mark as filled'}</button>
          </form>
        </div>
        """

    content = f"""
    <section class="detail-layout">
      <article class="detail-main panel">
        <div class="job-card-header">
          <span class="pill {'filled' if job['status'] == 'filled' else 'open'}">{escape(job['status'].title())}</span>
          <span class="pill muted-pill">{escape(job['job_type'])}</span>
        </div>
        <h1>{escape(job['title'])}</h1>
        <p class="company">{escape(company)}</p>
        <dl class="meta">
          <div><dt>Location</dt><dd>{escape(job['location'])}</dd></div>
          <div><dt>Deadline</dt><dd>{escape(format_date(job['deadline']))}</dd></div>
          <div><dt>Posted</dt><dd>{escape(format_date(job['created_at']))}</dd></div>
        </dl>
        <h2>Description</h2>
        <p>{escape(job['description']).replace(chr(10), '<br>')}</p>
        <h2>Requirements</h2>
        <p>{escape(job['requirements']).replace(chr(10), '<br>')}</p>
      </article>
      <aside class="detail-side panel">
        <h2>Application panel</h2>
        {action_block}
        <p class="muted">Authenticated access, prepared SQL queries, PBKDF2 password hashing, and signed cookies are used to protect user accounts and data.</p>
      </aside>
    </section>
    """
    return response_html(layout(job["title"], content, user=user))


def handle_apply(user, job_id, environ):
    job = fetch_job(job_id, seeker_id=user["id"])
    if not job:
        return response_not_found()
    if job["status"] != "open":
        return response_html(layout("Job closed", "<section class='empty-state'><h1>Applications closed</h1><p>This role is no longer accepting applications.</p></section>", user=user), "400 Bad Request")
    if job["already_applied"]:
        return redirect(f"/jobs/{job_id}")
    form = parse_form(environ)
    cover_letter = form.get("cover_letter", "").strip()
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO applications (job_id, seeker_id, cover_letter, status, created_at)
            VALUES (?, ?, ?, 'submitted', ?)
            """,
            (job_id, user["id"], cover_letter, now_iso()),
        )
    return redirect("/dashboard")


def dashboard_page(user):
    if user["role"] == "job_seeker":
        applications = fetch_applications_for_seeker(user["id"])
        items = "".join(
            f"""
            <article class="list-card">
              <h3>{escape(app['title'])}</h3>
              <p>{escape(app['company_name'])}</p>
              <div class="tag-row">
                <span class="pill muted-pill">{escape(app['location'])}</span>
                <span class="pill muted-pill">{escape(app['job_type'])}</span>
                <span class="pill open">{escape(app['status'].title())}</span>
              </div>
              <p class="muted">Applied on {escape(format_date(app['created_at']))}</p>
            </article>
            """
            for app in applications
        ) or "<div class='empty-state'><h2>No applications yet</h2><p>Start browsing jobs and submit your first application.</p></div>"
        content = f"""
        <section class="page-header">
          <div>
            <p class="eyebrow">Job seeker dashboard</p>
            <h1>Track your applications</h1>
          </div>
          <a class="button" href="/jobs">Find more jobs</a>
        </section>
        <section class="list-grid">{items}</section>
        """
        return response_html(layout("Dashboard", content, user=user))

    jobs = fetch_jobs({"viewer_id": 0, "status": None}, employer_id=user["id"])
    applications = fetch_applications_for_employer(user["id"])
    job_cards = "".join(
        f"""
        <article class="list-card">
          <h3>{escape(job['title'])}</h3>
          <div class="tag-row">
            <span class="pill {'filled' if job['status'] == 'filled' else 'open'}">{escape(job['status'].title())}</span>
            <span class="pill muted-pill">{escape(job['location'])}</span>
            <span class="pill muted-pill">{escape(job['job_type'])}</span>
          </div>
          <p class="muted">Deadline {escape(format_date(job['deadline']))}</p>
          <div class="stack-row">
            <a class="text-link" href="/jobs/{job['id']}">View</a>
            <a class="text-link" href="/jobs/{job['id']}/edit">Edit</a>
            <form method="post" action="/jobs/{job['id']}/toggle-status" class="inline-form">
              <button class="ghost-button" type="submit">{'Reopen' if job['status'] == 'filled' else 'Mark filled'}</button>
            </form>
            <form method="post" action="/jobs/{job['id']}/delete" class="inline-form">
              <button class="ghost-button danger" type="submit">Delete</button>
            </form>
          </div>
        </article>
        """
        for job in jobs
    ) or "<div class='empty-state'><h2>No listings yet</h2><p>Create your first job post to start receiving applications.</p></div>"
    applicant_cards = "".join(
        f"""
        <article class="list-card">
          <h3>{escape(app['full_name'])}</h3>
          <p>Applied for {escape(app['title'])}</p>
          <p>{escape(app['email'])}</p>
          <p class="muted">{escape(app['location'] or 'Location not provided')}</p>
          <p>{escape(app['skills'] or 'No skills listed yet.')}</p>
          <span class="pill open">{escape(app['status'].title())}</span>
        </article>
        """
        for app in applications
    ) or "<div class='empty-state'><h2>No applicants yet</h2><p>Share your listings to begin building a pipeline.</p></div>"
    content = f"""
    <section class="page-header">
      <div>
        <p class="eyebrow">Employer dashboard</p>
        <h1>Manage listings and review candidates</h1>
      </div>
      <a class="button" href="/jobs/new">Post a new job</a>
    </section>
    <section class="dashboard-columns">
      <div>
        <h2>Your listings</h2>
        <div class="list-grid">{job_cards}</div>
      </div>
      <div>
        <h2>Recent applicants</h2>
        <div class="list-grid">{applicant_cards}</div>
      </div>
    </section>
    """
    return response_html(layout("Dashboard", content, user=user))


def toggle_job_status(user, job_id):
    job = fetch_job(job_id)
    if not job or job["employer_id"] != user["id"]:
        return response_not_found()
    new_status = "open" if job["status"] == "filled" else "filled"
    with get_db() as conn:
        conn.execute("UPDATE jobs SET status = ? WHERE id = ? AND employer_id = ?", (new_status, job_id, user["id"]))
    return redirect("/dashboard")


def delete_job(user, job_id):
    with get_db() as conn:
        conn.execute("DELETE FROM jobs WHERE id = ? AND employer_id = ?", (job_id, user["id"]))
    return redirect("/dashboard")


def serve_static(path):
    safe_name = os.path.normpath(path).replace("\\", "/")
    if ".." in safe_name:
        return response_text("Forbidden", status="403 Forbidden")
    file_path = os.path.join(STATIC_DIR, safe_name)
    if not os.path.isfile(file_path):
        return response_text("Not found", status="404 Not Found")
    content_type = "text/css; charset=utf-8" if file_path.endswith(".css") else "application/octet-stream"
    with open(file_path, "rb") as handle:
        data = handle.read()
    return "200 OK", [("Content-Type", content_type)], data


def application(environ, start_response):
    init_db()
    method = environ.get("REQUEST_METHOD", "GET").upper()
    path = environ.get("PATH_INFO", "/")
    user = current_user(environ)

    if path.startswith("/static/"):
        status, headers, body = serve_static(path[len("/static/"):])
        start_response(status, headers)
        return [body]

    if path == "/" and method == "GET":
        status, headers, body = render_home(user)
    elif path == "/register" and method == "GET":
        status, headers, body = register_page(user)
    elif path == "/register" and method == "POST":
        status, headers, body = handle_register(environ)
    elif path == "/login" and method == "GET":
        status, headers, body = login_page(user)
    elif path == "/login" and method == "POST":
        status, headers, body = handle_login(environ)
    elif path == "/logout" and method == "POST":
        status, headers, body = redirect("/", clear_session_headers())
    elif path == "/profile":
        gate = require_login(user)
        if gate:
            status, headers, body = gate
        elif method == "GET":
            status, headers, body = profile_page(user)
        elif method == "POST":
            status, headers, body = handle_profile_update(user, environ)
        else:
            status, headers, body = response_text("Method not allowed", status="405 Method Not Allowed")
    elif path == "/jobs" and method == "GET":
        query = parse_qs(environ.get("QUERY_STRING", ""))
        filters = {key: values[0] for key, values in query.items() if values}
        status, headers, body = jobs_page(user, filters)
    elif path == "/jobs/new":
        gate = require_role(user, "employer")
        if gate:
            status, headers, body = gate
        elif method == "GET":
            status, headers, body = job_form_page(user, "/jobs/new")
        elif method == "POST":
            status, headers, body = handle_job_create(user, environ)
        else:
            status, headers, body = response_text("Method not allowed", status="405 Method Not Allowed")
    elif re.fullmatch(r"/jobs/\d+", path) and method == "GET":
        job_id = int(path.rsplit("/", 1)[-1])
        seeker_id = user["id"] if user and user["role"] == "job_seeker" else None
        job = fetch_job(job_id, seeker_id=seeker_id)
        if not job:
            status, headers, body = response_not_found()
        else:
            status, headers, body = render_job_detail(job, user)
    elif re.fullmatch(r"/jobs/\d+/apply", path) and method == "POST":
        gate = require_role(user, "job_seeker")
        if gate:
            status, headers, body = gate
        else:
            job_id = int(path.split("/")[2])
            status, headers, body = handle_apply(user, job_id, environ)
    elif re.fullmatch(r"/jobs/\d+/edit", path):
        gate = require_role(user, "employer")
        if gate:
            status, headers, body = gate
        else:
            job_id = int(path.split("/")[2])
            job = fetch_job(job_id)
            if not job or job["employer_id"] != user["id"]:
                status, headers, body = response_not_found()
            elif method == "GET":
                status, headers, body = job_form_page(user, f"/jobs/{job_id}/edit", form=dict(job), editing=True)
            elif method == "POST":
                status, headers, body = handle_job_update(user, environ, job)
            else:
                status, headers, body = response_text("Method not allowed", status="405 Method Not Allowed")
    elif re.fullmatch(r"/jobs/\d+/toggle-status", path) and method == "POST":
        gate = require_role(user, "employer")
        if gate:
            status, headers, body = gate
        else:
            status, headers, body = toggle_job_status(user, int(path.split("/")[2]))
    elif re.fullmatch(r"/jobs/\d+/delete", path) and method == "POST":
        gate = require_role(user, "employer")
        if gate:
            status, headers, body = gate
        else:
            status, headers, body = delete_job(user, int(path.split("/")[2]))
    elif path == "/dashboard" and method == "GET":
        gate = require_login(user)
        if gate:
            status, headers, body = gate
        else:
            status, headers, body = dashboard_page(user)
    else:
        status, headers, body = response_not_found()

    start_response(status, headers)
    return [body]


def seed_demo_data():
    with get_db() as conn:
        existing = conn.execute("SELECT COUNT(*) AS total FROM users").fetchone()["total"]
        if existing:
            return
        conn.execute(
            """
            INSERT INTO users (role, full_name, company_name, email, password_hash, contact_phone, location, skills, work_history, bio, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "employer",
                "Ava Maintainer",
                "Open Source Labs",
                "employer@example.com",
                hash_password("password123"),
                "+971-555-0101",
                "Remote",
                "",
                "",
                "Hiring across developer experience and platform engineering.",
                now_iso(),
            ),
        )
        employer = conn.execute("SELECT * FROM users WHERE email = 'employer@example.com'").fetchone()
        conn.execute(
            """
            INSERT INTO users (role, full_name, company_name, email, password_hash, contact_phone, location, skills, work_history, bio, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "job_seeker",
                "Sam Contributor",
                "",
                "seeker@example.com",
                hash_password("password123"),
                "+971-555-0202",
                "Dubai",
                "Python, JavaScript, API design",
                "Built community tooling and maintained open-source automation workflows.",
                "Looking for backend and platform roles with meaningful product impact.",
                now_iso(),
            ),
        )
        demo_jobs = [
            ("Senior Python Engineer", "Build APIs and developer tools for maintainers.", "5+ years Python, SQL, testing, cloud deployment.", "Remote", "Full Time", "2026-06-30"),
            ("Frontend Accessibility Specialist", "Improve inclusive UX across open-source products.", "Strong HTML, CSS, JavaScript, WCAG experience.", "Berlin", "Contract", "2026-05-20"),
            ("Community Program Intern", "Support contributor onboarding and events.", "Strong writing, organization, and empathy.", "Remote", "Internship", "2026-04-25"),
        ]
        for title, description, requirements, location, job_type, deadline in demo_jobs:
            conn.execute(
                """
                INSERT INTO jobs (employer_id, title, description, requirements, location, job_type, deadline, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?)
                """,
                (employer["id"], title, description, requirements, location, job_type, deadline, now_iso()),
            )


def main():
    init_db()
    seed_demo_data()
    port = int(os.environ.get("PORT", "8000"))
    print(f"Serving Open Source Job Portal on http://127.0.0.1:{port}")
    with make_server("127.0.0.1", port, application) as server:
        server.serve_forever()


if __name__ == "__main__":
    if "--init-only" in sys.argv:
        init_db()
        seed_demo_data()
        print("Database initialized.")
    else:
        main()
