# Open Source Job Portal

A responsive full-stack job portal for connecting job seekers with open roles from employers. The application includes role-based authentication, job publishing, search and filtering, direct applications, dashboards, editable user profiles, SQLite persistence, and a lightweight security baseline.

## Features

- Job seeker and employer registration/login
- Signed-cookie sessions and PBKDF2 password hashing
- Employer dashboard for posting, editing, filling, and deleting jobs
- Job seeker dashboard for tracking submitted applications
- Search and filters by keyword, location, and job type
- User profile management for both account types
- Responsive HTML/CSS interface for desktop, tablet, and mobile
- SQLite database integration with prepared statements
- Demo seed data for quick exploration
- Basic automated test coverage with `unittest`

## Tech Stack

- Frontend: HTML, CSS, and JavaScript-ready templates
- Backend: Python standard library WSGI app
- Database: SQLite

## Run Locally

1. Initialize demo data:

```bash
python app.py --init-only
```

2. Start the development server:

```bash
python app.py
```

3. Open `http://127.0.0.1:8000`

Demo accounts:

- Employer: `employer@example.com` / `password123`
- Job seeker: `seeker@example.com` / `password123`

## Test

```bash
python -m unittest test_app.py
```

## Security Notes

- Passwords are hashed with PBKDF2-HMAC-SHA256
- Sessions use HMAC-signed cookies
- Database access uses parameterized SQL queries
- Authorization checks protect employer-only and seeker-only routes

## Project Structure

- `app.py` - WSGI app, routing, database logic, templates, and server entrypoint
- `static/style.css` - responsive styling
- `test_app.py` - automated coverage for registration, job creation, and applying
