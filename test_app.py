import io
import os
import tempfile
import unittest
from urllib.parse import urlencode

import app


class JobPortalTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        app.DATA_DIR = os.path.join(self.temp_dir.name, "data")
        app.STATIC_DIR = os.path.join(self.temp_dir.name, "static")
        app.DB_PATH = os.path.join(app.DATA_DIR, "job_portal.db")
        app.ensure_directories()
        app.init_db()

    def tearDown(self):
        self.temp_dir.cleanup()

    def call_app(self, path="/", method="GET", data=None, cookie=None):
        body = urlencode(data or {}).encode("utf-8")
        headers = {}

        def start_response(status, response_headers):
            headers["status"] = status
            headers["headers"] = dict(response_headers)

        environ = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path,
            "QUERY_STRING": "",
            "CONTENT_LENGTH": str(len(body)),
            "wsgi.input": io.BytesIO(body),
            "HTTP_COOKIE": cookie or "",
        }
        chunks = app.application(environ, start_response)
        return headers["status"], headers["headers"], b"".join(chunks).decode("utf-8")

    def test_registration_login_and_dashboard(self):
        status, headers, _ = self.call_app(
            "/register",
            method="POST",
            data={
                "role": "job_seeker",
                "full_name": "Taylor Tester",
                "company_name": "",
                "email": "taylor@example.com",
                "password": "strongpass123",
                "location": "Remote",
                "contact_phone": "123",
                "bio": "Testing portal flow",
            },
        )
        self.assertEqual(status, "302 Found")
        cookie = headers.get("Set-Cookie", "")
        self.assertIn("job_portal_session", cookie)

        status, _, body = self.call_app("/dashboard", cookie=cookie)
        self.assertEqual(status, "200 OK")
        self.assertIn("Track your applications", body)

    def test_employer_can_create_job_listing(self):
        with app.get_db() as conn:
            conn.execute(
                """
                INSERT INTO users (role, full_name, company_name, email, password_hash, contact_phone, location, skills, work_history, bio, created_at)
                VALUES ('employer', 'Morgan Maintainer', 'Docs Guild', 'employer@test.com', ?, '', 'Remote', '', '', '', ?)
                """,
                (app.hash_password("password123"), app.now_iso()),
            )
            employer = conn.execute("SELECT * FROM users WHERE email = 'employer@test.com'").fetchone()

        cookie = f"{app.SESSION_COOKIE}={app.sign_session(employer['id'], employer['role'])}"
        status, _, _ = self.call_app(
            "/jobs/new",
            method="POST",
            cookie=cookie,
            data={
                "title": "Backend Engineer",
                "description": "Build APIs",
                "requirements": "Python and SQL",
                "location": "Remote",
                "job_type": "Full Time",
                "deadline": "2026-08-01",
            },
        )
        self.assertEqual(status, "302 Found")
        with app.get_db() as conn:
            job = conn.execute("SELECT * FROM jobs WHERE title = 'Backend Engineer'").fetchone()
        self.assertIsNotNone(job)

    def test_seeker_can_apply_once(self):
        with app.get_db() as conn:
            conn.execute(
                """
                INSERT INTO users (role, full_name, company_name, email, password_hash, contact_phone, location, skills, work_history, bio, created_at)
                VALUES ('employer', 'Owner', 'Portal Org', 'owner@test.com', ?, '', 'Remote', '', '', '', ?)
                """,
                (app.hash_password("password123"), app.now_iso()),
            )
            conn.execute(
                """
                INSERT INTO users (role, full_name, company_name, email, password_hash, contact_phone, location, skills, work_history, bio, created_at)
                VALUES ('job_seeker', 'Applicant', '', 'applicant@test.com', ?, '', 'Dubai', '', '', '', ?)
                """,
                (app.hash_password("password123"), app.now_iso()),
            )
            employer = conn.execute("SELECT * FROM users WHERE email = 'owner@test.com'").fetchone()
            seeker = conn.execute("SELECT * FROM users WHERE email = 'applicant@test.com'").fetchone()
            conn.execute(
                """
                INSERT INTO jobs (employer_id, title, description, requirements, location, job_type, deadline, status, created_at)
                VALUES (?, 'QA Engineer', 'Test the product', 'Attention to detail', 'Remote', 'Contract', '2026-09-01', 'open', ?)
                """,
                (employer["id"], app.now_iso()),
            )
            job = conn.execute("SELECT * FROM jobs WHERE title = 'QA Engineer'").fetchone()

        cookie = f"{app.SESSION_COOKIE}={app.sign_session(seeker['id'], seeker['role'])}"
        first_status, _, _ = self.call_app(
            f"/jobs/{job['id']}/apply",
            method="POST",
            cookie=cookie,
            data={"cover_letter": "I would love to help."},
        )
        second_status, _, _ = self.call_app(
            f"/jobs/{job['id']}/apply",
            method="POST",
            cookie=cookie,
            data={"cover_letter": "Trying again."},
        )
        self.assertEqual(first_status, "302 Found")
        self.assertEqual(second_status, "302 Found")
        with app.get_db() as conn:
            count = conn.execute("SELECT COUNT(*) AS total FROM applications WHERE seeker_id = ?", (seeker["id"],)).fetchone()["total"]
        self.assertEqual(count, 1)


if __name__ == "__main__":
    unittest.main()
