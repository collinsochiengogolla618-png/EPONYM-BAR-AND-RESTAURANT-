import os
import sqlite3
import tempfile
import time
import unittest
import uuid
from io import BytesIO
from pathlib import Path


_test_database = tempfile.TemporaryDirectory()
unittest.addModuleCleanup(_test_database.cleanup)
os.environ["EPONYM_DATABASE_PATH"] = str(
    Path(_test_database.name) / "operations-tests.sqlite3"
)

from app import app, get_db
from migrations import migrate_database
from werkzeug.security import check_password_hash, generate_password_hash


app.config.update(
    TESTING=True,
    WTF_CSRF_ENABLED=False,
    SESSION_COOKIE_SECURE=False,
    CV_STORAGE_PATH=Path(_test_database.name) / "private-cvs",
)


class OperationsTests(unittest.TestCase):
    def setUp(self):
        with app.app_context():
            get_db().execute(
                "UPDATE manager_settings SET value = '0' WHERE name = 'away'"
            )
            get_db().commit()

    def create_user(self, role):
        email = f"{uuid.uuid4().hex}@example.test"
        with app.app_context():
            db = get_db()
            cursor = db.execute(
                """
                INSERT INTO users (email, password_hash, role, created_at)
                VALUES (?, ?, ?, CURRENT_TIMESTAMP)
                """,
                (email, generate_password_hash("test-password-123"), role),
            )
            db.commit()
            return cursor.lastrowid

    def client_as(self, user_id):
        client = app.test_client()
        with client.session_transaction() as browser_session:
            browser_session["user_id"] = user_id
            browser_session["last_activity"] = time.time()
            browser_session.permanent = True
        return client

    def test_role_dashboards_respect_hierarchy_and_peer_boundaries(self):
        customer_id = self.create_user("Customer")
        staff_id = self.create_user("Staff")
        secretary_id = self.create_user("Secretary")
        manager_id = self.create_user("Manager")
        ceo_id = self.create_user("CEO")

        self.assertEqual(
            self.client_as(customer_id).get("/dashboard/manager").status_code,
            403,
        )
        self.assertEqual(
            self.client_as(staff_id).get("/dashboard/manager").status_code,
            403,
        )
        self.assertEqual(
            self.client_as(secretary_id).get("/dashboard/treasurer").status_code,
            403,
        )
        self.assertEqual(
            self.client_as(manager_id).get("/dashboard/store-keeper").status_code,
            200,
        )
        self.assertEqual(
            self.client_as(ceo_id).get("/dashboard/ceo").status_code,
            200,
        )
        ceo = self.client_as(ceo_id)
        for role_slug in (
            "manager", "deputy-manager", "secretary", "treasurer",
            "store-keeper", "staff", "customer",
        ):
            self.assertEqual(
                ceo.get(f"/dashboard/{role_slug}").status_code,
                200,
                role_slug,
            )

    def test_staff_manager_and_ceo_dashboards_have_role_specific_content(self):
        cases = (
            ("Staff", "staff", "Your shift and tasks", "My open tasks"),
            ("Manager", "manager", "Operations to manage", "Applications to review"),
            ("CEO", "ceo", "Leadership overview", "Team accounts"),
        )
        for role, slug, focus, statistic in cases:
            with self.subTest(role=role):
                client = self.client_as(self.create_user(role))
                response = client.get(f"/dashboard/{slug}")
                self.assertEqual(response.status_code, 200)
                self.assertIn(focus.encode(), response.data)
                self.assertIn(statistic.encode(), response.data)

        customer = self.client_as(self.create_user("Customer"))
        response = customer.get("/dashboard/customer")
        self.assertIn(b"Pages available to you", response.data)
        self.assertNotIn(b"Leadership overview", response.data)

    def test_customer_cannot_open_staff_pages_and_sees_only_own_requests(self):
        customer_id = self.create_user("Customer")
        other_customer_id = self.create_user("Customer")
        client = self.client_as(customer_id)
        for path in ("/needs", "/stock", "/applications", "/users"):
            self.assertEqual(client.get(path).status_code, 403, path)

        with app.app_context():
            db = get_db()
            db.execute(
                """
                INSERT INTO customer_requests (customer_id, subject, message)
                VALUES (?, 'My private request', 'Please contact me')
                """,
                (customer_id,),
            )
            db.execute(
                """
                INSERT INTO customer_requests (customer_id, subject, message)
                VALUES (?, 'Other request', 'Not mine')
                """,
                (other_customer_id,),
            )
            db.commit()
        response = client.get("/my-requests")
        self.assertIn(b"My private request", response.data)
        self.assertNotIn(b"Other request", response.data)

    def test_customer_navigation_hides_staff_and_management_links(self):
        customer_id = self.create_user("Customer")
        response = self.client_as(customer_id).get("/account")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"Users and Roles", response.data)
        self.assertNotIn(b"Audit Log", response.data)
        self.assertIn(b"My Requests", response.data)

    def test_registration_always_creates_customer(self):
        response = app.test_client().post(
            "/register",
            data={
                "email": f"{uuid.uuid4().hex}@example.test",
                "password": "a-long-test-password",
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        with app.app_context():
            user = get_db().execute(
                "SELECT role FROM users ORDER BY id DESC LIMIT 1"
            ).fetchone()
        self.assertEqual(user["role"], "Customer")

    def test_staff_must_change_temporary_password_before_access(self):
        user_id = self.create_user("Staff")
        with app.app_context():
            get_db().execute(
                "UPDATE users SET must_change_password = 1 WHERE id = ?",
                (user_id,),
            )
            get_db().commit()
        client = self.client_as(user_id)

        response = client.get("/account")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/change-password"))
        self.assertEqual(client.get("/change-password").status_code, 200)

        response = client.post(
            "/change-password",
            data={
                "current_password": "test-password-123",
                "new_password": "a-new-long-password-456",
                "confirm_password": "a-new-long-password-456",
            },
        )
        self.assertEqual(response.status_code, 302)
        with app.app_context():
            row = get_db().execute(
                "SELECT password_hash, must_change_password FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
        self.assertEqual(row["must_change_password"], 0)
        self.assertTrue(check_password_hash(
            row["password_hash"], "a-new-long-password-456"
        ))

    def test_public_pages_and_health_endpoint_render(self):
        client = app.test_client()
        for path in ("/", "/menu", "/rooms", "/chat", "/jobs", "/login", "/register"):
            response = client.get(path)
            self.assertEqual(response.status_code, 200, path)
        self.assertEqual(client.get("/api/health").json["status"], "ok")

    def test_ceo_can_render_all_management_pages(self):
        ceo_id = self.create_user("CEO")
        client = self.client_as(ceo_id)
        paths = (
            "/dashboard",
            "/needs",
            "/purchases",
            "/stock",
            "/staff",
            "/my-requests",
            "/my-orders",
            "/customer-requests",
            "/vacancies",
            "/applications",
            "/guests",
            "/messages",
            "/finance",
            "/content/room",
            "/content/event",
            "/content/offer",
            "/users",
            "/audit",
            "/reports",
            "/notifications",
        )
        for path in paths:
            response = client.get(path, follow_redirects=True)
            self.assertEqual(response.status_code, 200, path)

    def test_only_store_keeper_can_change_stock(self):
        manager_id = self.create_user("Manager")
        keeper_id = self.create_user("Store Keeper")
        manager = self.client_as(manager_id)
        response = manager.post(
            "/stock",
            data={
                "action": "add",
                "name": "Manager stock attempt",
                "quantity": "3",
                "unit": "box",
                "threshold": "1",
            },
        )
        self.assertEqual(response.status_code, 403)

        keeper = self.client_as(keeper_id)
        response = keeper.post(
            "/stock",
            data={
                "action": "add",
                "name": "Store stock",
                "quantity": "3",
                "unit": "box",
                "threshold": "1",
            },
        )
        self.assertEqual(response.status_code, 302)
        with app.app_context():
            row = get_db().execute(
                "SELECT quantity FROM stock_items WHERE name = 'Store stock'"
            ).fetchone()
        self.assertEqual(row["quantity"], 3)

    def test_needs_purchase_stock_and_task_completion_workflow(self):
        staff_id = self.create_user("Staff")
        manager_id = self.create_user("Manager")
        treasurer_id = self.create_user("Treasurer")
        keeper_id = self.create_user("Store Keeper")

        self.client_as(staff_id).post(
            "/needs",
            data={
                "item": "Cleaning liquid",
                "quantity": "2",
                "unit": "bottles",
                "reason": "Daily cleaning",
                "urgency": "normal",
            },
        )
        with app.app_context():
            need = get_db().execute(
                "SELECT id FROM needs WHERE item = 'Cleaning liquid'"
            ).fetchone()
        self.client_as(manager_id).post(
            f"/needs/{need['id']}/decision",
            data={"decision": "approved", "note": "Approved"},
        )
        with app.app_context():
            purchase = get_db().execute(
                "SELECT id FROM purchases WHERE need_id = ?", (need["id"],)
            ).fetchone()

        self.client_as(treasurer_id).post(
            "/purchases",
            data={
                "action": "pay",
                "purchase_id": purchase["id"],
                "amount": "450",
                "reference": "TEST-REF",
            },
        )
        self.client_as(keeper_id).post(
            "/purchases",
            data={"action": "receive", "purchase_id": purchase["id"]},
        )
        with app.app_context():
            task = get_db().execute(
                "SELECT id FROM staff_tasks WHERE related_need_id = ?",
                (need["id"],),
            ).fetchone()
        self.client_as(staff_id).post(
            "/staff",
            data={"action": "complete_task", "task_id": task["id"]},
        )

        with app.app_context():
            db = get_db()
            self.assertEqual(
                db.execute(
                    "SELECT status FROM needs WHERE id = ?", (need["id"],)
                ).fetchone()["status"],
                "completed",
            )
            self.assertEqual(
                db.execute(
                    "SELECT quantity FROM stock_items WHERE name = 'Cleaning liquid'"
                ).fetchone()["quantity"],
                2,
            )
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM finance_entries WHERE category = 'Approved purchase'"
                ).fetchone()[0],
                1,
            )

    def test_deputy_can_approve_only_while_manager_is_away(self):
        staff_id = self.create_user("Staff")
        deputy_id = self.create_user("Deputy Manager")
        self.client_as(staff_id).post(
            "/needs",
            data={
                "item": "First aid kit",
                "quantity": "1",
                "unit": "kit",
                "reason": "Replace used kit",
                "urgency": "high",
            },
        )
        with app.app_context():
            db = get_db()
            need = db.execute(
                "SELECT id FROM needs WHERE item = 'First aid kit'"
            ).fetchone()
        deputy = self.client_as(deputy_id)
        response = deputy.post(
            f"/needs/{need['id']}/decision",
            data={"decision": "approved"},
        )
        self.assertEqual(response.status_code, 403)
        with app.app_context():
            get_db().execute(
                "UPDATE manager_settings SET value = '1' WHERE name = 'away'"
            )
            get_db().commit()
        response = deputy.post(
            f"/needs/{need['id']}/decision",
            data={"decision": "approved"},
        )
        self.assertEqual(response.status_code, 302)
        with app.app_context():
            self.assertEqual(
                get_db().execute(
                    "SELECT status FROM needs WHERE id = ?", (need["id"],)
                ).fetchone()["status"],
                "purchased",
            )

    def test_sample_order_uses_menu_price_as_unconfirmed_enquiry(self):
        customer_id = self.create_user("Customer")
        response = self.client_as(customer_id).post(
            "/my-orders",
            data={
                "quantity_Spaghetti Carbonara": "2",
                "quantity_Hot Coffee": "1",
            },
            follow_redirects=True,
        )
        self.assertIn(b"not confirmed", response.data)
        with app.app_context():
            order = get_db().execute(
                """
                SELECT total_amount, status FROM sample_order_requests
                WHERE customer_id = ?
                """,
                (customer_id,),
            ).fetchone()
        self.assertEqual(order["total_amount"], 7536.1)
        self.assertEqual(order["status"], "sample_unconfirmed")

    def test_invalid_cv_signature_is_rejected(self):
        visitor = app.test_client()
        manager_id = self.create_user("Manager")
        with app.app_context():
            db = get_db()
            cursor = db.execute(
                """
                INSERT INTO job_vacancies (title, description, created_by)
                VALUES ('Test vacancy', 'Test description', ?)
                """,
                (manager_id,),
            )
            vacancy_id = cursor.lastrowid
            db.commit()
        response = visitor.post(
            f"/jobs/{vacancy_id}/apply",
            data={
                "name": "Applicant",
                "phone": "+254700000000",
                "email": "applicant@example.test",
                "cv": (BytesIO(b"not a PDF"), "resume.pdf"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"does not match", response.data)
        with app.app_context():
            count = get_db().execute(
                "SELECT COUNT(*) FROM job_applications WHERE email = ?",
                ("applicant@example.test",),
            ).fetchone()[0]
        self.assertEqual(count, 0)

    def test_cv_larger_than_five_megabytes_is_rejected(self):
        manager_id = self.create_user("Manager")
        with app.app_context():
            db = get_db()
            cursor = db.execute(
                """
                INSERT INTO job_vacancies (title, description, created_by)
                VALUES ('Size test vacancy', 'Test description', ?)
                """,
                (manager_id,),
            )
            vacancy_id = cursor.lastrowid
            db.commit()
        response = app.test_client().post(
            f"/jobs/{vacancy_id}/apply",
            data={
                "name": "Large CV Applicant",
                "phone": "+254700000000",
                "email": "large-cv@example.test",
                "cv": (BytesIO(b"%PDF-" + b"x" * (5 * 1024 * 1024)), "resume.pdf"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"no larger than 5 MB", response.data)
        with app.app_context():
            count = get_db().execute(
                "SELECT COUNT(*) FROM job_applications WHERE email = ?",
                ("large-cv@example.test",),
            ).fetchone()[0]
        self.assertEqual(count, 0)

    def test_public_job_application_is_private_and_only_manager_can_decide(self):
        manager_id = self.create_user("Manager")
        secretary_id = self.create_user("Secretary")
        customer_id = self.create_user("Customer")
        manager = self.client_as(manager_id)
        manager.post(
            "/vacancies",
            data={
                "title": "Front desk assistant",
                "description": "Help guests during their visit.",
            },
        )
        with app.app_context():
            vacancy = get_db().execute(
                "SELECT id FROM job_vacancies WHERE title = ?",
                ("Front desk assistant",),
            ).fetchone()

        visitor = app.test_client()
        response = visitor.post(
            f"/jobs/{vacancy['id']}/apply",
            data={
                "name": "Private Applicant",
                "phone": "+254700000000",
                "email": "private-applicant@example.test",
                "cv": (BytesIO(b"%PDF-1.7\nCV contents"), "resume.pdf"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"application has been submitted", response.data)

        secretary = self.client_as(secretary_id)
        response = secretary.get("/applications")
        self.assertIn(b"Private Applicant", response.data)
        with app.app_context():
            application = get_db().execute(
                """
                SELECT id, cv_storage_name FROM job_applications
                WHERE email = 'private-applicant@example.test'
                """
            ).fetchone()
        private_file = Path(app.config["CV_STORAGE_PATH"]) / application["cv_storage_name"]
        self.assertTrue(private_file.is_file())
        cv_response = secretary.get(
            f"/private-cv/{application['id']}"
        )
        self.assertEqual(cv_response.status_code, 200)
        cv_response.close()
        self.assertEqual(
            self.client_as(customer_id).get(
                f"/private-cv/{application['id']}"
            ).status_code,
            403,
        )
        self.assertEqual(
            secretary.post(
                "/applications",
                data={"application_id": application["id"], "decision": "hired"},
            ).status_code,
            403,
        )
        self.assertEqual(
            manager.post(
                "/applications",
                data={"application_id": application["id"], "decision": "hired"},
            ).status_code,
            302,
        )
        with app.app_context():
            status = get_db().execute(
                "SELECT status FROM job_applications WHERE id = ?",
                (application["id"],),
            ).fetchone()["status"]
        self.assertEqual(status, "hired")

    def test_migration_preserves_existing_users_and_enquiries(self):
        with tempfile.TemporaryDirectory() as directory:
            database_path = Path(directory) / "existing.sqlite3"
            connection = sqlite3.connect(database_path)
            try:
                with connection:
                    connection.execute(
                        """
                        CREATE TABLE users (
                            id INTEGER PRIMARY KEY,
                            email TEXT NOT NULL,
                            password_hash TEXT NOT NULL
                        )
                        """
                    )
                    connection.execute(
                        """
                        CREATE TABLE booking_enquiries (
                            id INTEGER PRIMARY KEY,
                            name TEXT NOT NULL
                        )
                        """
                    )
                    connection.execute(
                        "INSERT INTO users VALUES (1, 'keep@example.test', 'hash')"
                    )
                    connection.execute(
                        "INSERT INTO booking_enquiries VALUES (1, 'Existing enquiry')"
                    )
            finally:
                connection.close()
            migrate_database(database_path)
            connection = sqlite3.connect(database_path)
            try:
                user = connection.execute(
                    "SELECT email, role FROM users WHERE id = 1"
                ).fetchone()
                enquiry = connection.execute(
                    "SELECT name FROM booking_enquiries WHERE id = 1"
                ).fetchone()
                versions = connection.execute(
                    "SELECT COUNT(*) FROM schema_migrations"
                ).fetchone()[0]
            finally:
                connection.close()
            self.assertEqual(user, ("keep@example.test", "Customer"))
            self.assertEqual(enquiry, ("Existing enquiry",))
            self.assertGreaterEqual(versions, 2)


if __name__ == "__main__":
    unittest.main()
