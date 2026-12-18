import json
import io
import re
import sqlite3
import uuid
import zipfile
from datetime import datetime
from pathlib import Path

from flask import (
    Blueprint,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash


ROLE_SLUGS = {
    "ceo": ("CEO", "dashboard.ceo"),
    "manager": ("Manager", "dashboard.manager"),
    "deputy-manager": ("Deputy Manager", "dashboard.deputy_manager"),
    "secretary": ("Secretary", "dashboard.secretary"),
    "treasurer": ("Treasurer", "dashboard.treasurer"),
    "store-keeper": ("Store Keeper", "dashboard.store_keeper"),
    "staff": ("Staff", "dashboard.staff"),
    "customer": ("Customer", "dashboard.customer"),
}

DASHBOARD_CONTENT = {
    "CEO": {
        "intro": "Review the whole business, financial activity, hiring, and management controls.",
        "focus": "Leadership overview",
        "actions": (
            "Users and Roles", "Reports", "Audit Log", "Finance",
            "Applications", "Customer Requests",
        ),
    },
    "Manager": {
        "intro": "Coordinate the team, respond to guests, and keep daily hotel operations moving.",
        "focus": "Operations to manage",
        "actions": (
            "Customer Requests", "Needs", "Purchasing",
            "Staff Tasks and Shifts", "Applications", "Vacancies",
            "Manage Rooms", "Manage Events", "Manage Offers",
        ),
    },
    "Deputy Manager": {
        "intro": "Support daily operations, staff coordination, and approvals when the Manager is away.",
        "focus": "Team and guest support",
        "actions": (
            "Staff Tasks and Shifts", "Needs", "Customer Requests",
            "Purchasing", "Manage Rooms",
        ),
    },
    "Secretary": {
        "intro": "Keep guest records, messages, documents, and hiring applications organized.",
        "focus": "Guest and office work",
        "actions": (
            "Applications", "Guests", "Messages", "Notifications",
            "Staff Tasks and Shifts",
        ),
    },
    "Treasurer": {
        "intro": "Review payments and keep income and expense records up to date.",
        "focus": "Finance and payments",
        "actions": ("Finance", "Purchasing", "Notifications"),
    },
    "Store Keeper": {
        "intro": "Track stock levels, record items received or used, and follow up on purchases.",
        "focus": "Stock and receiving",
        "actions": ("Stock", "Purchasing", "Needs", "Notifications"),
    },
    "Staff": {
        "intro": "Check your assigned tasks and shifts, and submit a need when you need supplies.",
        "focus": "Your shift and tasks",
        "actions": (
            "Staff Tasks and Shifts", "Needs", "Stock", "Notifications",
        ),
    },
}

MENU_ITEMS = {
    "Spaghetti Carbonara": 3248.70,
    "Chicken Parmesan": 3898.70,
    "Caesar Salad": 2598.70,
    "Vegan Burger": 2078.70,
    "Hot Coffee": 1038.70,
    "Cold Brew": 1038.70,
}


def create_operations_blueprint(services):
    operations = Blueprint("operations", __name__)
    require_permission = services["require_permission"]
    has_permission = services["has_permission"]
    get_db = services["get_db"]
    record_audit = services["record_audit"]
    create_notification = services["create_notification"]
    notify_role = services["notify_role"]
    deny_access = services["deny_access"]

    def page(title, description, page_key, records=(), columns=(), **context):
        return render_template(
            "operations_page.html",
            page_title=title,
            page_description=description,
            page_key=page_key,
            records=records,
            columns=columns,
            **context,
        )

    def clean_text(value, maximum=500):
        return " ".join((value or "").split())[:maximum]

    def parse_positive_number(value):
        try:
            number = float(value)
        except (TypeError, ValueError):
            return None
        if number <= 0 or number > 1_000_000_000:
            return None
        return number

    def parse_nonnegative_number(value):
        try:
            number = float(value)
        except (TypeError, ValueError):
            return None
        if number < 0 or number > 1_000_000_000:
            return None
        return number

    def email_is_valid(value):
        return (
            len(value) <= 254
            and re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value) is not None
        )

    def staff_recipients():
        return get_db().execute(
            "SELECT id, email FROM users WHERE role != 'Customer' ORDER BY email"
        ).fetchall()

    @operations.get("/jobs")
    def jobs():
        vacancies = get_db().execute(
            """
            SELECT id, title, description, created_at
            FROM job_vacancies WHERE active = 1 ORDER BY created_at DESC
            """
        ).fetchall()
        return render_template("jobs.html", vacancies=vacancies)

    @operations.post("/jobs/<int:vacancy_id>/apply")
    def apply_for_job(vacancy_id):
        db = get_db()
        vacancy = db.execute(
            "SELECT id FROM job_vacancies WHERE id = ? AND active = 1",
            (vacancy_id,),
        ).fetchone()
        name = clean_text(request.form.get("name"), 120)
        phone = clean_text(request.form.get("phone"), 40)
        email = clean_text(request.form.get("email"), 254).casefold()
        upload = request.files.get("cv")
        filename = secure_filename(upload.filename or "") if upload else ""
        extension = Path(filename).suffix.lower()
        allowed_extensions = {".pdf", ".doc", ".docx"}
        cv_limit = current_app.config["CV_MAX_BYTES"]

        if vacancy is None:
            flash("That vacancy is no longer available.")
        elif not name or not phone or not email_is_valid(email):
            flash("Enter your name, phone number and a valid email address.")
        elif upload is None or not filename or extension not in allowed_extensions:
            flash("Upload a PDF, DOC or DOCX CV.")
        else:
            data = upload.stream.read(cv_limit + 1)
            valid_signature = (
                (extension == ".pdf" and data.startswith(b"%PDF-"))
                or (
                    extension == ".doc"
                    and data.startswith(bytes.fromhex("D0CF11E0A1B11AE1"))
                )
            )
            if extension == ".docx" and data.startswith(b"PK\x03\x04"):
                try:
                    with zipfile.ZipFile(io.BytesIO(data)) as archive:
                        names = set(archive.namelist())
                    valid_signature = (
                        "[Content_Types].xml" in names
                        and "word/document.xml" in names
                    )
                except zipfile.BadZipFile:
                    valid_signature = False
            if len(data) > cv_limit:
                flash("CV files must be no larger than 5 MB.")
            elif not valid_signature:
                flash("The uploaded file does not match its PDF or Word extension.")
            else:
                storage_name = f"{uuid.uuid4().hex}{extension}"
                private_dir = Path(current_app.config["CV_STORAGE_PATH"])
                private_dir.mkdir(parents=True, exist_ok=True)
                (private_dir / storage_name).write_bytes(data)
                cursor = db.execute(
                    """
                    INSERT INTO job_applications (
                        vacancy_id, name, phone, email,
                        cv_storage_name, cv_original_name
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        vacancy_id,
                        name,
                        phone,
                        email,
                        storage_name,
                        filename[:255],
                    ),
                )
                db.commit()
                for role in ("Secretary", "Manager"):
                    notify_role(
                        role,
                        f"New application received for vacancy {vacancy_id}.",
                        "job_application",
                        cursor.lastrowid,
                    )
                record_audit(
                    "application_submitted",
                    entity_type="job_application",
                    entity_id=cursor.lastrowid,
                    details={"vacancy_id": vacancy_id},
                    actor_id=session.get("user_id"),
                )
                flash("Your application has been submitted.")
        return redirect(url_for("operations.jobs", _anchor=f"vacancy-{vacancy_id}"))

    @operations.get("/private-cv/<int:application_id>")
    @require_permission("documents.view")
    def private_cv(application_id):
        application = get_db().execute(
            """
            SELECT cv_storage_name, cv_original_name
            FROM job_applications WHERE id = ?
            """,
            (application_id,),
        ).fetchone()
        if application is None:
            return "Application not found.", 404
        private_dir = Path(current_app.config["CV_STORAGE_PATH"])
        path = private_dir / application["cv_storage_name"]
        if not path.is_file() or path.parent != private_dir:
            return "CV file is unavailable.", 404
        return send_file(
            path,
            as_attachment=True,
            download_name=application["cv_original_name"],
        )

    @operations.get("/dashboard")
    @require_permission("profile.own")
    def dashboard():
        user = g.current_user
        return redirect(
            url_for(
                "operations.role_dashboard",
                role_slug=next(
                    slug for slug, (role, _) in ROLE_SLUGS.items()
                    if role == user["role"]
                ),
            )
        )

    @operations.get("/dashboard/<role_slug>")
    def role_dashboard(role_slug):
        user = g.get("current_user")
        role_info = ROLE_SLUGS.get(role_slug)
        if role_info is None:
            return "Dashboard not found.", 404
        if user is None or not has_permission(user["role"], role_info[1]):
            return deny_access(role_info[1])

        db = get_db()
        statistics = {}
        if has_permission(user["role"], "needs.view"):
            statistics["Open needs"] = db.execute(
                "SELECT COUNT(*) FROM needs WHERE status = 'pending'"
            ).fetchone()[0]
        elif has_permission(user["role"], "needs.own"):
            statistics["My open needs"] = db.execute(
                "SELECT COUNT(*) FROM needs WHERE created_by = ? AND status = 'pending'",
                (user["id"],),
            ).fetchone()[0]
        if has_permission(user["role"], "stock.view"):
            statistics["Stock items"] = db.execute(
                "SELECT COUNT(*) FROM stock_items"
            ).fetchone()[0]
        if has_permission(user["role"], "customer.requests.manage"):
            statistics["Open customer requests"] = db.execute(
                "SELECT COUNT(*) FROM customer_requests WHERE status IN ('open', 'in_progress')"
            ).fetchone()[0]
        else:
            statistics["My requests"] = db.execute(
                "SELECT COUNT(*) FROM customer_requests WHERE customer_id = ?",
                (user["id"],),
            ).fetchone()[0]

        if has_permission(user["role"], "staff.tasks.own"):
            can_view_all_tasks = has_permission(user["role"], "staff.tasks.manage")
            task_label = "Open staff tasks" if can_view_all_tasks else "My open tasks"
            if can_view_all_tasks:
                task_count = db.execute(
                    """
                    SELECT COUNT(*) FROM staff_tasks
                    WHERE status IN ('open', 'in_progress')
                    """
                ).fetchone()[0]
            else:
                task_count = db.execute(
                    """
                    SELECT COUNT(*) FROM staff_tasks
                    WHERE status IN ('open', 'in_progress') AND assigned_to = ?
                    """,
                    (user["id"],),
                ).fetchone()[0]
            statistics[task_label] = task_count

        if has_permission(user["role"], "staff.schedules.own"):
            can_view_all_schedules = has_permission(
                user["role"], "staff.schedules.manage"
            )
            schedule_label = (
                "Upcoming staff shifts"
                if can_view_all_schedules else "My upcoming shifts"
            )
            if can_view_all_schedules:
                schedule_count = db.execute(
                    """
                    SELECT COUNT(*) FROM staff_schedules
                    WHERE shift_date >= date('now')
                    """
                ).fetchone()[0]
            else:
                schedule_count = db.execute(
                    """
                    SELECT COUNT(*) FROM staff_schedules
                    WHERE shift_date >= date('now') AND staff_id = ?
                    """,
                    (user["id"],),
                ).fetchone()[0]
            statistics[schedule_label] = schedule_count

        if has_permission(user["role"], "applications.view"):
            statistics["Applications to review"] = db.execute(
                "SELECT COUNT(*) FROM job_applications WHERE status = 'submitted'"
            ).fetchone()[0]

        if has_permission(user["role"], "purchases.pay"):
            statistics["Purchases awaiting payment"] = db.execute(
                "SELECT COUNT(*) FROM purchases WHERE status = 'approved'"
            ).fetchone()[0]

        if has_permission(user["role"], "purchases.receive"):
            statistics["Purchases awaiting receipt"] = db.execute(
                "SELECT COUNT(*) FROM purchases WHERE status IN ('approved', 'paid')"
            ).fetchone()[0]

        if has_permission(user["role"], "users.manage"):
            statistics["Team accounts"] = db.execute(
                "SELECT COUNT(*) FROM users WHERE role != 'Customer'"
            ).fetchone()[0]

        dashboard_content = DASHBOARD_CONTENT.get(user["role"])
        return render_template(
            "dashboard.html",
            dashboard_role=role_info[0],
            dashboard_intro=dashboard_content["intro"] if dashboard_content else "",
            dashboard_focus=dashboard_content["focus"] if dashboard_content else "",
            dashboard_action_labels=(
                dashboard_content["actions"] if dashboard_content else ()
            ),
            statistics=statistics,
            is_away=db.execute(
                "SELECT value FROM manager_settings WHERE name = 'away'"
            ).fetchone()["value"] == "1",
        )

    @operations.route("/staff", methods=["GET", "POST"])
    @require_permission("staff.tasks.own")
    def staff_page():
        db = get_db()
        user = g.current_user
        if request.method == "POST":
            action = request.form.get("action")
            if action == "complete_task":
                task_id = request.form.get("task_id", type=int)
                task = db.execute(
                    """
                    SELECT related_need_id FROM staff_tasks
                    WHERE id = ? AND assigned_to = ? AND status != 'completed'
                    """,
                    (task_id, user["id"]),
                ).fetchone()
                cursor = db.execute(
                    """
                    UPDATE staff_tasks SET status = 'completed',
                        completed_at = CURRENT_TIMESTAMP,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = ? AND assigned_to = ?
                        AND status != 'completed'
                    """,
                    (task_id, user["id"]),
                )
                db.commit()
                if cursor.rowcount:
                    if task and task["related_need_id"] is not None:
                        db.execute(
                            """
                            UPDATE needs SET status = 'completed',
                                updated_at = CURRENT_TIMESTAMP
                            WHERE id = ? AND status = 'received'
                            """,
                            (task["related_need_id"],),
                        )
                        db.commit()
                        record_audit(
                            "need_completed",
                            entity_type="need",
                            entity_id=task["related_need_id"],
                        )
                    record_audit(
                        "task_completed",
                        entity_type="staff_task",
                        entity_id=task_id,
                    )
                    flash("Task marked as finished.")
                else:
                    flash("That task could not be updated.")
            elif action == "create_task" and has_permission(
                user["role"], "staff.tasks.manage"
            ):
                title = clean_text(request.form.get("title"), 160)
                description = clean_text(request.form.get("description"), 1000)
                assigned_to = request.form.get("assigned_to", type=int)
                due_at = clean_text(request.form.get("due_at"), 10)
                if due_at:
                    try:
                        datetime.strptime(due_at, "%Y-%m-%d")
                    except ValueError:
                        due_at = None
                if not title or db.execute(
                    "SELECT 1 FROM users WHERE id = ? AND role != 'Customer'",
                    (assigned_to,),
                ).fetchone() is None:
                    flash("Select an employee and enter a task title.")
                elif request.form.get("due_at") and due_at is None:
                    flash("Enter a valid due date.")
                else:
                    cursor = db.execute(
                        """
                        INSERT INTO staff_tasks (
                            title, description, assigned_to, assigned_by, due_at
                        ) VALUES (?, ?, ?, ?, NULLIF(?, ''))
                        """,
                        (
                            title, description, assigned_to, user["id"],
                            due_at or "",
                        ),
                    )
                    db.commit()
                    create_notification(
                        assigned_to, f"New task assigned: {title}.",
                        "staff_task", cursor.lastrowid,
                    )
                    record_audit(
                        "task_assigned",
                        entity_type="staff_task",
                        entity_id=cursor.lastrowid,
                        details={"assigned_to": assigned_to},
                    )
                    flash("Task assigned.")
            elif action == "create_schedule" and has_permission(
                user["role"], "staff.schedules.manage"
            ):
                staff_id = request.form.get("staff_id", type=int)
                shift_date = clean_text(request.form.get("shift_date"), 10)
                start_time = clean_text(request.form.get("start_time"), 5)
                end_time = clean_text(request.form.get("end_time"), 5)
                notes = clean_text(request.form.get("notes"), 500)
                try:
                    datetime.strptime(shift_date, "%Y-%m-%d")
                    datetime.strptime(start_time, "%H:%M")
                    datetime.strptime(end_time, "%H:%M")
                    valid_times = start_time < end_time
                except ValueError:
                    valid_times = False
                if not valid_times or db.execute(
                    "SELECT 1 FROM users WHERE id = ? AND role != 'Customer'",
                    (staff_id,),
                ).fetchone() is None:
                    flash("Enter a valid shift date, times and employee.")
                else:
                    cursor = db.execute(
                        """
                        INSERT INTO staff_schedules (
                            staff_id, shift_date, start_time, end_time,
                            notes, created_by
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            staff_id, shift_date, start_time, end_time,
                            notes, user["id"],
                        ),
                    )
                    db.commit()
                    create_notification(
                        staff_id, f"Your shift is scheduled for {shift_date}.",
                        "staff_schedule", cursor.lastrowid,
                    )
                    record_audit(
                        "schedule_created",
                        entity_type="staff_schedule",
                        entity_id=cursor.lastrowid,
                        details={"staff_id": staff_id},
                    )
                    flash("Shift scheduled.")
            elif action == "toggle_manager_away" and has_permission(
                user["role"], "manager.away.manage"
            ):
                current = db.execute(
                    "SELECT value FROM manager_settings WHERE name = 'away'"
                ).fetchone()["value"]
                new_value = "0" if current == "1" else "1"
                db.execute(
                    "UPDATE manager_settings SET value = ? WHERE name = 'away'",
                    (new_value,),
                )
                db.commit()
                record_audit(
                    "manager_availability_changed",
                    entity_type="manager_settings",
                    details={"away": new_value == "1"},
                )
                flash("Manager availability updated.")
            else:
                return deny_access("staff.tasks.manage")
            return redirect(url_for("operations.staff_page"))

        tasks = db.execute(
            """
            SELECT t.*, assignee.email AS assignee_email
            FROM staff_tasks t
            JOIN users assignee ON assignee.id = t.assigned_to
            WHERE t.assigned_to = ? OR ?
            ORDER BY t.created_at DESC
            """,
            (user["id"], has_permission(user["role"], "staff.tasks.manage")),
        ).fetchall()
        schedules = db.execute(
            """
            SELECT s.*, u.email AS staff_email FROM staff_schedules s
            JOIN users u ON u.id = s.staff_id
            WHERE s.staff_id = ? OR ?
            ORDER BY s.shift_date DESC
            """,
            (user["id"], has_permission(user["role"], "staff.schedules.manage")),
        ).fetchall()
        employees = staff_recipients() if has_permission(
            user["role"], "staff.tasks.manage"
        ) or has_permission(user["role"], "staff.schedules.manage") else ()
        away = db.execute(
            "SELECT value FROM manager_settings WHERE name = 'away'"
        ).fetchone()["value"] == "1"
        return page(
            "Staff Tasks and Shifts",
            "Review your assigned work and shift information.",
            "staff",
            tasks,
            ("title", "description", "assignee_email", "status", "due_at"),
            schedules=schedules,
            employees=employees,
            can_manage_tasks=has_permission(user["role"], "staff.tasks.manage"),
            can_manage_schedules=has_permission(user["role"], "staff.schedules.manage"),
            can_set_away=has_permission(user["role"], "manager.away.manage"),
            manager_away=away,
        )

    @operations.route("/needs", methods=["GET", "POST"])
    @require_permission("needs.own")
    def needs_page():
        db = get_db()
        user = g.current_user
        if request.method == "POST":
            item = clean_text(request.form.get("item"), 120)
            quantity = parse_positive_number(request.form.get("quantity"))
            unit = clean_text(request.form.get("unit"), 30)
            reason = clean_text(request.form.get("reason"), 500)
            urgency = request.form.get("urgency", "normal")
            if (
                not item or quantity is None or not reason
                or urgency not in {"low", "normal", "high"}
            ):
                flash("Enter an item, valid quantity, reason and urgency.")
            else:
                cursor = db.execute(
                    """
                    INSERT INTO needs (
                        created_by, item, quantity, unit, reason, urgency
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (user["id"], item, quantity, unit, reason, urgency),
                )
                db.commit()
                notify_role(
                    "Manager",
                    f"Staff need submitted: {quantity:g} {unit} {item}.",
                    "need",
                    cursor.lastrowid,
                )
                record_audit(
                    "need_submitted",
                    entity_type="need",
                    entity_id=cursor.lastrowid,
                    details={"item": item, "quantity": quantity},
                )
                flash("Your need was sent to the Manager.")
            return redirect(url_for("operations.needs_page"))

        can_view_all = has_permission(user["role"], "needs.view")
        rows = db.execute(
            """
            SELECT n.*, u.email AS requester_email
            FROM needs n JOIN users u ON u.id = n.created_by
            WHERE n.created_by = ? OR ?
            ORDER BY n.created_at DESC
            """,
            (user["id"], can_view_all),
        ).fetchall()
        return page(
            "Needs",
            "Submit a staff need or review the needs you are permitted to see.",
            "needs",
            rows,
            ("item", "quantity", "unit", "reason", "urgency", "status", "requester_email"),
            can_approve=has_permission(user["role"], "needs.approve"),
        )

    @operations.post("/needs/<int:need_id>/decision")
    @require_permission("needs.approve")
    def decide_need(need_id):
        db = get_db()
        user = g.current_user
        if user["role"] == "Deputy Manager":
            away = db.execute(
                "SELECT value FROM manager_settings WHERE name = 'away'"
            ).fetchone()["value"]
            if away != "1":
                return deny_access("manager.away.required")

        decision = request.form.get("decision")
        note = clean_text(request.form.get("note"), 500)
        if decision not in {"approved", "rejected"}:
            flash("Choose approve or reject.")
        else:
            need = db.execute(
                "SELECT * FROM needs WHERE id = ? AND status = 'pending'",
                (need_id,),
            ).fetchone()
            if need is None:
                flash("That need is no longer awaiting a decision.")
            else:
                db.execute(
                    """
                    UPDATE needs SET status = ?, decision_by = ?,
                        decision_note = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                    """,
                    (decision, user["id"], note, need_id),
                )
                purchase_id = None
                if decision == "approved":
                    cursor = db.execute(
                        "INSERT INTO purchases (need_id, approved_by) VALUES (?, ?)",
                        (need_id, user["id"]),
                    )
                    purchase_id = cursor.lastrowid
                    db.execute(
                        "UPDATE needs SET status = 'purchased' WHERE id = ?",
                        (need_id,),
                    )
                db.commit()
                outcome = (
                    "approved and sent to the Treasurer for payment"
                    if decision == "approved" else "rejected"
                )
                create_notification(
                    need["created_by"],
                    f"Your need for {need['item']} was {outcome}.",
                    "need",
                    need_id,
                )
                if purchase_id:
                    notify_role(
                        "Treasurer",
                        f"Purchase approved for payment: {need['item']}.",
                        "purchase",
                        purchase_id,
                    )
                record_audit(
                    f"need_{decision}",
                    entity_type="need",
                    entity_id=need_id,
                    details={"note": note, "purchase_id": purchase_id},
                )
                flash(f"Need {decision}.")
        return redirect(url_for("operations.needs_page"))

    @operations.route("/purchases", methods=["GET", "POST"])
    @require_permission("purchases.view")
    def purchases_page():
        db = get_db()
        user = g.current_user
        if request.method == "POST":
            action = request.form.get("action")
            purchase_id = request.form.get("purchase_id", type=int)
            purchase = db.execute(
                """
                SELECT p.*, n.created_by, n.item, n.quantity, n.unit, n.id AS need_id
                FROM purchases p JOIN needs n ON n.id = p.need_id
                WHERE p.id = ?
                """,
                (purchase_id,),
            ).fetchone()
            if purchase is None:
                flash("Purchase not found.")
            elif action == "pay" and has_permission(user["role"], "purchases.pay"):
                amount = parse_positive_number(request.form.get("amount"))
                reference = clean_text(request.form.get("reference"), 120)
                if amount is None:
                    flash("Enter a valid payment amount.")
                elif purchase["status"] != "approved":
                    flash("Only approved, unpaid purchases can be marked paid.")
                else:
                    db.execute(
                        """
                        UPDATE purchases SET status = 'paid', paid_by = ?,
                            paid_amount = ?, payment_reference = ?,
                            paid_at = CURRENT_TIMESTAMP WHERE id = ?
                        """,
                        (user["id"], amount, reference, purchase_id),
                    )
                    db.execute(
                        """
                        INSERT INTO finance_entries (
                            entry_type, description, amount, category, recorded_by
                        ) VALUES ('expense', ?, ?, 'Approved purchase', ?)
                        """,
                        (
                            f"Purchase payment: {purchase['item']}",
                            amount,
                            user["id"],
                        ),
                    )
                    db.commit()
                    create_notification(
                        purchase["created_by"],
                        f"Payment recorded for the need: {purchase['item']}.",
                        "purchase",
                        purchase_id,
                    )
                    notify_role(
                        "Store Keeper",
                        f"Approved purchase ready for receipt: {purchase['item']}.",
                        "purchase",
                        purchase_id,
                    )
                    record_audit(
                        "purchase_paid",
                        entity_type="purchase",
                        entity_id=purchase_id,
                        details={"amount": amount, "reference": reference},
                    )
                    flash("Payment recorded.")
            elif action == "receive" and has_permission(
                user["role"], "purchases.receive"
            ):
                if purchase["status"] != "paid":
                    flash("A purchase must be marked paid before receipt.")
                else:
                    item = db.execute(
                        "SELECT id FROM stock_items WHERE name = ?",
                        (purchase["item"],),
                    ).fetchone()
                    if item is None:
                        cursor = db.execute(
                            """
                            INSERT INTO stock_items (
                                name, quantity, unit, updated_by
                            ) VALUES (?, 0, ?, ?)
                            """,
                            (purchase["item"], purchase["unit"], user["id"]),
                        )
                        item_id = cursor.lastrowid
                    else:
                        item_id = item["id"]
                    db.execute(
                        """
                        UPDATE stock_items SET quantity = quantity + ?,
                            updated_by = ?, updated_at = CURRENT_TIMESTAMP
                        WHERE id = ?
                        """,
                        (purchase["quantity"], user["id"], item_id),
                    )
                    db.execute(
                        """
                        INSERT INTO stock_movements (
                            item_id, movement_type, quantity,
                            related_purchase_id, recorded_by, note
                        ) VALUES (?, 'received', ?, ?, ?, ?)
                        """,
                        (
                            item_id, purchase["quantity"], purchase_id,
                            user["id"], "Received against approved purchase",
                        ),
                    )
                    db.execute(
                        """
                        UPDATE purchases SET status = 'received',
                            received_by = ?, received_at = CURRENT_TIMESTAMP
                        WHERE id = ?
                        """,
                        (user["id"], purchase_id),
                    )
                    db.execute(
                        "UPDATE needs SET status = 'received', updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                        (purchase["need_id"],),
                    )
                    task_cursor = db.execute(
                        """
                        INSERT INTO staff_tasks (
                            title, description, assigned_to, assigned_by,
                            related_need_id
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            f"Complete need: {purchase['item']}",
                            "Confirm the received need is ready and mark this task finished.",
                            purchase["created_by"],
                            user["id"],
                            purchase["need_id"],
                        ),
                    )
                    db.commit()
                    create_notification(
                        purchase["created_by"],
                        f"Your need for {purchase['item']} has arrived; a task was assigned.",
                        "staff_task",
                        task_cursor.lastrowid,
                    )
                    record_audit(
                        "purchase_received",
                        entity_type="purchase",
                        entity_id=purchase_id,
                        details={"stock_item_id": item_id},
                    )
                    flash("Receipt recorded and stock updated.")
            else:
                return deny_access("purchases.manage")
            return redirect(url_for("operations.purchases_page"))

        rows = db.execute(
            """
            SELECT p.*, n.item, n.quantity, n.unit, n.reason,
                n.created_by, u.email AS requester_email
            FROM purchases p
            JOIN needs n ON n.id = p.need_id
            JOIN users u ON u.id = n.created_by
            ORDER BY p.approved_at DESC
            """
        ).fetchall()
        return page(
            "Purchasing",
            "Track approved purchases, payments and received items.",
            "purchases",
            rows,
            ("item", "quantity", "unit", "reason", "status", "paid_amount", "requester_email"),
            can_pay=has_permission(user["role"], "purchases.pay"),
            can_receive=has_permission(user["role"], "purchases.receive"),
        )

    @operations.route("/stock", methods=["GET", "POST"])
    @require_permission("stock.view")
    def stock_page():
        db = get_db()
        user = g.current_user
        can_manage = has_permission(user["role"], "stock.manage")
        if request.method == "POST":
            if not can_manage:
                return deny_access("stock.manage")
            action = request.form.get("action")
            if action == "add":
                name = clean_text(request.form.get("name"), 120)
                quantity = parse_nonnegative_number(request.form.get("quantity"))
                threshold = parse_nonnegative_number(request.form.get("threshold"))
                unit = clean_text(request.form.get("unit"), 30)
                if not name or quantity is None or threshold is None:
                    flash("Enter a stock name and valid quantity and threshold.")
                else:
                    try:
                        cursor = db.execute(
                            """
                            INSERT INTO stock_items (
                                name, quantity, unit, low_stock_threshold, updated_by
                            ) VALUES (?, ?, ?, ?, ?)
                            """,
                            (name, quantity, unit, threshold, user["id"]),
                        )
                        item_id = cursor.lastrowid
                        if quantity > 0:
                            db.execute(
                                """
                                INSERT INTO stock_movements (
                                    item_id, movement_type, quantity, recorded_by, note
                                ) VALUES (?, 'adjustment', ?, ?, 'Initial stock')
                                """,
                                (item_id, quantity, user["id"]),
                            )
                        db.commit()
                        if quantity <= threshold:
                            notify_role(
                                "Manager", f"Low stock alert: {name}.",
                                "stock_item", item_id,
                            )
                        record_audit(
                            "stock_item_created",
                            entity_type="stock_item",
                            entity_id=item_id,
                            details={"name": name, "quantity": quantity},
                        )
                        flash("Stock item added.")
                    except sqlite3.IntegrityError:
                        db.rollback()
                        flash("A stock item with that name already exists.")
            elif action == "edit":
                item_id = request.form.get("item_id", type=int)
                name = clean_text(request.form.get("name"), 120)
                unit = clean_text(request.form.get("unit"), 30)
                threshold = parse_nonnegative_number(request.form.get("threshold"))
                if not name or threshold is None:
                    flash("Enter a stock name and valid low-stock threshold.")
                else:
                    try:
                        cursor = db.execute(
                            """
                            UPDATE stock_items SET name = ?, unit = ?,
                                low_stock_threshold = ?, updated_by = ?,
                                updated_at = CURRENT_TIMESTAMP
                            WHERE id = ?
                            """,
                            (name, unit, threshold, user["id"], item_id),
                        )
                        db.commit()
                        if cursor.rowcount:
                            updated_item = db.execute(
                                """
                                SELECT name, quantity, low_stock_threshold
                                FROM stock_items WHERE id = ?
                                """,
                                (item_id,),
                            ).fetchone()
                            if updated_item["quantity"] <= updated_item["low_stock_threshold"]:
                                notify_role(
                                    "Manager",
                                    f"Low stock alert: {updated_item['name']}.",
                                    "stock_item",
                                    item_id,
                                )
                            record_audit(
                                "stock_item_updated",
                                entity_type="stock_item",
                                entity_id=item_id,
                                details={
                                    "name": name,
                                    "low_stock_threshold": threshold,
                                },
                            )
                            flash("Stock item updated.")
                        else:
                            flash("Stock item not found.")
                    except sqlite3.IntegrityError:
                        db.rollback()
                        flash("A stock item with that name already exists.")
            elif action == "movement":
                item_id = request.form.get("item_id", type=int)
                movement = request.form.get("movement_type")
                quantity = parse_positive_number(request.form.get("quantity"))
                note = clean_text(request.form.get("note"), 500)
                item = db.execute(
                    "SELECT * FROM stock_items WHERE id = ?", (item_id,)
                ).fetchone()
                if item is None or movement not in {"received", "used"} or quantity is None:
                    flash("Choose an item and enter a valid stock movement.")
                elif movement == "used" and quantity > item["quantity"]:
                    flash("Used quantity cannot exceed the available stock.")
                else:
                    delta = quantity if movement == "received" else -quantity
                    db.execute(
                        """
                        UPDATE stock_items SET quantity = quantity + ?,
                            updated_by = ?, updated_at = CURRENT_TIMESTAMP
                        WHERE id = ?
                        """,
                        (delta, user["id"], item_id),
                    )
                    cursor = db.execute(
                        """
                        INSERT INTO stock_movements (
                            item_id, movement_type, quantity, recorded_by, note
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (item_id, movement, quantity, user["id"], note),
                    )
                    db.commit()
                    updated = db.execute(
                        "SELECT quantity, low_stock_threshold FROM stock_items WHERE id = ?",
                        (item_id,),
                    ).fetchone()
                    if updated["quantity"] <= updated["low_stock_threshold"]:
                        notify_role(
                            "Manager", f"Low stock alert: {item['name']}.",
                            "stock_item", item_id,
                        )
                    record_audit(
                        "stock_movement_recorded",
                        entity_type="stock_movement",
                        entity_id=cursor.lastrowid,
                        details={
                            "item_id": item_id, "type": movement,
                            "quantity": quantity,
                        },
                    )
                    flash("Stock movement recorded.")
            else:
                return deny_access("stock.manage")
            return redirect(url_for("operations.stock_page"))

        rows = db.execute(
            "SELECT * FROM stock_items ORDER BY name"
        ).fetchall()
        low_stock = [row for row in rows if row["quantity"] <= row["low_stock_threshold"]]
        movements = db.execute(
            """
            SELECT m.*, s.name AS item_name, u.email AS recorded_by_email
            FROM stock_movements m JOIN stock_items s ON s.id = m.item_id
            JOIN users u ON u.id = m.recorded_by
            ORDER BY m.created_at DESC LIMIT 50
            """
        ).fetchall()
        return page(
            "Stock",
            "View current stock and low-stock alerts. Only the Store Keeper can make changes.",
            "stock",
            rows,
            ("name", "quantity", "unit", "low_stock_threshold", "updated_at"),
            can_manage=can_manage,
            low_stock=low_stock,
            movements=movements,
        )

    @operations.route("/my-requests", methods=["GET", "POST"])
    @require_permission("customer.requests.own")
    def my_requests():
        db = get_db()
        user = g.current_user
        if request.method == "POST":
            subject = clean_text(request.form.get("subject"), 160)
            message = clean_text(request.form.get("message"), 2000)
            if not subject or not message:
                flash("Enter a subject and request message.")
            else:
                cursor = db.execute(
                    """
                    INSERT INTO customer_requests (customer_id, subject, message)
                    VALUES (?, ?, ?)
                    """,
                    (user["id"], subject, message),
                )
                db.commit()
                for role in ("Manager", "Deputy Manager"):
                    notify_role(
                        role, f"New customer request: {subject}.",
                        "customer_request", cursor.lastrowid,
                    )
                record_audit(
                    "customer_request_submitted",
                    entity_type="customer_request",
                    entity_id=cursor.lastrowid,
                )
                flash("Your request has been submitted.")
            return redirect(url_for("operations.my_requests"))

        rows = db.execute(
            """
            SELECT * FROM customer_requests WHERE customer_id = ?
            ORDER BY created_at DESC
            """,
            (user["id"],),
        ).fetchall()
        return page(
            "My Requests",
            "Submit and follow up on your own requests.",
            "my_requests",
            rows,
            ("subject", "message", "status", "response", "created_at"),
        )

    @operations.route("/customer-requests", methods=["GET", "POST"])
    @require_permission("customer.requests.manage")
    def customer_requests():
        db = get_db()
        if request.method == "POST":
            request_id = request.form.get("request_id", type=int)
            status = request.form.get("status")
            response = clean_text(request.form.get("response"), 2000)
            if status not in {"open", "in_progress", "resolved", "closed"}:
                flash("Choose a valid request status.")
            else:
                row = db.execute(
                    "SELECT customer_id FROM customer_requests WHERE id = ?",
                    (request_id,),
                ).fetchone()
                if row is None:
                    flash("Request not found.")
                else:
                    db.execute(
                        """
                        UPDATE customer_requests SET status = ?, response = ?,
                            assigned_to = ?, updated_at = CURRENT_TIMESTAMP
                        WHERE id = ?
                        """,
                        (status, response, g.current_user["id"], request_id),
                    )
                    db.commit()
                    create_notification(
                        row["customer_id"],
                        f"Your request has been updated: {status}.",
                        "customer_request",
                        request_id,
                    )
                    record_audit(
                        "customer_request_updated",
                        entity_type="customer_request",
                        entity_id=request_id,
                        details={"status": status},
                    )
                    flash("Customer request updated.")
            return redirect(url_for("operations.customer_requests"))
        rows = db.execute(
            """
            SELECT c.*, u.email AS customer_email
            FROM customer_requests c JOIN users u ON u.id = c.customer_id
            ORDER BY c.created_at DESC
            """
        ).fetchall()
        return page(
            "Customer Requests",
            "Review customer requests and record a response.",
            "customer_requests",
            rows,
            ("customer_email", "subject", "message", "status", "response", "created_at"),
        )

    @operations.route("/my-orders", methods=["GET", "POST"])
    @require_permission("customer.orders.own")
    def my_orders():
        db = get_db()
        if request.method == "POST":
            selected = []
            total = 0
            for name, price in MENU_ITEMS.items():
                quantity_text = request.form.get(f"quantity_{name}", "0")
                try:
                    quantity = int(quantity_text)
                except (TypeError, ValueError):
                    quantity = -1
                if quantity < 0 or quantity > 20:
                    flash("Each sample menu quantity must be between 0 and 20.")
                    return redirect(url_for("operations.my_orders"))
                if quantity:
                    selected.append(
                        {"name": name, "quantity": quantity, "unit_price": price}
                    )
                    total += quantity * price
            note = clean_text(request.form.get("note"), 500)
            if not selected:
                flash("Choose at least one menu item for your sample enquiry.")
            else:
                cursor = db.execute(
                    """
                    INSERT INTO sample_order_requests (
                        customer_id, items_json, total_amount, note
                    ) VALUES (?, ?, ?, ?)
                    """,
                    (
                        g.current_user["id"],
                        json.dumps(selected, separators=(",", ":")),
                        round(total, 2),
                        note,
                    ),
                )
                db.commit()
                record_audit(
                    "sample_order_enquiry_submitted",
                    entity_type="sample_order_request",
                    entity_id=cursor.lastrowid,
                    details={"item_count": len(selected), "total": total},
                )
                flash(
                    "Sample order enquiry submitted. It is not confirmed; no payment or delivery has been arranged."
                )
            return redirect(url_for("operations.my_orders"))
        rows = db.execute(
            """
            SELECT * FROM sample_order_requests WHERE customer_id = ?
            ORDER BY created_at DESC
            """,
            (g.current_user["id"],),
        ).fetchall()
        orders = []
        for row in rows:
            order = dict(row)
            items = json.loads(order["items_json"])
            order["items"] = ", ".join(
                f"{item['quantity']} × {item['name']}" for item in items
            )
            orders.append(order)
        return page(
            "My Sample Orders",
            "Send a sample menu enquiry. This is not a confirmed order; no payment or delivery is arranged.",
            "my_orders",
            orders,
            ("items", "total_amount", "note", "status", "created_at"),
            menu_items=MENU_ITEMS,
        )

    @operations.route("/vacancies", methods=["GET", "POST"])
    @require_permission("vacancies.manage")
    def vacancies_manage():
        db = get_db()
        if request.method == "POST":
            action = request.form.get("action")
            if action == "toggle":
                vacancy_id = request.form.get("vacancy_id", type=int)
                cursor = db.execute(
                    """
                    UPDATE job_vacancies SET active = 1 - active,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                    """,
                    (vacancy_id,),
                )
                db.commit()
                if cursor.rowcount:
                    record_audit(
                        "vacancy_status_changed",
                        entity_type="job_vacancy",
                        entity_id=vacancy_id,
                    )
                    flash("Vacancy status updated.")
                else:
                    flash("Vacancy not found.")
                return redirect(url_for("operations.vacancies_manage"))
            if action == "edit":
                vacancy_id = request.form.get("vacancy_id", type=int)
                title = clean_text(request.form.get("title"), 160)
                description = clean_text(request.form.get("description"), 3000)
                if not title or not description:
                    flash("Enter a vacancy title and description.")
                else:
                    cursor = db.execute(
                        """
                        UPDATE job_vacancies SET title = ?, description = ?,
                            updated_at = CURRENT_TIMESTAMP WHERE id = ?
                        """,
                        (title, description, vacancy_id),
                    )
                    db.commit()
                    if cursor.rowcount:
                        record_audit(
                            "vacancy_updated",
                            entity_type="job_vacancy",
                            entity_id=vacancy_id,
                        )
                        flash("Vacancy updated.")
                    else:
                        flash("Vacancy not found.")
                return redirect(url_for("operations.vacancies_manage"))
            title = clean_text(request.form.get("title"), 160)
            description = clean_text(request.form.get("description"), 3000)
            if not title or not description:
                flash("Enter a vacancy title and description.")
            else:
                cursor = db.execute(
                    """
                    INSERT INTO job_vacancies (title, description, created_by)
                    VALUES (?, ?, ?)
                    """,
                    (title, description, g.current_user["id"]),
                )
                db.commit()
                record_audit(
                    "vacancy_posted",
                    entity_type="job_vacancy",
                    entity_id=cursor.lastrowid,
                )
                flash("Vacancy posted on the public Jobs page.")
            return redirect(url_for("operations.vacancies_manage"))
        rows = db.execute(
            "SELECT * FROM job_vacancies ORDER BY created_at DESC"
        ).fetchall()
        return page(
            "Vacancies",
            "Post vacancies for customers and visitors to view and apply for.",
            "vacancies",
            rows,
            ("title", "description", "active", "created_at"),
        )

    @operations.route("/applications", methods=["GET", "POST"])
    @require_permission("applications.view")
    def applications_page():
        db = get_db()
        if request.method == "POST":
            if not has_permission(g.current_user["role"], "applications.decide"):
                return deny_access("applications.decide")
            application_id = request.form.get("application_id", type=int)
            decision = request.form.get("decision")
            if decision not in {"hired", "rejected"}:
                flash("Choose hired or rejected.")
            else:
                cursor = db.execute(
                    """
                    UPDATE job_applications SET status = ?, reviewed_by = ?,
                        reviewed_at = CURRENT_TIMESTAMP
                    WHERE id = ? AND status = 'submitted'
                    """,
                    (decision, g.current_user["id"], application_id),
                )
                db.commit()
                if cursor.rowcount:
                    record_audit(
                        f"application_{decision}",
                        entity_type="job_application",
                        entity_id=application_id,
                    )
                    flash(f"Application marked {decision}.")
                else:
                    flash("Application not found or already reviewed.")
            return redirect(url_for("operations.applications_page"))
        rows = db.execute(
            """
            SELECT a.*, v.title AS vacancy_title
            FROM job_applications a
            JOIN job_vacancies v ON v.id = a.vacancy_id
            ORDER BY a.created_at DESC
            """
        ).fetchall()
        can_download = has_permission(
            g.current_user["role"], "documents.view"
        )
        return page(
            "Applications",
            "Review applications. Only the Manager or CEO may make hiring decisions.",
            "applications",
            rows,
            ("name", "phone", "email", "vacancy_title", "status", "created_at"),
            can_decide=has_permission(g.current_user["role"], "applications.decide"),
            can_download=can_download,
        )

    @operations.get("/guests")
    @require_permission("guests.view")
    def guests_page():
        rows = get_db().execute(
            """
            SELECT u.id, u.email, u.role, u.created_at,
                COUNT(c.id) AS request_count
            FROM users u LEFT JOIN customer_requests c ON c.customer_id = u.id
            WHERE u.role = 'Customer'
            GROUP BY u.id ORDER BY u.created_at DESC
            """
        ).fetchall()
        return page(
            "Guest Records",
            "Customer records and request counts.",
            "guests",
            rows,
            ("email", "role", "created_at", "request_count"),
        )

    @operations.get("/messages")
    @require_permission("messages.view")
    def messages_page():
        rows = get_db().execute(
            """
            SELECT c.*, u.email AS customer_email
            FROM customer_requests c JOIN users u ON u.id = c.customer_id
            ORDER BY c.created_at DESC
            """
        ).fetchall()
        return page(
            "Messages",
            "Customer messages and requests.",
            "messages",
            rows,
            ("customer_email", "subject", "message", "status", "created_at"),
        )

    @operations.route("/finance", methods=["GET", "POST"])
    @require_permission("finance.view")
    def finance_page():
        db = get_db()
        if request.method == "POST":
            if not has_permission(g.current_user["role"], "finance.manage"):
                return deny_access("finance.manage")
            entry_type = request.form.get("entry_type")
            description = clean_text(request.form.get("description"), 300)
            category = clean_text(request.form.get("category"), 100)
            amount = parse_positive_number(request.form.get("amount"))
            if entry_type not in {"income", "expense"} or not description or amount is None:
                flash("Enter a valid income or expense, description and amount.")
            else:
                cursor = db.execute(
                    """
                    INSERT INTO finance_entries (
                        entry_type, description, amount, category, recorded_by
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (entry_type, description, amount, category, g.current_user["id"]),
                )
                db.commit()
                record_audit(
                    "finance_entry_created",
                    entity_type="finance_entry",
                    entity_id=cursor.lastrowid,
                    details={"type": entry_type, "amount": amount},
                )
                flash("Financial entry recorded.")
            return redirect(url_for("operations.finance_page"))
        rows = db.execute(
            """
            SELECT f.*, u.email AS recorded_by_email
            FROM finance_entries f JOIN users u ON u.id = f.recorded_by
            ORDER BY f.created_at DESC
            """
        ).fetchall()
        totals = db.execute(
            """
            SELECT entry_type, COALESCE(SUM(amount), 0) AS total
            FROM finance_entries GROUP BY entry_type
            """
        ).fetchall()
        return page(
            "Finance",
            "Financial records and reports.",
            "finance",
            rows,
            ("entry_type", "description", "amount", "category", "recorded_by_email", "created_at"),
            can_manage=has_permission(g.current_user["role"], "finance.manage"),
            finance_totals=totals,
        )

    @operations.route("/content/<content_type>", methods=["GET", "POST"])
    def content_manage(content_type):
        permissions = {
            "room": "rooms.manage",
            "event": "events.manage",
            "offer": "offers.manage",
        }
        permission = permissions.get(content_type)
        if permission is None:
            return "Content type not found.", 404
        user = g.get("current_user")
        if user is None or not has_permission(user["role"], permission):
            return deny_access(permission)
        db = get_db()
        if request.method == "POST":
            if request.form.get("action") == "toggle":
                content_id = request.form.get("content_id", type=int)
                cursor = db.execute(
                    """
                    UPDATE managed_content SET active = 1 - active,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = ? AND content_type = ?
                    """,
                    (content_id, content_type),
                )
                db.commit()
                if cursor.rowcount:
                    record_audit(
                        f"{content_type}_content_status_changed",
                        entity_type="managed_content",
                        entity_id=content_id,
                    )
                    flash("Content status updated.")
                else:
                    flash("Content not found.")
                return redirect(url_for(
                    "operations.content_manage",
                    content_type=content_type,
                ))
            if request.form.get("action") == "edit":
                content_id = request.form.get("content_id", type=int)
                title = clean_text(request.form.get("title"), 160)
                description = clean_text(request.form.get("description"), 2000)
                if not title or not description:
                    flash("Enter a title and description.")
                else:
                    cursor = db.execute(
                        """
                        UPDATE managed_content SET title = ?, description = ?,
                            updated_at = CURRENT_TIMESTAMP
                        WHERE id = ? AND content_type = ?
                        """,
                        (title, description, content_id, content_type),
                    )
                    db.commit()
                    if cursor.rowcount:
                        record_audit(
                            f"{content_type}_content_updated",
                            entity_type="managed_content",
                            entity_id=content_id,
                        )
                        flash(f"{content_type.title()} information updated.")
                    else:
                        flash("Content not found.")
                return redirect(url_for(
                    "operations.content_manage",
                    content_type=content_type,
                ))
            title = clean_text(request.form.get("title"), 160)
            description = clean_text(request.form.get("description"), 2000)
            if not title or not description:
                flash("Enter a title and description.")
            else:
                cursor = db.execute(
                    """
                    INSERT INTO managed_content (
                        content_type, title, description, created_by
                    ) VALUES (?, ?, ?, ?)
                    """,
                    (content_type, title, description, user["id"]),
                )
                db.commit()
                record_audit(
                    f"{content_type}_content_created",
                    entity_type="managed_content",
                    entity_id=cursor.lastrowid,
                )
                flash(f"{content_type.title()} information saved.")
            return redirect(url_for("operations.content_manage", content_type=content_type))
        rows = db.execute(
            """
            SELECT * FROM managed_content
            WHERE content_type = ? ORDER BY created_at DESC
            """,
            (content_type,),
        ).fetchall()
        return page(
            f"Manage {content_type.title()}s",
            f"Manage {content_type} information.",
            "content",
            rows,
            ("title", "description", "active", "created_at"),
            content_type=content_type,
        )

    @operations.route("/users", methods=["GET", "POST"])
    @require_permission("users.manage")
    def users_page():
        db = get_db()
        user = g.current_user
        role_choices = (
            "Manager", "Deputy Manager", "Secretary", "Treasurer",
            "Store Keeper", "Staff", "Customer",
        )
        if request.method == "POST":
            action = request.form.get("action")
            if action == "create":
                email = clean_text(request.form.get("email"), 254).casefold()
                password = request.form.get("password", "")
                role = request.form.get("role")
                if not email_is_valid(email) or not 12 <= len(password) <= 128:
                    flash("Enter a valid email and a password of at least 12 characters.")
                elif role not in role_choices:
                    flash("Choose a valid role.")
                else:
                    try:
                        cursor = db.execute(
                            """
                            INSERT INTO users (
                                email, password_hash, role,
                                must_change_password, created_at
                            ) VALUES (?, ?, ?, 1, CURRENT_TIMESTAMP)
                            """,
                            (email, generate_password_hash(password), role),
                        )
                        db.commit()
                        record_audit(
                            "user_created",
                            entity_type="user",
                            entity_id=cursor.lastrowid,
                            details={"role": role},
                        )
                        flash("Account created. The user must change the password at first login.")
                    except sqlite3.IntegrityError:
                        db.rollback()
                        flash("An account with that email already exists.")
            elif action == "change_role":
                target_id = request.form.get("user_id", type=int)
                role = request.form.get("role")
                target = db.execute(
                    "SELECT id, role FROM users WHERE id = ?", (target_id,)
                ).fetchone()
                if target is None or role not in role_choices:
                    flash("User or role is invalid.")
                elif target["role"] == "CEO" or target["id"] == user["id"]:
                    flash("The CEO account cannot be changed here.")
                else:
                    db.execute(
                        "UPDATE users SET role = ? WHERE id = ?",
                        (role, target_id),
                    )
                    db.commit()
                    create_notification(
                        target_id, f"Your account role was changed to {role}.",
                        "user", target_id,
                    )
                    record_audit(
                        "role_changed",
                        entity_type="user",
                        entity_id=target_id,
                        details={"from": target["role"], "to": role},
                    )
                    flash("User role updated.")
            else:
                return deny_access("users.manage")
            return redirect(url_for("operations.users_page"))
        rows = db.execute(
            "SELECT id, email, role, created_at, must_change_password FROM users ORDER BY email"
        ).fetchall()
        return page(
            "Users and Roles",
            "Create staff accounts and manage roles. CEO accounts cannot be demoted or modified here.",
            "users",
            rows,
            ("email", "role", "created_at", "must_change_password"),
            role_choices=role_choices,
        )

    @operations.get("/audit")
    @require_permission("audit.view")
    def audit_page():
        rows = get_db().execute(
            """
            SELECT a.*, u.email AS actor_email
            FROM audit_events a LEFT JOIN users u ON u.id = a.actor_id
            ORDER BY a.created_at DESC LIMIT 500
            """
        ).fetchall()
        return page(
            "Audit Log",
            "Recent security and workflow changes. This page is CEO-only.",
            "audit",
            rows,
            ("actor_email", "action", "entity_type", "entity_id", "details", "created_at"),
        )

    @operations.get("/reports")
    @require_permission("reports.view")
    def reports_page():
        db = get_db()
        totals = db.execute(
            """
            SELECT entry_type, COALESCE(SUM(amount), 0) AS total
            FROM finance_entries GROUP BY entry_type
            """
        ).fetchall()
        rows = db.execute(
            """
            SELECT action, COUNT(*) AS count
            FROM audit_events GROUP BY action ORDER BY count DESC
            """
        ).fetchall()
        return page(
            "Reports",
            "CEO-only operational and financial summaries.",
            "reports",
            rows,
            ("action", "count"),
            finance_totals=totals,
        )

    @operations.route("/notifications", methods=["GET", "POST"])
    @require_permission("notifications.own")
    def notifications_page():
        if request.method == "POST":
            notification_id = request.form.get("notification_id", type=int)
            cursor = get_db().execute(
                """
                UPDATE notifications SET read_at = CURRENT_TIMESTAMP
                WHERE id = ? AND recipient_id = ? AND read_at IS NULL
                """,
                (notification_id, g.current_user["id"]),
            )
            get_db().commit()
            if cursor.rowcount:
                record_audit(
                    "notification_read",
                    entity_type="notification",
                    entity_id=notification_id,
                )
            return redirect(url_for("operations.notifications_page"))
        rows = get_db().execute(
            """
            SELECT * FROM notifications WHERE recipient_id = ?
            ORDER BY created_at DESC LIMIT 200
            """,
            (g.current_user["id"],),
        ).fetchall()
        return page(
            "Notifications",
            "Your in-app updates.",
            "notifications",
            rows,
            ("message", "created_at", "read_at"),
        )

    @operations.get("/api/notifications")
    @require_permission("notifications.own")
    def notifications_api():
        rows = get_db().execute(
            """
            SELECT id, message, entity_type, entity_id, created_at, read_at
            FROM notifications WHERE recipient_id = ?
            ORDER BY created_at DESC LIMIT 100
            """,
            (g.current_user["id"],),
        ).fetchall()
        return {
            "notifications": [dict(row) for row in rows],
        }

    return operations
