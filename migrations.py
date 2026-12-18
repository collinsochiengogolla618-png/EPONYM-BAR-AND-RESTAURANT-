import sqlite3
from contextlib import closing
from pathlib import Path


ROLE_ORDER = {
    "CEO": 7,
    "Manager": 6,
    "Deputy Manager": 5,
    "Secretary": 4,
    "Treasurer": 4,
    "Store Keeper": 4,
    "Staff": 3,
    "Customer": 2,
}

BASE_PERMISSIONS = {
    "profile.own": "View and update the signed-in user's own profile",
    "customer.requests.create": "Submit a customer request",
    "customer.requests.own": "View the signed-in user's requests",
    "customer.orders.create": "Submit a sample menu order enquiry",
    "customer.orders.own": "View the signed-in user's sample order enquiries",
    "notifications.own": "View the signed-in user's notifications",
    "dashboard.customer": "Open the customer dashboard",
    "dashboard.staff": "Open the staff dashboard",
    "dashboard.secretary": "Open the secretary dashboard",
    "dashboard.treasurer": "Open the treasurer dashboard",
    "dashboard.store_keeper": "Open the store keeper dashboard",
    "dashboard.deputy_manager": "Open the deputy manager dashboard",
    "dashboard.manager": "Open the manager dashboard",
    "dashboard.ceo": "Open the CEO dashboard",
    "staff.tasks.own": "View assigned staff tasks",
    "staff.tasks.complete": "Complete assigned staff tasks",
    "staff.tasks.manage": "Assign and manage staff tasks",
    "staff.schedules.own": "View the signed-in user's schedule",
    "staff.schedules.manage": "Manage staff schedules",
    "staff.manage": "View and manage staff accounts",
    "needs.create": "Submit a staff need",
    "needs.own": "View needs submitted by the signed-in user",
    "needs.view": "View staff needs",
    "needs.approve": "Approve or reject staff needs",
    "manager.away.manage": "Set manager availability",
    "purchases.view": "View purchasing requests",
    "purchases.approve": "Approve purchases",
    "purchases.pay": "Record payment for an approved purchase",
    "purchases.receive": "Record receipt of an approved purchase",
    "stock.view": "View current stock",
    "stock.manage": "Add stock items and record stock movements",
    "customer.requests.manage": "Review and respond to customer requests",
    "rooms.manage": "Manage room information",
    "events.manage": "Manage event information",
    "offers.manage": "Manage offer information",
    "vacancies.manage": "Post and manage job vacancies",
    "applications.view": "View hiring applications",
    "applications.decide": "Make hiring decisions",
    "guests.view": "View guest records",
    "messages.view": "View guest messages and requests",
    "documents.view": "View application documents",
    "finance.view": "View financial records and reports",
    "finance.manage": "Record income and expenses",
    "reports.view": "View management reports",
    "users.manage": "Create accounts and assign roles",
    "audit.view": "View the audit log",
}


def _role_permissions():
    customer = {
        "profile.own",
        "customer.requests.create",
        "customer.requests.own",
        "customer.orders.create",
        "customer.orders.own",
        "notifications.own",
        "dashboard.customer",
    }
    staff = customer | {
        "dashboard.staff",
        "staff.tasks.own",
        "staff.tasks.complete",
        "staff.schedules.own",
        "needs.create",
        "needs.own",
        "stock.view",
    }
    secretary = staff | {
        "dashboard.secretary",
        "applications.view",
        "guests.view",
        "messages.view",
        "documents.view",
    }
    treasurer = staff | {
        "dashboard.treasurer",
        "purchases.view",
        "purchases.pay",
        "finance.view",
        "finance.manage",
    }
    store_keeper = staff | {
        "dashboard.store_keeper",
        "purchases.view",
        "purchases.receive",
        "stock.manage",
    }
    peer_read = {
        "dashboard.secretary",
        "dashboard.treasurer",
        "dashboard.store_keeper",
        "applications.view",
        "guests.view",
        "messages.view",
        "documents.view",
        "purchases.view",
        "finance.view",
    }
    deputy = staff | peer_read | {
        "dashboard.deputy_manager",
        "staff.tasks.manage",
        "staff.schedules.manage",
        "customer.requests.manage",
        "needs.view",
        "needs.approve",
        "purchases.approve",
        "purchases.view",
        "rooms.manage",
    }
    manager = deputy | {
        "dashboard.manager",
        "staff.manage",
        "events.manage",
        "offers.manage",
        "vacancies.manage",
        "applications.decide",
        "manager.away.manage",
    }
    ceo = manager | {
        "dashboard.ceo",
        "users.manage",
        "audit.view",
        "reports.view",
        "purchases.pay",
        "finance.manage",
    }
    return {
        "CEO": ceo,
        "Manager": manager,
        "Deputy Manager": deputy,
        "Secretary": secretary,
        "Treasurer": treasurer,
        "Store Keeper": store_keeper,
        "Staff": staff,
        "Customer": customer,
    }


ROLE_PERMISSIONS = _role_permissions()


TABLES = (
    """
    CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS roles (
        name TEXT PRIMARY KEY,
        hierarchy INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS permissions (
        name TEXT PRIMARY KEY,
        description TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS role_permissions (
        role_name TEXT NOT NULL REFERENCES roles(name),
        permission_name TEXT NOT NULL REFERENCES permissions(name),
        PRIMARY KEY (role_name, permission_name)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS needs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_by INTEGER NOT NULL REFERENCES users(id),
        item TEXT NOT NULL,
        quantity REAL NOT NULL CHECK (quantity > 0),
        unit TEXT NOT NULL DEFAULT '',
        reason TEXT NOT NULL,
        urgency TEXT NOT NULL CHECK (urgency IN ('low', 'normal', 'high')),
        status TEXT NOT NULL DEFAULT 'pending'
            CHECK (status IN ('pending', 'approved', 'rejected', 'purchased', 'received', 'completed')),
        decision_by INTEGER REFERENCES users(id),
        decision_note TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS purchases (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        need_id INTEGER NOT NULL UNIQUE REFERENCES needs(id),
        status TEXT NOT NULL DEFAULT 'approved'
            CHECK (status IN ('approved', 'paid', 'received')),
        approved_by INTEGER NOT NULL REFERENCES users(id),
        approved_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        paid_by INTEGER REFERENCES users(id),
        paid_amount REAL CHECK (paid_amount IS NULL OR paid_amount >= 0),
        payment_reference TEXT NOT NULL DEFAULT '',
        paid_at TEXT,
        received_by INTEGER REFERENCES users(id),
        received_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS stock_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL COLLATE NOCASE UNIQUE,
        quantity REAL NOT NULL DEFAULT 0 CHECK (quantity >= 0),
        unit TEXT NOT NULL DEFAULT '',
        low_stock_threshold REAL NOT NULL DEFAULT 0 CHECK (low_stock_threshold >= 0),
        updated_by INTEGER REFERENCES users(id),
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS stock_movements (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        item_id INTEGER NOT NULL REFERENCES stock_items(id),
        movement_type TEXT NOT NULL CHECK (movement_type IN ('received', 'used', 'adjustment')),
        quantity REAL NOT NULL CHECK (quantity > 0),
        related_purchase_id INTEGER REFERENCES purchases(id),
        recorded_by INTEGER NOT NULL REFERENCES users(id),
        note TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        recipient_id INTEGER NOT NULL REFERENCES users(id),
        message TEXT NOT NULL,
        entity_type TEXT NOT NULL DEFAULT '',
        entity_id INTEGER,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        read_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        actor_id INTEGER REFERENCES users(id),
        action TEXT NOT NULL,
        entity_type TEXT NOT NULL DEFAULT '',
        entity_id INTEGER,
        details TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS job_vacancies (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
        created_by INTEGER NOT NULL REFERENCES users(id),
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS job_applications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        vacancy_id INTEGER NOT NULL REFERENCES job_vacancies(id),
        name TEXT NOT NULL,
        phone TEXT NOT NULL,
        email TEXT NOT NULL COLLATE NOCASE,
        cv_storage_name TEXT NOT NULL,
        cv_original_name TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'submitted'
            CHECK (status IN ('submitted', 'hired', 'rejected')),
        reviewed_by INTEGER REFERENCES users(id),
        reviewed_at TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS customer_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        customer_id INTEGER NOT NULL REFERENCES users(id),
        subject TEXT NOT NULL,
        message TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'open'
            CHECK (status IN ('open', 'in_progress', 'resolved', 'closed')),
        assigned_to INTEGER REFERENCES users(id),
        response TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sample_order_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        customer_id INTEGER NOT NULL REFERENCES users(id),
        items_json TEXT NOT NULL,
        total_amount REAL NOT NULL CHECK (total_amount >= 0),
        note TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'sample_unconfirmed'
            CHECK (status IN ('sample_unconfirmed', 'closed')),
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS staff_tasks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        assigned_to INTEGER NOT NULL REFERENCES users(id),
        assigned_by INTEGER NOT NULL REFERENCES users(id),
        related_need_id INTEGER REFERENCES needs(id),
        status TEXT NOT NULL DEFAULT 'open'
            CHECK (status IN ('open', 'in_progress', 'completed')),
        due_at TEXT,
        completed_at TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS staff_schedules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        staff_id INTEGER NOT NULL REFERENCES users(id),
        shift_date TEXT NOT NULL,
        start_time TEXT NOT NULL,
        end_time TEXT NOT NULL,
        notes TEXT NOT NULL DEFAULT '',
        created_by INTEGER NOT NULL REFERENCES users(id),
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS finance_entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        entry_type TEXT NOT NULL CHECK (entry_type IN ('income', 'expense')),
        description TEXT NOT NULL,
        amount REAL NOT NULL CHECK (amount > 0),
        category TEXT NOT NULL DEFAULT '',
        recorded_by INTEGER NOT NULL REFERENCES users(id),
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS managed_content (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        content_type TEXT NOT NULL CHECK (content_type IN ('room', 'event', 'offer')),
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
        created_by INTEGER NOT NULL REFERENCES users(id),
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS manager_settings (
        name TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
)


def migrate_database(database_path):
    database_path = Path(database_path)
    database_path.parent.mkdir(parents=True, exist_ok=True)

    with closing(sqlite3.connect(database_path)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS booking_enquiries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                phone TEXT NOT NULL,
                guests TEXT NOT NULL DEFAULT '',
                room TEXT NOT NULL DEFAULT '',
                preferred_date TEXT NOT NULL DEFAULT '',
                preferred_time TEXT NOT NULL DEFAULT '',
                special_request TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(users)")
        }
        if "role" not in columns:
            connection.execute(
                "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'Customer'"
            )
        if "must_change_password" not in columns:
            connection.execute(
                "ALTER TABLE users ADD COLUMN must_change_password "
                "INTEGER NOT NULL DEFAULT 0"
            )
        if "created_at" not in columns:
            connection.execute(
                "ALTER TABLE users ADD COLUMN created_at TEXT NOT NULL DEFAULT ''"
            )
            connection.execute(
                "UPDATE users SET created_at = CURRENT_TIMESTAMP WHERE created_at = ''"
            )

        for statement in TABLES:
            connection.execute(statement)

        task_columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(staff_tasks)")
        }
        if "related_need_id" not in task_columns:
            connection.execute(
                "ALTER TABLE staff_tasks ADD COLUMN related_need_id "
                "INTEGER REFERENCES needs(id)"
            )

        for role, hierarchy in ROLE_ORDER.items():
            connection.execute(
                "INSERT OR IGNORE INTO roles (name, hierarchy) VALUES (?, ?)",
                (role, hierarchy),
            )
        connection.execute(
            """
            UPDATE users
            SET role = 'Customer'
            WHERE role NOT IN (SELECT name FROM roles)
            """
        )

        for name, description in BASE_PERMISSIONS.items():
            connection.execute(
                """
                INSERT OR IGNORE INTO permissions (name, description)
                VALUES (?, ?)
                """,
                (name, description),
            )

        connection.execute("DELETE FROM role_permissions")
        for role, permissions in ROLE_PERMISSIONS.items():
            for permission in permissions:
                connection.execute(
                    """
                    INSERT OR IGNORE INTO role_permissions
                        (role_name, permission_name)
                    VALUES (?, ?)
                    """,
                    (role, permission),
                )

        connection.execute(
            "INSERT OR IGNORE INTO manager_settings (name, value) VALUES ('away', '0')"
        )
        connection.execute(
            "INSERT OR IGNORE INTO schema_migrations (version) VALUES (1)"
        )
        connection.execute(
            "INSERT OR IGNORE INTO schema_migrations (version) VALUES (2)"
        )
        connection.commit()
