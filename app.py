from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

from flask import (
    Flask,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "data" / "identity_prototype.db"

app = Flask(__name__)
app.config["SECRET_KEY"] = "change-this-secret-key-for-production"
app.config["ADMIN_USERNAME"] = "admin"
app.config["ADMIN_PASSWORD"] = "admin123"
app.config["APP_NAME"] = "GovVerify ID"
app.config["APP_TAGLINE"] = "Institutional Digital Identity & Verification Portal"


# Database helpers
def get_db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(exception: Optional[BaseException]) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def now_str() -> str:
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")


def future_str(days: int = 0, hours: int = 0) -> str:
    return (datetime.utcnow() + timedelta(days=days, hours=hours)).strftime("%Y-%m-%d %H:%M:%S UTC")


def make_hash(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def generate_share_token() -> str:
    return f"SHARE-{secrets.token_hex(4).upper()}"


def log_event(event_type: str, credential_id: Optional[str], actor: str, details: str) -> None:
    db = get_db()
    db.execute(
        """
        INSERT INTO ledger (event_type, credential_id, actor, details, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (event_type, credential_id, actor, details, now_str()),
    )
    db.commit()


def ensure_access_pin_column() -> None:
    db = get_db()
    cols = [row["name"] for row in db.execute("PRAGMA table_info(credentials)").fetchall()]
    if "access_pin_hash" not in cols:
        db.execute("ALTER TABLE credentials ADD COLUMN access_pin_hash TEXT")
        db.commit()


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row

    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS credentials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            credential_id TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            date_of_birth TEXT,
            citizen_id TEXT,
            email TEXT,
            institution TEXT,
            role_type TEXT,
            status TEXT NOT NULL DEFAULT 'Active',
            issued_at TEXT NOT NULL,
            expiry_date TEXT,
            credential_hash TEXT NOT NULL,
            verification_code TEXT NOT NULL,
            notes TEXT,
            revoked_at TEXT,
            access_pin_hash TEXT
        );

        CREATE TABLE IF NOT EXISTS share_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token TEXT UNIQUE NOT NULL,
            credential_id TEXT NOT NULL,
            selected_fields TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            FOREIGN KEY (credential_id) REFERENCES credentials(credential_id)
        );

        CREATE TABLE IF NOT EXISTS ledger (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            credential_id TEXT,
            actor TEXT NOT NULL,
            details TEXT,
            created_at TEXT NOT NULL
        );
        """
    )

    # Backfill/migrate columns if DB existed before this version
    cols = [row["name"] for row in db.execute("PRAGMA table_info(credentials)").fetchall()]
    if "citizen_id" not in cols and "student_id" in cols:
        db.execute("ALTER TABLE credentials RENAME COLUMN student_id TO citizen_id")
        db.commit()
        cols = [row["name"] for row in db.execute("PRAGMA table_info(credentials)").fetchall()]
    if "access_pin_hash" not in cols:
        db.execute("ALTER TABLE credentials ADD COLUMN access_pin_hash TEXT")
        db.commit()

    existing = db.execute("SELECT COUNT(*) FROM credentials").fetchone()[0]

    if existing == 0:
        seed_credentials = [
            {
                "full_name": "Susan Khadka",
                "date_of_birth": "1999-07-15",
                "citizen_id": "33147266",
                "email": "susan.khadka@northbridge.ac.uk",
                "institution": "UK Government Authority",
                "role_type": "Citizen",
                "expiry_date": (datetime.utcnow() + timedelta(days=365)).strftime("%Y-%m-%d"),
                "notes": "Seeded citizen record for dissertation testing.",
                "access_pin": "1234",
            },
            {
                "full_name": "Krischal Baniya",
                "date_of_birth": "2000-01-20",
                "citizen_id": "NBU-2026-101",
                "email": "krischal.baniya@northbridge.ac.uk",
                "institution": "UK Government Authority",
                "role_type": "Citizen",
                "expiry_date": (datetime.utcnow() + timedelta(days=365)).strftime("%Y-%m-%d"),
                "notes": "Seeded citizen record for dissertation testing.",
                "access_pin": "1234",
            },
            {
                "full_name": "Rohit Sharma",
                "date_of_birth": "1998-11-05",
                "citizen_id": "NBU-2026-102",
                "email": "rohit.sharma@northbridge.ac.uk",
                "institution": "UK Government Authority",
                "role_type": "Service Applicant",
                "expiry_date": (datetime.utcnow() + timedelta(days=365)).strftime("%Y-%m-%d"),
                "notes": "Seeded citizen record for dissertation testing.",
                "access_pin": "1234",
            },
            {
                "full_name": "Paras Khadka",
                "date_of_birth": "1999-09-09",
                "citizen_id": "NBU-2026-103",
                "email": "paras.khadka@northbridge.ac.uk",
                "institution": "UK Government Authority",
                "role_type": "Citizen",
                "expiry_date": (datetime.utcnow() + timedelta(days=365)).strftime("%Y-%m-%d"),
                "notes": "Seeded citizen record for dissertation testing.",
                "access_pin": "1234",
            },
        ]

        for item in seed_credentials:
            create_credential_record(db, item, actor="system-seed", commit=False)
        db.commit()

    # Backfill any older records that don't have a PIN yet
    rows_without_pin = db.execute(
        "SELECT id FROM credentials WHERE access_pin_hash IS NULL OR access_pin_hash = ''"
    ).fetchall()
    if rows_without_pin:
        default_hash = generate_password_hash("1234")
        for row in rows_without_pin:
            db.execute(
                "UPDATE credentials SET access_pin_hash = ? WHERE id = ?",
                (default_hash, row["id"]),
            )
        db.commit()

    db.close()


def create_credential_record(db: sqlite3.Connection, data: Dict[str, Any], actor: str, commit: bool = True) -> str:
    credential_id = f"CID-{secrets.token_hex(4).upper()}"
    verification_code = f"VC-{secrets.token_hex(3).upper()}"
    issued_at = now_str()

    payload = "|".join(
        [
            credential_id,
            data.get("full_name", ""),
            data.get("date_of_birth", ""),
            data.get("citizen_id", ""),
            data.get("email", ""),
            data.get("institution", ""),
            data.get("role_type", ""),
            issued_at,
            verification_code,
        ]
    )
    credential_hash = make_hash(payload)
    access_pin_hash = generate_password_hash(data.get("access_pin", "1234"))

    db.execute(
        """
        INSERT INTO credentials (
            credential_id, full_name, date_of_birth, citizen_id, email, institution,
            role_type, status, issued_at, expiry_date, credential_hash,
            verification_code, notes, revoked_at, access_pin_hash
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, 'Active', ?, ?, ?, ?, ?, NULL, ?)
        """,
        (
            credential_id,
            data.get("full_name", ""),
            data.get("date_of_birth", ""),
            data.get("citizen_id", ""),
            data.get("email", ""),
            data.get("institution", ""),
            data.get("role_type", ""),
            issued_at,
            data.get("expiry_date", ""),
            credential_hash,
            verification_code,
            data.get("notes", ""),
            access_pin_hash,
        ),
    )

    db.execute(
        """
        INSERT INTO ledger (event_type, credential_id, actor, details, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            "ISSUE",
            credential_id,
            actor,
            f"Credential issued for {data.get('full_name', 'Unknown user')}",
            issued_at,
        ),
    )

    if commit:
        db.commit()

    return credential_id


def admin_required() -> bool:
    return session.get("is_admin") is True


def fetch_stats() -> Dict[str, int]:
    db = get_db()
    total = db.execute("SELECT COUNT(*) AS count FROM credentials").fetchone()["count"]
    active = db.execute("SELECT COUNT(*) AS count FROM credentials WHERE status='Active'").fetchone()["count"]
    revoked = db.execute("SELECT COUNT(*) AS count FROM credentials WHERE status='Revoked'").fetchone()["count"]
    shares = db.execute("SELECT COUNT(*) AS count FROM share_tokens WHERE is_active=1").fetchone()["count"]
    events = db.execute("SELECT COUNT(*) AS count FROM ledger").fetchone()["count"]
    return {
        "total": total,
        "active": active,
        "revoked": revoked,
        "shares": shares,
        "events": events,
    }


def get_recent_credentials(limit: int = 5) -> List[sqlite3.Row]:
    db = get_db()
    return db.execute("SELECT * FROM credentials ORDER BY id DESC LIMIT ?", (limit,)).fetchall()


def get_recent_events(limit: int = 8) -> List[sqlite3.Row]:
    db = get_db()
    return db.execute("SELECT * FROM ledger ORDER BY id DESC LIMIT ?", (limit,)).fetchall()


init_db()


# Routes
@app.route("/")
def home() -> str:
    stats = fetch_stats()
    recent_credentials = get_recent_credentials(4)
    recent_events = get_recent_events(6)
    return render_template(
        "index.html",
        stats=stats,
        recent_credentials=recent_credentials,
        recent_events=recent_events,
    )


@app.route("/about")
def about() -> str:
    return render_template("about.html")


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login() -> str:
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        if username == app.config["ADMIN_USERNAME"] and password == app.config["ADMIN_PASSWORD"]:
            session["is_admin"] = True
            session["admin_user"] = username
            flash("Admin login successful.", "success")
            return redirect(url_for("admin_dashboard"))

        flash("Invalid admin credentials.", "danger")

    return render_template("admin_login.html")


@app.route("/admin/logout")
def admin_logout() -> str:
    session.pop("is_admin", None)
    session.pop("admin_user", None)
    flash("Logged out successfully.", "info")
    return redirect(url_for("home"))


@app.route("/admin/dashboard")
def admin_dashboard() -> str:
    if not admin_required():
        flash("Please log in as admin first.", "warning")
        return redirect(url_for("admin_login"))

    return render_template(
        "admin_dashboard.html",
        stats=fetch_stats(),
        recent_credentials=get_recent_credentials(6),
        recent_events=get_recent_events(10),
    )


@app.route("/admin/issue", methods=["GET", "POST"])
def issue_credential() -> str:
    if not admin_required():
        flash("Please log in as admin first.", "warning")
        return redirect(url_for("admin_login"))

    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        access_pin = request.form.get("access_pin", "").strip()

        if not full_name:
            flash("Full name is required.", "danger")
            return render_template("issue_credential.html")

        if not access_pin:
            flash("Citizen access PIN is required.", "danger")
            return render_template("issue_credential.html")

        data = {
            "full_name": full_name,
            "date_of_birth": request.form.get("date_of_birth", "").strip(),
            "citizen_id": request.form.get("citizen_id", "").strip(),
            "email": request.form.get("email", "").strip(),
            "institution": request.form.get("institution", "").strip(),
            "role_type": request.form.get("role_type", "").strip(),
            "expiry_date": request.form.get("expiry_date", "").strip(),
            "notes": request.form.get("notes", "").strip(),
            "access_pin": access_pin,
        }

        db = get_db()
        credential_id = create_credential_record(db, data, actor=session.get("admin_user", "admin"))
        flash(f"Credential {credential_id} issued successfully.", "success")
        return redirect(url_for("credentials"))

    return render_template("issue_credential.html")


@app.route("/admin/credentials")
def credentials() -> str:
    if not admin_required():
        flash("Please log in as admin first.", "warning")
        return redirect(url_for("admin_login"))

    db = get_db()
    all_credentials = db.execute("SELECT * FROM credentials ORDER BY id DESC").fetchall()
    return render_template("credentials.html", credentials=all_credentials)


@app.route("/admin/revoke/<credential_id>", methods=["POST"])
def revoke_credential(credential_id: str) -> str:
    if not admin_required():
        flash("Please log in as admin first.", "warning")
        return redirect(url_for("admin_login"))

    db = get_db()
    credential = db.execute(
        "SELECT * FROM credentials WHERE credential_id = ?",
        (credential_id,),
    ).fetchone()

    if credential is None:
        flash("Credential not found.", "danger")
        return redirect(url_for("credentials"))

    if credential["status"] == "Revoked":
        flash("Credential already revoked.", "info")
        return redirect(url_for("credentials"))

    revoked_at = now_str()
    db.execute(
        "UPDATE credentials SET status='Revoked', revoked_at=? WHERE credential_id=?",
        (revoked_at, credential_id),
    )
    db.execute(
        "UPDATE share_tokens SET is_active=0 WHERE credential_id=?",
        (credential_id,),
    )
    db.commit()

    log_event(
        "REVOKE",
        credential_id,
        session.get("admin_user", "admin"),
        "Credential revoked by administrator",
    )
    flash(f"Credential {credential_id} revoked successfully.", "success")
    return redirect(url_for("credentials"))


@app.route("/wallet", methods=["GET", "POST"])
def wallet_lookup() -> str:
    if request.method == "POST":
        lookup_value = request.form.get("lookup_value", "").strip()
        access_pin = request.form.get("access_pin", "").strip()

        if not lookup_value or not access_pin:
            flash("Please enter your credential reference and access PIN.", "warning")
            return redirect(url_for("wallet_lookup"))

        db = get_db()
        credential = db.execute(
            """
            SELECT * FROM credentials
            WHERE credential_id = ?
               OR citizen_id = ?
               OR email = ?
            """,
            (lookup_value, lookup_value, lookup_value),
        ).fetchone()

        if not credential:
            flash("No credential matched those details.", "danger")
            return redirect(url_for("wallet_lookup"))

        stored_hash = credential["access_pin_hash"]
        if not stored_hash or not check_password_hash(stored_hash, access_pin):
            flash("Invalid access PIN.", "danger")
            return redirect(url_for("wallet_lookup"))

        session["citizen_wallet_credential_id"] = credential["credential_id"]
        return redirect(url_for("wallet_view"))

    return render_template("wallet_lookup.html")


@app.route("/wallet/view", methods=["GET", "POST"], defaults={"credential_id": None})
@app.route("/wallet/<credential_id>", methods=["GET", "POST"])
def wallet_view(credential_id: Optional[str]) -> str:
    # Citizen self-access uses session
    # Admin preview uses explicit credential_id
    if credential_id:
        if not admin_required():
            flash("Unauthorised access.", "danger")
            return redirect(url_for("wallet_lookup"))
        target_credential_id = credential_id
        actor_label = session.get("admin_user", "admin")
    else:
        target_credential_id = session.get("citizen_wallet_credential_id")
        if not target_credential_id:
            flash("Please sign in to your wallet first.", "warning")
            return redirect(url_for("wallet_lookup"))
        actor_label = "citizen"

    db = get_db()
    credential = db.execute(
        "SELECT * FROM credentials WHERE credential_id = ?",
        (target_credential_id,),
    ).fetchone()

    if credential is None:
        if not credential_id:
            session.pop("citizen_wallet_credential_id", None)
        flash("Credential not found.", "danger")
        return redirect(url_for("wallet_lookup"))

    if request.method == "POST":
        selected_fields = request.form.getlist("fields")
        if not selected_fields:
            flash("Please choose at least one field to share.", "warning")
            return redirect(url_for("wallet_view", credential_id=credential_id) if credential_id else url_for("wallet_view"))

        token = generate_share_token()
        created_at = now_str()
        expires_at = future_str(hours=1)

        db.execute(
            """
            INSERT INTO share_tokens (token, credential_id, selected_fields, created_at, expires_at, is_active)
            VALUES (?, ?, ?, ?, ?, 1)
            """,
            (
                token,
                credential["credential_id"],
                json.dumps(selected_fields),
                created_at,
                expires_at,
            ),
        )
        db.commit()

        log_event(
            "SHARE",
            credential["credential_id"],
            actor_label,
            f"Share token created with fields: {', '.join(selected_fields)}",
        )

        flash("Share token created successfully.", "success")
        return redirect(url_for("wallet_view", credential_id=credential_id) if credential_id else url_for("wallet_view"))

    latest_token = db.execute(
        "SELECT * FROM share_tokens WHERE credential_id = ? ORDER BY id DESC LIMIT 1",
        (credential["credential_id"],),
    ).fetchone()

    active_tokens = db.execute(
        "SELECT * FROM share_tokens WHERE credential_id = ? ORDER BY id DESC",
        (credential["credential_id"],),
    ).fetchall()

    return render_template(
        "wallet_view.html",
        credential=credential,
        latest_token=latest_token,
        active_tokens=active_tokens,
    )


@app.route("/wallet/logout", methods=["POST"])
def wallet_logout() -> str:
    session.pop("citizen_wallet_credential_id", None)
    flash("You have signed out of the wallet.", "info")
    return redirect(url_for("home"))


@app.route("/verifier", methods=["GET", "POST"])
def verifier() -> str:
    verification_result = None
    mode = None

    if request.method == "POST":
        mode = request.form.get("mode", "token")
        db = get_db()

        if mode == "token":
            token = request.form.get("token", "").strip()

            share = db.execute(
                "SELECT * FROM share_tokens WHERE token = ?",
                (token,),
            ).fetchone()

            if share is None:
                verification_result = {
                    "type": "share_token",
                    "valid": False,
                    "message": "Share token is invalid or could not be found.",
                }
            else:
                credential = db.execute(
                    "SELECT * FROM credentials WHERE credential_id = ?",
                    (share["credential_id"],),
                ).fetchone()

                valid = (
                    credential is not None
                    and share["is_active"] == 1
                    and credential["status"] == "Active"
                )

                if valid:
                    selected_fields = json.loads(share["selected_fields"])
                    disclosed = {
                        field: credential[field]
                        for field in selected_fields
                        if field in credential.keys()
                    }

                    verification_result = {
                        "type": "share_token",
                        "valid": True,
                        "credential": credential,
                        "disclosed": disclosed,
                        "token": share,
                    }

                    log_event(
                        "VERIFY",
                        credential["credential_id"],
                        "verifier",
                        f"Verification performed using share token {token}",
                    )
                else:
                    verification_result = {
                        "type": "share_token",
                        "valid": False,
                        "message": "Share token is invalid, expired, inactive, or linked to a revoked credential.",
                    }

        elif mode == "credential":
            credential_id = request.form.get("credential_id", "").strip()
            verification_code = request.form.get("verification_code", "").strip()

            credential = db.execute(
                "SELECT * FROM credentials WHERE credential_id = ?",
                (credential_id,),
            ).fetchone()

            valid = (
                credential is not None
                and credential["status"] == "Active"
                and credential["verification_code"] == verification_code
            )

            if valid:
                verification_result = {
                    "type": "credential",
                    "valid": True,
                    "credential": credential,
                }

                log_event(
                    "VERIFY",
                    credential_id,
                    "verifier",
                    f"Direct credential verification successful for {credential_id}",
                )
            else:
                verification_result = {
                    "type": "credential",
                    "valid": False,
                    "message": "Credential ID or verification code is invalid.",
                }

    return render_template("verifier.html", verification_result=verification_result, mode=mode)


@app.route("/ledger")
@app.route("/admin/ledger")
def ledger() -> str:
    if not admin_required():
        flash("Please log in as admin first.", "warning")
        return redirect(url_for("admin_login"))

    db = get_db()
    events = db.execute("SELECT * FROM ledger ORDER BY id DESC").fetchall()
    return render_template("ledger.html", events=events)


@app.context_processor
def inject_globals() -> Dict[str, Any]:
    return {
        "is_admin": admin_required(),
        "current_year": datetime.utcnow().year,
        "app_name": app.config["APP_NAME"],
        "app_tagline": app.config["APP_TAGLINE"],
    }


if __name__ == "__main__":
    app.run(debug=True)