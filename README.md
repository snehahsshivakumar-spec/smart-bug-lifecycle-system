# Smart Bug Lifecycle, Root Cause Analysis and Release Management System

A web-based platform that manages the complete lifecycle of a software
bug — from report, through root cause analysis, to the release and
deployment that fixes it — with role-based access, a searchable
knowledge base, and an analytics dashboard.

Built to match the project synopsis: **Flask (Python) + MySQL + Bootstrap
+ Chart.js**, with the small adjustment described in *"Database: SQLite
by default"* below.

## Modules implemented

1. **User Management** — registration, login, role-based access
   (Admin / Manager / Developer / Tester)
2. **Project Management** — create projects, add team members with a
   project-specific role
3. **Bug Reporting** — title, description, reproduction steps, severity,
   priority, screenshot/log attachment
4. **Bug Assignment & Tracking** — assign to a developer, move through
   New → Assigned → In Progress → Fixed → Testing → Closed, comment
   thread, full activity log
5. **Root Cause Analysis** — category, root cause, preventive action,
   technical recommendation, attached to the bug
6. **Knowledge Base** — searchable articles with resolution steps, can
   link back to the originating bug
7. **Release & Patch Management** — versioned releases, attach fixed
   bugs to a release, status tracking (Planned → In Progress →
   Released → Rolled Back)
8. **Deployment Verification** — record a Staging/Production
   deployment, generates a unique verification link + QR code for
   field-audit sign-off (no login required to verify)
9. **Dashboard & Analytics** — bug counts, status/severity breakdowns,
   top resolvers, and a 14-day report trend, all via Chart.js

10. **Project Upload & Automatic Bug Detection** — upload a whole project
    as a `.zip` when creating a project (or later via *Scan Project*).
    The code is statically scanned (never executed) for syntax errors,
    hardcoded secrets, SQL injection patterns, eval/exec, debug mode,
    weak hashes, XSS sinks, bare excepts, etc., and each finding is
    filed as a bug. Rules live in `app/scanner.py` (`LINE_RULES`).

11. **Smart Recommendations** — a pure-Python TF-IDF/cosine similarity engine
    (`app/similarity.py`, no extra libraries) powers live duplicate-bug
    warnings on the report form and a "Similar Bugs & Past Solutions"
    panel (past root causes + Knowledge Base articles) on every bug.
12. **Advanced Analytics** — dashboard adds average time-to-fix by severity,
    reopened-bug tracking, root-cause category breakdown, developer
    workload, bugs per release and RCA coverage.
13. **Assigned-tester notifications** — Admin/Manager assigns a tester per
    bug; that tester is notified when the developer marks it Fixed.

14. **AI-assisted Root Cause Analysis** — "Suggest Root Cause & Fix" on every
    bug pre-fills the RCA form. With a Google Gemini key (`SBL_AI_KEY`) it
    sends the bug plus similar past bugs and Knowledge Base articles to
    Gemini; without a key, or if the call fails, an offline rule-based
    engine answers instead (`app/ai_assist.py`). A human always reviews
    the suggestion before saving.

### Enabling Gemini (optional)

```bash
# Windows (same terminal window you run the app from)
set SBL_AI_KEY=your-gemini-key
python run.py
```
Never put the key in the code or the zip. Models are tried newest first
(`gemini-3.8-flash`, then `3.7`, then `3.5`) so a retired model does not break the
feature; `SBL_AI_MODEL` pins one model and `SBL_AI_TIMEOUT` changes the wait
(default 20 s). Connections use IPv4 only, because blocked IPv6 on some networks
made requests hang. Run `python test_gemini.py` to check your key and connection.
When a key is set, the bug text is sent to Google to generate the suggestion.

## Quick start

```bash
cd sbl_system
pip install -r requirements.txt

# Optional: load demo data (5 users, a project, bugs, an RCA, a KB
# article, a release, and a verified deployment)
python seed.py

python run.py
# -> open http://127.0.0.1:5000
```

Demo logins (created by `seed.py`):

| Username      | Password    | Role      |
|---------------|-------------|-----------|
| `admin`       | admin123    | Admin     |
| `mgr_priya`   | manager123  | Manager   |
| `dev_rahul`   | dev123      | Developer |
| `dev_asha`    | dev123      | Developer |
| `tester_kiran`| test123     | Tester    |

Or skip seeding and register your own account from the login screen.

## Database: SQLite default or MySQL

The app uses SQLite by default. To migrate the existing `sbl_system.db` data to MySQL without overwriting it:

1. Make a backup copy of `sbl_system.db`.
2. In MySQL Workbench, run `schema_mysql.sql` to create the compatible tables in `sbl_system`.
3. Install the MySQL driver: `python -m pip install PyMySQL`.
4. Set your MySQL password in the terminal, without putting it into source code:
   - Windows Command Prompt: `set SBL_MYSQL_PASSWORD=your_mysql_password`
   - Optional: `set SBL_MYSQL_USER=root` and `set SBL_MYSQL_HOST=localhost`
5. Run `python migrate_sqlite_to_mysql.py`. It refuses to import if destination tables already contain rows.
6. Verify table counts in MySQL Workbench before switching the app connection.
7. Set `SBL_DB_URI` to a MySQL connection URI and run the app:
   - Windows Command Prompt: `set SBL_DB_URI=mysql+pymysql://root:YOUR_URL_ENCODED_PASSWORD@localhost:3306/sbl_system`
   - Then: `python run.py`

If the password contains characters such as `@`, `:`, `/`, or `#`, URL-encode it before putting it in `SBL_DB_URI`. The migration script reads the original SQLite database in read-only mode and does not modify it. Keep `sbl_system.db` and your backup until the MySQL app has been tested thoroughly. Do not run `seed.py` after migrating existing data, because it is intended for demo data.

## QR verification codes

Deployment verification links are rendered as QR codes. If the
`qrcode` package is installed (`pip install qrcode pillow`), the app
generates spec-compliant QR codes automatically. Without it, it falls
back to a deterministic pattern image so the feature still works
end-to-end offline — swap points out in `app/deploy.py`.

## Project structure

```
sbl_system/
├── run.py                 # entry point
├── seed.py                 # demo data loader
├── requirements.txt
├── schema_mysql.sql        # production MySQL schema
└── app/
    ├── __init__.py          # app factory, blueprint registration
    ├── db.py                # DB connection + SQLite schema
    ├── auth.py               # login/register/roles
    ├── projects.py
    ├── bugs.py
    ├── rca.py
    ├── kb.py
    ├── releases.py
    ├── deploy.py
    ├── dashboard.py
    ├── templates/            # Jinja2 + Bootstrap 5
    └── static/css/style.css
```

## Notes for your report / viva

- Passwords are hashed with Werkzeug's `generate_password_hash`
  (PBKDF2), never stored in plain text.
- File uploads are restricted by extension and size (5MB cap) and
  saved under a randomized filename to avoid collisions/overwrites.
- Role checks are enforced server-side via the `@roles_required`
  decorator on every write route, not just hidden in the UI.
- The verification link uses a random 128-bit token
  (`secrets.token_urlsafe`), not a guessable sequential ID.


## Notification System

The system includes in-app notifications for important bug workflow events:
- A developer receives a notification when a bug is assigned to them.
- Project testers receive a notification when a bug moves to `Testing`.
- Users can view unread notifications from the bell icon in the navigation bar.
- Notifications can be marked as read individually or all at once.

Notifications are stored in the `notifications` database table.
