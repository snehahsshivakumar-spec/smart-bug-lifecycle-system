
import json
from flask import Blueprint, render_template, g
from .db import get_db
from .auth import login_required
from . import access

bp = Blueprint("dashboard", __name__, url_prefix="/dashboard")

SEVERITY_ORDER = ["Low", "Medium", "High", "Critical"]


@bp.route("/")
@login_required
def home():
    db = get_db()

    # Detect the active database.
    is_mysql = db.__class__.__name__ == "MySQLConnection"

    # User access restrictions.
    vis, vp = access.bug_scope(g.user, "b")
    pvis, pvp = access.project_scope(g.user, "p.id")
    rvis, rvp = access.project_scope(g.user, "r.project_id")

    # ---------- Basic statistics ----------

    total_bugs = db.execute(
        f"SELECT COUNT(*) c FROM bugs b WHERE {vis}", vp
    ).fetchone()["c"]

    open_bugs = db.execute(
        f"""SELECT COUNT(*) c FROM bugs b
            WHERE b.status NOT IN ('Closed') AND {vis}""",
        vp
    ).fetchone()["c"]

    closed_bugs = db.execute(
        f"""SELECT COUNT(*) c FROM bugs b
            WHERE b.status = 'Closed' AND {vis}""",
        vp
    ).fetchone()["c"]

    total_projects = db.execute(
        f"SELECT COUNT(*) c FROM projects p WHERE {pvis}", pvp
    ).fetchone()["c"]

    # ---------- Status and severity ----------

    status_rows = db.execute(
        f"""SELECT b.status AS status, COUNT(*) c
            FROM bugs b
            WHERE {vis}
            GROUP BY b.status""",
        vp
    ).fetchall()

    severity_rows = db.execute(
        f"""SELECT b.severity AS severity, COUNT(*) c
            FROM bugs b
            WHERE {vis}
            GROUP BY b.severity""",
        vp
    ).fetchall()

    # ---------- Resolver analytics ----------

    resolver_rows = db.execute(
        f"""SELECT u.username, COUNT(*) c
            FROM bugs b
            JOIN users u ON u.id = b.assigned_to
            WHERE b.status = 'Closed' AND {vis}
            GROUP BY u.username
            ORDER BY c DESC
            LIMIT 8""",
        vp
    ).fetchall()

    # ---------- Bug trends ----------

    trend_rows = db.execute(
        f"""SELECT DATE(b.created_at) d, COUNT(*) c
            FROM bugs b
            WHERE {vis}
            GROUP BY DATE(b.created_at)
            ORDER BY d DESC
            LIMIT 14""",
        vp
    ).fetchall()

    # ---------- Recent bugs ----------

    recent_bugs = db.execute(
        f"""SELECT b.*, p.name AS project_name
            FROM bugs b
            JOIN projects p ON p.id = b.project_id
            WHERE {vis}
            ORDER BY b.updated_at DESC
            LIMIT 8""",
        vp
    ).fetchall()

    # ---------- Advanced analytics ----------
    # Time-to-fix: bug creation until its first Fixed activity.

    if is_mysql:
        ttf_rows = db.execute(
            f"""SELECT b.severity, COUNT(*) n,
                       AVG(
                           TIMESTAMPDIFF(
                               SECOND,
                               b.created_at,
                               COALESCE(
                                   (
                                       SELECT MIN(a.created_at)
                                       FROM bug_activity a
                                       WHERE a.bug_id = b.id
                                         AND LOCATE(
                                             'changed status to Fixed.',
                                             a.action
                                         ) > 0
                                   ),
                                   b.updated_at
                               )
                           ) / 3600.0
                       ) AS hrs
                FROM bugs b
                WHERE b.status IN ('Fixed', 'Testing', 'Closed')
                  AND {vis}
                GROUP BY b.severity""",
            vp
        ).fetchall()

    else:
        ttf_rows = db.execute(
            f"""SELECT b.severity, COUNT(*) n,
                       AVG(
                           (
                               julianday(
                                   COALESCE(
                                       (
                                           SELECT MIN(a.created_at)
                                           FROM bug_activity a
                                           WHERE a.bug_id = b.id
                                             AND a.action LIKE
                                                 '%changed status to Fixed.'
                                       ),
                                       b.updated_at
                                   )
                               ) - julianday(b.created_at)
                           ) * 24.0
                       ) AS hrs
                FROM bugs b
                WHERE b.status IN ('Fixed', 'Testing', 'Closed')
                  AND {vis}
                GROUP BY b.severity""",
            vp
        ).fetchall()

    ttf = {
        row["severity"]: (row["hrs"] or 0.0, row["n"])
        for row in ttf_rows
    }

    ttf_labels = [
        severity for severity in SEVERITY_ORDER
        if severity in ttf
    ]

    ttf_hours = [
        round(ttf[severity][0], 2)
        for severity in ttf_labels
    ]

    fixed_n = sum(value[1] for value in ttf.values())

    avg_fix_hours = (
        sum(value[0] * value[1] for value in ttf.values()) / fixed_n
        if fixed_n else None
    )

    avg_fix_text = "-" if avg_fix_hours is None else (
        f"{avg_fix_hours:.1f} h"
        if avg_fix_hours < 48
        else f"{avg_fix_hours / 24:.1f} d"
    )

    # ---------- Reopened bugs ----------

    reopened_total = db.execute(
        f"""SELECT COUNT(*) c
            FROM bugs b
            WHERE COALESCE(b.reopen_count, 0) > 0
              AND {vis}""",
        vp
    ).fetchone()["c"]

    reopened_bugs = db.execute(
        f"""SELECT b.id, b.title, b.status, b.reopen_count
            FROM bugs b
            WHERE COALESCE(b.reopen_count, 0) > 0
              AND {vis}
            ORDER BY b.reopen_count DESC, b.updated_at DESC
            LIMIT 5""",
        vp
    ).fetchall()

    # ---------- Root cause analysis ----------

    rca_rows = db.execute(
        f"""SELECT c.category AS category, COUNT(*) c
            FROM root_cause_analysis c
            JOIN bugs b ON b.id = c.bug_id
            WHERE {vis}
            GROUP BY c.category
            ORDER BY COUNT(*) DESC""",
        vp
    ).fetchall()

    # ---------- Workload analytics ----------

    workload_rows = db.execute(
        f"""SELECT u.username, COUNT(*) c
            FROM bugs b
            JOIN users u ON u.id = b.assigned_to
            WHERE b.status != 'Closed'
              AND {vis}
            GROUP BY u.username
            ORDER BY c DESC
            LIMIT 8""",
        vp
    ).fetchall()

    # ---------- Release analytics ----------
    # SQLite and MySQL use different concatenation syntax.

    label_expression = (
        "CONCAT(p.name, ' ', r.version_number)"
        if is_mysql
        else "p.name || ' ' || r.version_number"
    )

    # IMPORTANT:
    # Filter accessible bugs inside a derived table.
    # This avoids using a subquery in the JOIN ON condition,
    # which TiDB does not support in this query.

    release_rows = db.execute(
        f"""SELECT
                {label_expression} AS label,
                COALESCE(release_bug_counts.bug_count, 0) AS c

            FROM releases r

            JOIN projects p
                ON p.id = r.project_id

            LEFT JOIN (
                SELECT
                    rb.release_id,
                    COUNT(b.id) AS bug_count

                FROM release_bugs rb

                JOIN bugs b
                    ON b.id = rb.bug_id

                WHERE {vis}

                GROUP BY rb.release_id

            ) AS release_bug_counts

                ON release_bug_counts.release_id = r.id

            WHERE {rvis}

            ORDER BY r.created_at DESC

            LIMIT 8""",
        (*vp, *rvp)
    ).fetchall()

    # ---------- Fixed bugs and RCA coverage ----------

    fixed_total = db.execute(
        f"""SELECT COUNT(*) c
            FROM bugs b
            WHERE b.status IN ('Fixed', 'Testing', 'Closed')
              AND {vis}""",
        vp
    ).fetchone()["c"]

    fixed_with_rca = db.execute(
        f"""SELECT COUNT(DISTINCT b.id) c
            FROM bugs b
            JOIN root_cause_analysis r
                ON r.bug_id = b.id
            WHERE b.status IN ('Fixed', 'Testing', 'Closed')
              AND {vis}""",
        vp
    ).fetchone()["c"]

    rca_coverage = (
        f"{round(100 * fixed_with_rca / fixed_total)}%"
        if fixed_total else "-"
    )

    # ---------- Chart data ----------

    chart_data = {
        "ttf_labels": ttf_labels,
        "ttf_hours": ttf_hours,

        "rca_labels": [
            row["category"] for row in rca_rows
        ],
        "rca_counts": [
            row["c"] for row in rca_rows
        ],

        "workload_labels": [
            row["username"] for row in workload_rows
        ],
        "workload_counts": [
            row["c"] for row in workload_rows
        ],

        "release_labels": [
            row["label"] for row in reversed(release_rows)
        ],
        "release_counts": [
            row["c"] for row in reversed(release_rows)
        ],

        "status_labels": [
            row["status"] for row in status_rows
        ],
        "status_counts": [
            row["c"] for row in status_rows
        ],

        "severity_labels": [
            row["severity"] for row in severity_rows
        ],
        "severity_counts": [
            row["c"] for row in severity_rows
        ],

        "resolver_labels": [
            row["username"] for row in resolver_rows
        ],
        "resolver_counts": [
            row["c"] for row in resolver_rows
        ],

        "trend_labels": [
            str(row["d"]) for row in reversed(trend_rows)
        ],
        "trend_counts": [
            row["c"] for row in reversed(trend_rows)
        ],
    }

    # ---------- Render dashboard ----------

    return render_template(
        "dashboard/home.html",
        total_bugs=total_bugs,
        open_bugs=open_bugs,
        closed_bugs=closed_bugs,
        total_projects=total_projects,
        recent_bugs=recent_bugs,
        chart_data=json.dumps(chart_data, default=float),
        avg_fix_text=avg_fix_text,
        reopened_total=reopened_total,
        reopened_bugs=reopened_bugs,
        rca_coverage=rca_coverage,
    )
