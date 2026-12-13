import base64
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import smtplib
import sqlite3
import subprocess
import tarfile
import tempfile
import time
import urllib.request
from collections import Counter
from email.mime.text import MIMEText
from functools import wraps
from pathlib import Path

from datetime import datetime, timezone, timedelta

from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from PIL import Image
import pillow_heif
pillow_heif.register_heif_opener()
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent.parent
IMAGES_DIR = BASE_DIR / "images"
ADMIN_DIR = Path(__file__).resolve().parent
# Secrets live OUTSIDE the web root: nginx serves BASE_DIR live, and a .env
# there was publicly downloadable until 30 Sep 2026. Never move it back.
ENV_FILE = Path(os.environ.get("PBG_ADMIN_ENV_FILE", "/etc/pbg-admin/pbg-admin.env"))

# Load .env file
if ENV_FILE.exists():
    for line in ENV_FILE.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.partition("=")
            value = value.strip()
            # Strip surrounding quotes
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
                value = value[1:-1]
            os.environ.setdefault(key.strip(), value)
PRODUCTS_FILE = ADMIN_DIR / "products.json"
USERS_FILE = ADMIN_DIR / "users.json"
ENQUIRIES_FILE = ADMIN_DIR / "enquiries.json"
SPAM_FILE = ADMIN_DIR / "spam.json"
ANALYTICS_DB = ADMIN_DIR / "analytics.db"

FEATURES_DIR = IMAGES_DIR / "features"
FEATURES_DIR.mkdir(exist_ok=True)

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "gif", "bmp", "tiff", "heic", "heif"}
ALLOWED_VIDEO_EXTENSIONS = {"mp4", "webm", "mov"}
MAX_IMAGE_WIDTH = 1200
WEBP_QUALITY = 80

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32))
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024  # 100MB max upload (videos)
app.config["APPLICATION_ROOT"] = "/admin"


class PrefixMiddleware:
    """WSGI middleware to handle URL prefix from reverse proxy."""

    def __init__(self, wsgi_app, prefix="/admin"):
        self.app = wsgi_app
        self.prefix = prefix

    def __call__(self, environ, start_response):
        path = environ.get("PATH_INFO", "")
        if path.startswith(self.prefix):
            environ["PATH_INFO"] = path[len(self.prefix):] or "/"
            environ["SCRIPT_NAME"] = self.prefix
        return self.app(environ, start_response)


app.wsgi_app = PrefixMiddleware(app.wsgi_app)


def ensure_users_file():
    if not USERS_FILE.exists():
        default_user = {
            "admin": generate_password_hash("admin")
        }
        USERS_FILE.write_text(json.dumps(default_user, indent=2))


def load_users():
    ensure_users_file()
    return json.loads(USERS_FILE.read_text())


def load_products():
    return json.loads(PRODUCTS_FILE.read_text())


def save_products(products):
    PRODUCTS_FILE.write_text(json.dumps(products, indent=2))


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def allowed_video(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_VIDEO_EXTENSIONS


def optimize_image(input_path, output_path, max_width=MAX_IMAGE_WIDTH, quality=WEBP_QUALITY):
    """Convert and optimize an image to WebP format."""
    img = Image.open(input_path)

    if img.mode in ("RGBA", "LA", "P"):
        img = img.convert("RGBA")
    else:
        img = img.convert("RGB")

    w, h = img.size
    if w > max_width:
        ratio = max_width / w
        new_h = int(h * ratio)
        img = img.resize((max_width, new_h), Image.LANCZOS)

    img.save(output_path, "WebP", quality=quality)
    return img.size


def get_image_info(filename):
    """Get file size and dimensions of an image."""
    path = IMAGES_DIR / filename
    if not path.exists():
        return {"exists": False, "size_kb": 0, "width": 0, "height": 0}

    size_kb = path.stat().st_size / 1024
    try:
        img = Image.open(path)
        width, height = img.size
    except Exception:
        width, height = 0, 0

    return {
        "exists": True,
        "size_kb": round(size_kb, 1),
        "width": width,
        "height": height,
    }


def update_html_image_dimensions(product, new_width, new_height):
    """Update width/height attributes in ALL HTML files referencing a product's image."""
    image_name = product["image"]

    def replace_dims(match):
        tag = match.group(0)
        src = re.search(r'src="([^"]*)"', tag)
        if not src:
            return tag
        src_val = src.group(1)
        if not src_val.endswith(image_name):
            return tag

        tag = re.sub(r'width="\d+"', f'width="{new_width}"', tag)
        tag = re.sub(r'height="\d+"', f'height="{new_height}"', tag)
        return tag

    # Scan all HTML files in the project for references to this image
    for filepath in BASE_DIR.rglob("*.html"):
        # Skip admin templates and hidden directories
        rel = filepath.relative_to(BASE_DIR)
        if str(rel).startswith("admin") or str(rel).startswith("."):
            continue

        html = filepath.read_text()
        original = html
        html = re.sub(r"<img[^>]+>", replace_dims, html)

        if html != original:
            filepath.write_text(html)


# ---------------------------------------------------------------------------
# Analytics helpers
# ---------------------------------------------------------------------------

def get_analytics_db():
    conn = sqlite3.connect(str(ANALYTICS_DB))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def init_analytics_db():
    conn = get_analytics_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS pageviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            visitor_hash TEXT NOT NULL,
            session_id TEXT NOT NULL,
            page_path TEXT NOT NULL,
            referrer TEXT DEFAULT '',
            device_type TEXT DEFAULT 'desktop',
            country TEXT DEFAULT '',
            city TEXT DEFAULT '',
            screen_width INTEGER DEFAULT 0,
            created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S','now'))
        );
        CREATE INDEX IF NOT EXISTS idx_pv_created ON pageviews(created_at);
        CREATE INDEX IF NOT EXISTS idx_pv_visitor ON pageviews(visitor_hash);
        CREATE INDEX IF NOT EXISTS idx_pv_session ON pageviews(session_id);
        CREATE INDEX IF NOT EXISTS idx_pv_page ON pageviews(page_path);
        CREATE TABLE IF NOT EXISTS geo_cache (
            ip_hash TEXT PRIMARY KEY,
            country TEXT DEFAULT '',
            city TEXT DEFAULT '',
            cached_at TEXT
        );
        CREATE TABLE IF NOT EXISTS page_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            visitor_hash TEXT NOT NULL,
            session_id TEXT NOT NULL,
            page_path TEXT NOT NULL,
            event_type TEXT NOT NULL,
            event_value TEXT DEFAULT '',
            created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S','now'))
        );
        CREATE INDEX IF NOT EXISTS idx_pe_session ON page_events(session_id);
        CREATE INDEX IF NOT EXISTS idx_pe_session_type ON page_events(session_id, event_type);
        CREATE INDEX IF NOT EXISTS idx_pe_page ON page_events(page_path);
        CREATE INDEX IF NOT EXISTS idx_pe_created ON page_events(created_at);

        CREATE TABLE IF NOT EXISTS seo_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S','now')),
            report_type TEXT NOT NULL,
            overall_score INTEGER,
            summary_json TEXT NOT NULL,
            keywords_json TEXT,
            technical_json TEXT NOT NULL,
            content_json TEXT,
            recommendations_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_seo_created ON seo_reports(created_at);

        CREATE TABLE IF NOT EXISTS seo_keywords (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recorded_at TEXT DEFAULT (strftime('%Y-%m-%d','now')),
            keyword TEXT NOT NULL,
            page TEXT,
            position REAL,
            clicks INTEGER,
            impressions INTEGER,
            ctr REAL
        );
        CREATE INDEX IF NOT EXISTS idx_seo_kw_date ON seo_keywords(recorded_at);

        CREATE TABLE IF NOT EXISTS seo_changes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            commit_hash TEXT UNIQUE,
            commit_date TEXT,
            commit_message TEXT,
            files_changed TEXT,
            reverted INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS serp_checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S','now')),
            keyword TEXT NOT NULL,
            location TEXT,
            our_position INTEGER,
            our_url TEXT,
            results_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_serp_created ON serp_checks(created_at);

        CREATE TABLE IF NOT EXISTS pagespeed_checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S','now')),
            url TEXT NOT NULL,
            strategy TEXT NOT NULL,
            perf_score INTEGER,
            seo_score INTEGER,
            results_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_pagespeed_created ON pagespeed_checks(created_at);

        CREATE TABLE IF NOT EXISTS seo_snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            commit_hash TEXT NOT NULL,
            file_path TEXT NOT NULL,
            previous_content TEXT NOT NULL,
            created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S','now')),
            restored INTEGER DEFAULT 0,
            UNIQUE(commit_hash, file_path)
        );
    """)
    conn.close()


def get_real_ip():
    return (
        request.headers.get("CF-Connecting-IP")
        or request.headers.get("X-Real-IP")
        or request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        or request.remote_addr
    )


def make_visitor_hash(ip, ua):
    raw = f"{ip}|{ua}".encode()
    return hashlib.sha256(raw).hexdigest()[:16]


def detect_device(ua, screen_width):
    ua_lower = ua.lower()
    if screen_width > 0:
        if screen_width <= 768:
            return "mobile"
        if screen_width <= 1024:
            return "tablet"
        return "desktop"
    if "mobile" in ua_lower or "android" in ua_lower:
        if "tablet" in ua_lower or "ipad" in ua_lower:
            return "tablet"
        return "mobile"
    if "ipad" in ua_lower or "tablet" in ua_lower:
        return "tablet"
    return "desktop"


def resolve_session(conn, visitor_hash, now_str):
    row = conn.execute(
        """SELECT session_id, created_at FROM pageviews
           WHERE visitor_hash = ?
           ORDER BY created_at DESC LIMIT 1""",
        (visitor_hash,),
    ).fetchone()
    if row:
        last_time = datetime.fromisoformat(row["created_at"])
        now_time = datetime.fromisoformat(now_str)
        if (now_time - last_time) < timedelta(minutes=30):
            return row["session_id"]
    raw = f"{visitor_hash}|{now_str}".encode()
    return hashlib.sha256(raw).hexdigest()[:16]


def lookup_geo(ip):
    if not ip or ip in ("127.0.0.1", "::1"):
        return ("", "")
    conn = get_analytics_db()
    try:
        ip_hash = hashlib.sha256(ip.encode()).hexdigest()[:16]
        cached = conn.execute(
            "SELECT country, city FROM geo_cache WHERE ip_hash = ?",
            (ip_hash,),
        ).fetchone()
        if cached:
            return (cached["country"], cached["city"])
        try:
            url = f"http://ip-api.com/json/{ip}?fields=country,city,status"
            req = urllib.request.Request(url, headers={"User-Agent": "PhotoboothGuys/1.0"})
            with urllib.request.urlopen(req, timeout=2) as resp:
                data = json.loads(resp.read())
                if data.get("status") == "success":
                    country = data.get("country", "")
                    city = data.get("city", "")
                    conn.execute(
                        "INSERT OR REPLACE INTO geo_cache (ip_hash, country, city, cached_at) VALUES (?, ?, ?, ?)",
                        (ip_hash, country, city, datetime.now(timezone.utc).isoformat()),
                    )
                    conn.commit()
                    return (country, city)
        except Exception:
            pass
        return ("", "")
    finally:
        conn.close()


@app.route("/track", methods=["POST"])
def track_pageview():
    data = request.get_json(silent=True)
    if not data or not data.get("p"):
        return "", 204

    ua = request.headers.get("User-Agent", "")
    ua_lower = ua.lower()
    if any(b in ua_lower for b in ("bot", "crawl", "spider", "lighthouse", "pagespeed")):
        return "", 204

    ip = get_real_ip()
    visitor_hash = make_visitor_hash(ip, ua)
    page_path = data["p"][:500]
    if not page_path.startswith("/") or ".." in page_path:
        return "", 204
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    event_type = data.get("t", "pv")
    if event_type not in ("pv", "eng", "click"):
        return "", 204

    conn = get_analytics_db()
    try:
        session_id = resolve_session(conn, visitor_hash, now_str)

        if event_type == "pv":
            referrer = data.get("r", "")[:500]
            try:
                screen_width = int(data.get("w", 0) or 0)
            except (ValueError, TypeError):
                screen_width = 0
            device_type = detect_device(ua, screen_width)
            country, city = lookup_geo(ip)
            conn.execute(
                """INSERT INTO pageviews
                   (visitor_hash, session_id, page_path, referrer, device_type,
                    country, city, screen_width, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (visitor_hash, session_id, page_path, referrer, device_type,
                 country, city, screen_width, now_str),
            )
        elif event_type == "eng":
            try:
                scroll_depth = min(int(data.get("d", 0) or 0), 100)
                time_on_page = min(int(data.get("s", 0) or 0), 3600)
            except (ValueError, TypeError):
                scroll_depth, time_on_page = 0, 0
            conn.execute(
                """INSERT INTO page_events
                   (visitor_hash, session_id, page_path, event_type, event_value, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (visitor_hash, session_id, page_path, "eng",
                 json.dumps({"d": scroll_depth, "s": time_on_page}), now_str),
            )
        elif event_type == "click":
            label = data.get("l", "")[:100]
            conn.execute(
                """INSERT INTO page_events
                   (visitor_hash, session_id, page_path, event_type, event_value, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (visitor_hash, session_id, page_path, "click", label, now_str),
            )

        conn.commit()
    finally:
        conn.close()

    return "", 204


@app.route("/analytics")
@login_required
def analytics():
    end_date = request.args.get("end", datetime.now(timezone.utc).strftime("%Y-%m-%d"))
    start_date = request.args.get(
        "start",
        (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%d"),
    )
    start_ts = f"{start_date}T00:00:00"
    end_ts = f"{end_date}T23:59:59"

    conn = get_analytics_db()
    try:
        overview = conn.execute(
            """SELECT COUNT(*) as total_views,
                      COUNT(DISTINCT visitor_hash) as unique_visitors,
                      COUNT(DISTINCT session_id) as total_sessions
               FROM pageviews WHERE created_at BETWEEN ? AND ?""",
            (start_ts, end_ts),
        ).fetchone()

        # Bounce: session showed <10s of heartbeat engagement on every page AND no clicks.
        # Robust on small samples and ignores idle-tab inflation.
        bounce = conn.execute(
            """SELECT COALESCE(
                   CAST(SUM(CASE WHEN max_s < 10 AND clicks = 0 THEN 1 ELSE 0 END) AS FLOAT) /
                   NULLIF(COUNT(*), 0) * 100, 0
               ) AS bounce_rate
               FROM (
                 SELECT pv.session_id,
                        COALESCE(MAX(CASE WHEN pe.event_type='eng' THEN CAST(json_extract(pe.event_value, '$.s') AS INTEGER) END), 0) AS max_s,
                        SUM(CASE WHEN pe.event_type = 'click' THEN 1 ELSE 0 END) AS clicks
                 FROM pageviews pv
                 LEFT JOIN page_events pe
                   ON pe.session_id = pv.session_id
                  AND pe.created_at BETWEEN ? AND ?
                 WHERE pv.created_at BETWEEN ? AND ?
                 GROUP BY pv.session_id
               )""",
            (start_ts, end_ts, start_ts, end_ts),
        ).fetchone()

        # Avg session duration: sum of per-page max heartbeat seconds within each session.
        # Reflects active time on page from the heartbeat (eng) events, not first-vs-last
        # pageview spread (which is fragile on small samples and skewed by idle reloads).
        # Averaged across sessions with any engagement; bouncing sessions are excluded.
        avg_duration = conn.execute(
            """SELECT COALESCE(AVG(dur), 0) AS avg_dur FROM (
                   SELECT pe.session_id, SUM(page_max_s) AS dur FROM (
                     SELECT session_id, page_path,
                            MAX(CAST(json_extract(event_value, '$.s') AS INTEGER)) AS page_max_s
                     FROM page_events
                     WHERE event_type = 'eng'
                       AND created_at BETWEEN ? AND ?
                     GROUP BY session_id, page_path
                   ) pe GROUP BY pe.session_id HAVING dur > 0
               )""",
            (start_ts, end_ts),
        ).fetchone()

        top_pages = conn.execute(
            """SELECT page_path, COUNT(*) as views,
                      COUNT(DISTINCT visitor_hash) as unique_views
               FROM pageviews WHERE created_at BETWEEN ? AND ?
               GROUP BY page_path ORDER BY views DESC LIMIT 20""",
            (start_ts, end_ts),
        ).fetchall()

        devices = conn.execute(
            """SELECT device_type, COUNT(DISTINCT visitor_hash) as count
               FROM pageviews WHERE created_at BETWEEN ? AND ?
               GROUP BY device_type ORDER BY count DESC""",
            (start_ts, end_ts),
        ).fetchall()

        countries = conn.execute(
            """SELECT country, COUNT(DISTINCT visitor_hash) as count
               FROM pageviews WHERE created_at BETWEEN ? AND ?
               AND country != '' GROUP BY country ORDER BY count DESC LIMIT 15""",
            (start_ts, end_ts),
        ).fetchall()

        cities = conn.execute(
            """SELECT city, country, COUNT(DISTINCT visitor_hash) as count
               FROM pageviews WHERE created_at BETWEEN ? AND ?
               AND city != '' GROUP BY city, country ORDER BY count DESC LIMIT 15""",
            (start_ts, end_ts),
        ).fetchall()

        referrers = conn.execute(
            """SELECT referrer, COUNT(*) as count
               FROM pageviews WHERE created_at BETWEEN ? AND ?
               AND referrer != '' GROUP BY referrer ORDER BY count DESC LIMIT 10""",
            (start_ts, end_ts),
        ).fetchall()

        daily = conn.execute(
            """SELECT DATE(created_at) as day, COUNT(*) as views,
                      COUNT(DISTINCT visitor_hash) as visitors
               FROM pageviews WHERE created_at BETWEEN ? AND ?
               GROUP BY day ORDER BY day""",
            (start_ts, end_ts),
        ).fetchall()
    finally:
        conn.close()

    return render_template(
        "analytics.html",
        start_date=start_date,
        end_date=end_date,
        overview=overview,
        bounce_rate=round(bounce["bounce_rate"], 1),
        avg_duration=round(avg_duration["avg_dur"]),
        top_pages=top_pages,
        devices=devices,
        countries=countries,
        cities=cities,
        referrers=referrers,
        daily=daily,
        active_tab="overview",
    )


def generate_bounce_advice(page_bounces, device_bounces, engagement, cta_clicks, exit_pages):
    advice = []
    clicked_pages = {r["page_path"] for r in cta_clicks}

    for row in page_bounces:
        page = row["entry_page"]
        rate = row["bounce_rate"]
        sessions = row["total_sessions"]
        bounced = row["bounced_sessions"]
        if sessions < 10:
            continue
        has_cta = page in clicked_pages
        if page in ("/", "/index.html") and rate > 60:
            msg = f"Your homepage has a {rate}% bounce rate ({bounced}/{sessions} sessions)."
            if has_cta:
                msg += " CTAs are getting clicks but visitors still leave. Consider stronger above-the-fold content or featured services."
            else:
                msg += " Consider adding a stronger call-to-action above the fold, or feature your most popular services more prominently."
            advice.append({"severity": "high", "page": page, "message": msg})
        elif "/services/" in page and rate > 70:
            msg = f"{page} has a {rate}% bounce rate ({bounced}/{sessions} entry sessions)."
            if has_cta:
                msg += " The page gets CTA clicks from internal visitors but direct-landing visitors leave. Consider improving the page intro for search visitors."
            else:
                msg += " Consider adding pricing info, related services, or a prominent 'Get a Quote' button."
            advice.append({"severity": "high", "page": page, "message": msg})
        elif "/locations/" in page and rate > 65:
            advice.append({"severity": "medium", "page": page,
                "message": f"{page} loses {rate}% of entry visitors ({bounced}/{sessions}). Add local testimonials, a map, or a direct booking link to keep them engaged."})
        elif "/blog/" in page and rate > 80:
            advice.append({"severity": "medium", "page": page,
                "message": f"{page} has a {rate}% bounce rate. Add internal links to your services and a CTA at the end of the post."})
        elif rate > 75:
            advice.append({"severity": "medium", "page": page,
                "message": f"{page} has a {rate}% bounce rate ({bounced}/{sessions} sessions). Review the page content and add clear next steps for visitors."})

    mobile_rate = next((r["bounce_rate"] for r in device_bounces if r["device_type"] == "mobile"), 0)
    desktop_rate = next((r["bounce_rate"] for r in device_bounces if r["device_type"] == "desktop"), 0)
    if mobile_rate > desktop_rate + 15 and mobile_rate > 0:
        advice.append({"severity": "high", "page": "All pages",
            "message": f"Mobile users bounce {round(mobile_rate - desktop_rate, 1)}% more than desktop ({mobile_rate}% vs {desktop_rate}%). Check mobile page speed, button sizes, and overall usability."})

    for row in engagement:
        if row["sample_count"] < 5:
            continue
        if row["avg_scroll_depth"] and row["avg_scroll_depth"] < 40:
            advice.append({"severity": "medium", "page": row["page_path"],
                "message": f"Users only scroll {round(row['avg_scroll_depth'])}% on {row['page_path']}. Move key content and CTAs higher on the page."})
        if row["avg_time_on_page"] and row["avg_time_on_page"] < 10:
            advice.append({"severity": "medium", "page": row["page_path"],
                "message": f"Users spend only {round(row['avg_time_on_page'])}s on {row['page_path']}. The content may not match their search intent."})

    top_entry_pages = {r["entry_page"] for r in page_bounces[:5]}
    for page in top_entry_pages:
        if page not in clicked_pages:
            sessions = next((r["total_sessions"] for r in page_bounces if r["entry_page"] == page), 0)
            if sessions >= 10:
                advice.append({"severity": "high", "page": page,
                    "message": f"{page} receives {sessions} sessions but has zero CTA clicks. Add a prominent call-to-action button."})

    contact_pages = ("/contact.html", "/contact", "/enquiry")
    for row in exit_pages[:5]:
        if row["exit_page"] not in contact_pages and not row["exit_page"].startswith("/admin"):
            advice.append({"severity": "low", "page": row["exit_page"],
                "message": f"Users commonly leave from {row['exit_page']}. Consider adding a 'Get a Quote' link or related content suggestions."})

    severity_order = {"high": 0, "medium": 1, "low": 2}
    advice.sort(key=lambda a: severity_order.get(a["severity"], 3))
    return advice


@app.route("/analytics/bounce")
@login_required
def bounce_analysis():
    end_date = request.args.get("end", datetime.now(timezone.utc).strftime("%Y-%m-%d"))
    start_date = request.args.get(
        "start",
        (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%d"),
    )
    start_ts = f"{start_date}T00:00:00"
    end_ts = f"{end_date}T23:59:59"

    conn = get_analytics_db()
    try:
        page_bounces = conn.execute(
            """SELECT entry_page, total_sessions, bounced_sessions,
                      ROUND(CAST(bounced_sessions AS FLOAT) / total_sessions * 100, 1) as bounce_rate
               FROM (
                   SELECT
                       (SELECT page_path FROM pageviews p2
                        WHERE p2.session_id = sub.session_id
                        ORDER BY p2.created_at ASC LIMIT 1) as entry_page,
                       COUNT(*) as total_sessions,
                       SUM(CASE WHEN pv_count = 1 AND has_clicks = 0 THEN 1 ELSE 0 END) as bounced_sessions
                   FROM (
                       SELECT session_id, COUNT(*) as pv_count,
                              COALESCE((SELECT COUNT(*) FROM page_events pe
                                        WHERE pe.session_id = pv.session_id
                                        AND pe.event_type = 'click'), 0) AS has_clicks
                       FROM pageviews pv WHERE pv.created_at BETWEEN ? AND ?
                       GROUP BY session_id
                   ) sub
                   GROUP BY entry_page
               )
               WHERE total_sessions >= 1
               ORDER BY total_sessions DESC LIMIT 20""",
            (start_ts, end_ts),
        ).fetchall()

        exit_pages = conn.execute(
            """SELECT exit_page, COUNT(*) as exit_count
               FROM (
                   SELECT
                       (SELECT page_path FROM pageviews p2
                        WHERE p2.session_id = sub.session_id
                        ORDER BY p2.created_at DESC LIMIT 1) as exit_page
                   FROM (
                       SELECT session_id
                       FROM pageviews WHERE created_at BETWEEN ? AND ?
                       GROUP BY session_id HAVING COUNT(*) > 1
                   ) sub
               )
               GROUP BY exit_page ORDER BY exit_count DESC LIMIT 20""",
            (start_ts, end_ts),
        ).fetchall()

        flow_rows = conn.execute(
            """SELECT session_id, page_path
               FROM pageviews
               WHERE created_at BETWEEN ? AND ?
               AND session_id IN (
                   SELECT session_id FROM pageviews
                   WHERE created_at BETWEEN ? AND ?
                   GROUP BY session_id HAVING COUNT(*) > 1
                   LIMIT 500
               )
               ORDER BY session_id, created_at""",
            (start_ts, end_ts, start_ts, end_ts),
        ).fetchall()

        flow_counter = Counter()
        current_session = None
        current_path = []
        for row in flow_rows:
            if row["session_id"] != current_session:
                if current_path and len(current_path) > 1:
                    path_key = " \u2192 ".join(current_path[:5])
                    flow_counter[path_key] += 1
                current_session = row["session_id"]
                current_path = []
            if not current_path or current_path[-1] != row["page_path"]:
                current_path.append(row["page_path"])
        if current_path and len(current_path) > 1:
            path_key = " \u2192 ".join(current_path[:5])
            flow_counter[path_key] += 1
        user_flows = [{"path": k, "count": v} for k, v in flow_counter.most_common(15)]

        engagement = conn.execute(
            """SELECT page_path,
                      AVG(json_extract(event_value, '$.d')) as avg_scroll_depth,
                      AVG(json_extract(event_value, '$.s')) as avg_time_on_page,
                      COUNT(*) as sample_count
               FROM page_events
               WHERE event_type = 'eng' AND created_at BETWEEN ? AND ?
               GROUP BY page_path
               ORDER BY sample_count DESC""",
            (start_ts, end_ts),
        ).fetchall()

        cta_clicks = conn.execute(
            """SELECT page_path, event_value as cta_label, COUNT(*) as clicks
               FROM page_events
               WHERE event_type = 'click' AND created_at BETWEEN ? AND ?
               GROUP BY page_path, event_value
               ORDER BY clicks DESC LIMIT 30""",
            (start_ts, end_ts),
        ).fetchall()

        device_bounces = conn.execute(
            """SELECT device_type,
                      COUNT(*) as sessions,
                      SUM(CASE WHEN pv_count = 1 AND has_clicks = 0 THEN 1 ELSE 0 END) as bounced,
                      ROUND(CAST(SUM(CASE WHEN pv_count = 1 AND has_clicks = 0 THEN 1 ELSE 0 END) AS FLOAT) /
                            NULLIF(COUNT(*), 0) * 100, 1) as bounce_rate
               FROM (
                   SELECT session_id, COUNT(*) as pv_count,
                          (SELECT device_type FROM pageviews p2
                           WHERE p2.session_id = p1.session_id LIMIT 1) as device_type,
                          COALESCE((SELECT COUNT(*) FROM page_events pe
                                    WHERE pe.session_id = p1.session_id
                                    AND pe.event_type = 'click'), 0) AS has_clicks
                   FROM pageviews p1 WHERE created_at BETWEEN ? AND ?
                   GROUP BY session_id
               )
               GROUP BY device_type ORDER BY sessions DESC""",
            (start_ts, end_ts),
        ).fetchall()

        overall_bounce = conn.execute(
            """SELECT COALESCE(
                   CAST(SUM(CASE WHEN pv_count = 1 AND has_clicks = 0 THEN 1 ELSE 0 END) AS FLOAT) /
                   NULLIF(COUNT(*), 0) * 100, 0
               ) AS bounce_rate, COUNT(*) as total_sessions
               FROM (SELECT pv.session_id, COUNT(*) AS pv_count,
                            COALESCE((SELECT COUNT(*) FROM page_events pe
                                      WHERE pe.session_id = pv.session_id
                                      AND pe.event_type = 'click'), 0) AS has_clicks
                     FROM pageviews pv WHERE pv.created_at BETWEEN ? AND ?
                     GROUP BY pv.session_id)""",
            (start_ts, end_ts),
        ).fetchone()
    finally:
        conn.close()

    advice = generate_bounce_advice(page_bounces, device_bounces, engagement, cta_clicks, exit_pages)

    return render_template(
        "bounce-analysis.html",
        start_date=start_date,
        end_date=end_date,
        page_bounces=page_bounces,
        exit_pages=exit_pages,
        user_flows=user_flows,
        engagement=engagement,
        cta_clicks=cta_clicks,
        device_bounces=device_bounces,
        overall_bounce=round(overall_bounce["bounce_rate"], 1),
        total_sessions=overall_bounce["total_sessions"],
        advice=advice,
        active_tab="bounce",
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        users = load_users()

        if username in users and check_password_hash(users[username], password):
            session["logged_in"] = True
            session["username"] = username
            return redirect(url_for("dashboard"))

        flash("Invalid username or password", "error")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    products = load_products()
    for product in products:
        product["info"] = get_image_info(product["image"])
    return render_template("dashboard.html", products=products)


@app.route("/upload/<product_id>", methods=["POST"])
@login_required
def upload_image(product_id):
    products = load_products()
    product = next((p for p in products if p["id"] == product_id), None)

    if not product:
        flash("Product not found", "error")
        return redirect(url_for("dashboard"))

    if "image" not in request.files:
        flash("No file selected", "error")
        return redirect(url_for("dashboard"))

    file = request.files["image"]
    if file.filename == "":
        flash("No file selected", "error")
        return redirect(url_for("dashboard"))

    if not allowed_file(file.filename):
        flash(f"Invalid file type. Allowed: {', '.join(ALLOWED_EXTENSIONS)}", "error")
        return redirect(url_for("dashboard"))

    tmp_path = IMAGES_DIR / f"_tmp_{secure_filename(file.filename)}"
    output_path = IMAGES_DIR / product["image"]

    try:
        file.save(str(tmp_path))
        new_size = optimize_image(tmp_path, output_path)
        update_html_image_dimensions(product, new_size[0], new_size[1])

        info = get_image_info(product["image"])
        flash(
            f"Image updated for {product['name']} — "
            f"{info['width']}x{info['height']}, {info['size_kb']}KB",
            "success",
        )
    except Exception as e:
        flash(f"Error processing image: {e}", "error")
    finally:
        if tmp_path.exists():
            tmp_path.unlink()

    return redirect(url_for("dashboard"))


@app.route("/product-settings/<product_id>")
@login_required
def product_settings(product_id):
    products = load_products()
    product = next((p for p in products if p["id"] == product_id), None)
    if not product:
        flash("Product not found", "error")
        return redirect(url_for("dashboard"))
    product["info"] = get_image_info(product["image"])
    for feat in product.get("features", []):
        if feat.get("image"):
            feat["info"] = get_image_info("features/" + feat["image"])
        else:
            feat["info"] = {"exists": False, "size_kb": 0, "width": 0, "height": 0}
        if feat.get("video"):
            vid_path = FEATURES_DIR / feat["video"]
            feat["video_info"] = {
                "exists": vid_path.exists(),
                "size_kb": round(vid_path.stat().st_size / 1024) if vid_path.exists() else 0,
                "filename": feat["video"],
            }
        else:
            feat["video_info"] = {"exists": False, "size_kb": 0, "filename": ""}
    return render_template("product-settings.html", product=product)


@app.route("/product-settings/<product_id>/upload-hero", methods=["POST"])
@login_required
def upload_hero_image(product_id):
    products = load_products()
    product = next((p for p in products if p["id"] == product_id), None)
    if not product:
        flash("Product not found", "error")
        return redirect(url_for("dashboard"))

    if "image" not in request.files or request.files["image"].filename == "":
        flash("No file selected", "error")
        return redirect(url_for("product_settings", product_id=product_id))

    file = request.files["image"]
    if not allowed_file(file.filename):
        flash(f"Invalid file type. Allowed: {', '.join(ALLOWED_EXTENSIONS)}", "error")
        return redirect(url_for("product_settings", product_id=product_id))

    tmp_path = IMAGES_DIR / f"_tmp_{secure_filename(file.filename)}"
    output_path = IMAGES_DIR / product["image"]
    try:
        file.save(str(tmp_path))
        new_size = optimize_image(tmp_path, output_path)
        update_html_image_dimensions(product, new_size[0], new_size[1])
        info = get_image_info(product["image"])
        flash(
            f"Hero image updated — {info['width']}x{info['height']}, {info['size_kb']}KB",
            "success",
        )
    except Exception as e:
        flash(f"Error processing image: {e}", "error")
    finally:
        if tmp_path.exists():
            tmp_path.unlink()

    return redirect(url_for("product_settings", product_id=product_id))


@app.route("/product-settings/<product_id>/speed", methods=["POST"])
@login_required
def save_carousel_speed(product_id):
    products = load_products()
    product = next((p for p in products if p["id"] == product_id), None)
    if not product:
        flash("Product not found", "error")
        return redirect(url_for("dashboard"))
    try:
        speed = int(request.form.get("speed", 10))
        speed = max(3, min(30, speed))
    except (ValueError, TypeError):
        speed = 10
    product["carousel_speed"] = speed
    save_products(products)
    slide = request.form.get("slide", "0")
    flash(f"Carousel speed set to {speed} seconds", "success")
    return redirect(url_for("product_settings", product_id=product_id, slide=slide))


@app.route("/product-settings/<product_id>/feature", methods=["POST"])
@login_required
def save_feature(product_id):
    products = load_products()
    product = next((p for p in products if p["id"] == product_id), None)
    if not product:
        flash("Product not found", "error")
        return redirect(url_for("dashboard"))

    feature_id = request.form.get("feature_id", "").strip()
    title = request.form.get("title", "").strip()
    description = request.form.get("description", "").strip()
    media_type = request.form.get("media_type", "image").strip()
    slide = request.form.get("slide", "0")

    if media_type not in ("image", "video"):
        media_type = "image"

    if not title or not description:
        flash("Title and description are required", "error")
        return redirect(url_for("product_settings", product_id=product_id, slide=slide))

    if "features" not in product:
        product["features"] = []

    if feature_id:
        feat = next((f for f in product["features"] if f["id"] == feature_id), None)
        if feat:
            feat["title"] = title
            feat["description"] = description
            feat["media_type"] = media_type
            flash(f"Feature '{title}' updated", "success")
        else:
            flash("Feature not found", "error")
    else:
        new_id = secrets.token_hex(6)
        product["features"].append({
            "id": new_id,
            "title": title,
            "description": description,
            "image": "",
            "video": "",
            "media_type": media_type,
        })
        flash(f"Feature '{title}' added", "success")
        slide = str(len(product["features"]) - 1)

    save_products(products)
    return redirect(url_for("product_settings", product_id=product_id, slide=slide))


@app.route("/product-settings/<product_id>/feature/upload", methods=["POST"])
@login_required
def upload_feature_image(product_id):
    products = load_products()
    product = next((p for p in products if p["id"] == product_id), None)
    if not product:
        flash("Product not found", "error")
        return redirect(url_for("dashboard"))

    feature_id = request.form.get("feature_id", "")
    slide = request.form.get("slide", "0")
    feat = next((f for f in product.get("features", []) if f["id"] == feature_id), None)
    if not feat:
        flash("Feature not found", "error")
        return redirect(url_for("product_settings", product_id=product_id))

    if "image" not in request.files or request.files["image"].filename == "":
        flash("No file selected", "error")
        return redirect(url_for("product_settings", product_id=product_id, slide=slide))

    file = request.files["image"]
    app.logger.warning("UPLOAD DEBUG feature: filename=%r, ext=%r", file.filename, file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else "NO_DOT")
    if not allowed_file(file.filename):
        app.logger.warning("UPLOAD DEBUG feature: REJECTED %r", file.filename)
        flash(f"Invalid file type. Allowed: {', '.join(ALLOWED_EXTENSIONS)}", "error")
        return redirect(url_for("product_settings", product_id=product_id, slide=slide))

    filename = f"{product_id}_{feature_id}.webp"
    tmp_path = FEATURES_DIR / f"_tmp_{secure_filename(file.filename)}"
    output_path = FEATURES_DIR / filename

    try:
        file.save(str(tmp_path))
        optimize_image(tmp_path, output_path, max_width=800, quality=85)
        feat["image"] = filename
        save_products(products)
        flash(f"Feature image uploaded for '{feat['title']}'", "success")
    except Exception as e:
        flash(f"Error processing image: {e}", "error")
    finally:
        if tmp_path.exists():
            tmp_path.unlink()

    return redirect(url_for("product_settings", product_id=product_id, slide=slide))


@app.route("/product-settings/<product_id>/feature/upload-video", methods=["POST"])
@login_required
def upload_feature_video(product_id):
    products = load_products()
    product = next((p for p in products if p["id"] == product_id), None)
    if not product:
        flash("Product not found", "error")
        return redirect(url_for("dashboard"))

    feature_id = request.form.get("feature_id", "")
    slide = request.form.get("slide", "0")
    feat = next((f for f in product.get("features", []) if f["id"] == feature_id), None)
    if not feat:
        flash("Feature not found", "error")
        return redirect(url_for("product_settings", product_id=product_id))

    if "video" not in request.files or request.files["video"].filename == "":
        flash("No video file selected", "error")
        return redirect(url_for("product_settings", product_id=product_id, slide=slide))

    file = request.files["video"]
    if not allowed_video(file.filename):
        flash(f"Invalid video type. Allowed: {', '.join(ALLOWED_VIDEO_EXTENSIONS)}", "error")
        return redirect(url_for("product_settings", product_id=product_id, slide=slide))

    ext = file.filename.rsplit(".", 1)[1].lower()
    filename = f"{product_id}_{feature_id}.{ext}"
    output_path = FEATURES_DIR / filename

    try:
        file.save(str(output_path))
        feat["video"] = filename
        feat["media_type"] = "video"
        save_products(products)
        size_kb = round(output_path.stat().st_size / 1024)
        flash(f"Video uploaded for '{feat['title']}' ({size_kb}KB)", "success")
    except Exception as e:
        flash(f"Error saving video: {e}", "error")

    return redirect(url_for("product_settings", product_id=product_id, slide=slide))


@app.route("/product-settings/<product_id>/feature/delete", methods=["POST"])
@login_required
def delete_feature(product_id):
    products = load_products()
    product = next((p for p in products if p["id"] == product_id), None)
    if not product:
        flash("Product not found", "error")
        return redirect(url_for("dashboard"))

    feature_id = request.form.get("feature_id", "")
    features = product.get("features", [])
    feat = next((f for f in features if f["id"] == feature_id), None)
    if not feat:
        flash("Feature not found", "error")
        return redirect(url_for("product_settings", product_id=product_id))

    if feat.get("image"):
        img_path = FEATURES_DIR / feat["image"]
        if img_path.exists():
            img_path.unlink()
    if feat.get("video"):
        vid_path = FEATURES_DIR / feat["video"]
        if vid_path.exists():
            vid_path.unlink()

    product["features"] = [f for f in features if f["id"] != feature_id]
    save_products(products)
    flash(f"Feature '{feat['title']}' deleted", "success")
    return redirect(url_for("product_settings", product_id=product_id))


@app.route("/product-settings/<product_id>/feature/reorder", methods=["POST"])
@login_required
def reorder_features(product_id):
    products = load_products()
    product = next((p for p in products if p["id"] == product_id), None)
    if not product:
        return jsonify({"success": False, "error": "Product not found"}), 404

    data = request.get_json(silent=True)
    if not data or "order" not in data:
        return jsonify({"success": False, "error": "Invalid request"}), 400

    order = data["order"]
    features = product.get("features", [])
    feat_map = {f["id"]: f for f in features}
    reordered = [feat_map[fid] for fid in order if fid in feat_map]
    product["features"] = reordered
    save_products(products)
    return jsonify({"success": True})


@app.route("/api/features/<product_id>")
def api_features(product_id):
    products = load_products()
    product = next((p for p in products if p["id"] == product_id), None)
    if not product:
        return jsonify({"features": []})
    features = []
    for f in product.get("features", []):
        media_type = f.get("media_type", "image")
        has_media = f.get("image") if media_type == "image" else f.get("video")
        if f.get("title") and has_media:
            feat_data = {
                "id": f["id"],
                "title": f["title"],
                "description": f.get("description", ""),
                "media_type": media_type,
            }
            if media_type == "video" and f.get("video"):
                feat_data["video"] = f"/images/features/{f['video']}"
                if f.get("image"):
                    feat_data["image"] = f"/images/features/{f['image']}"
            else:
                feat_data["image"] = f"/images/features/{f['image']}"
            features.append(feat_data)
    speed = product.get("carousel_speed", 10)
    return jsonify({"features": features, "speed": speed})


# ---------------------------------------------------------------------------
# Page Images management (wedding / corporate page images)
# ---------------------------------------------------------------------------

PAGE_CONFIG_FILE = ADMIN_DIR / "page-config.json"
PAGE_IMAGES_DIR = IMAGES_DIR / "pages"
PAGE_IMAGES_DIR.mkdir(exist_ok=True)


def load_page_config():
    if PAGE_CONFIG_FILE.exists():
        return json.loads(PAGE_CONFIG_FILE.read_text())
    return {}


def save_page_config(config):
    PAGE_CONFIG_FILE.write_text(json.dumps(config, indent=2))


@app.route("/page-images")
@login_required
def page_images():
    config = load_page_config()
    products = load_products()
    product_map = {p["id"]: p["name"] for p in products}
    page_key = request.args.get("page", "wedding-photo-booth-hire.html")
    if page_key not in config:
        page_key = next(iter(config), "")
    page_data = config.get(page_key, {})
    for section in page_data.get("sections", []):
        section["product_name"] = product_map.get(section["product_id"], section["product_id"])
        img = section.get("image", "")
        if img and (PAGE_IMAGES_DIR / img).exists():
            section["info"] = get_image_info("pages/" + img)
        elif img:
            section["info"] = get_image_info(img)
        else:
            section["info"] = {"exists": False, "size_kb": 0, "width": 0, "height": 0}
    hero = page_data.get("hero_image", "")
    if hero and (PAGE_IMAGES_DIR / hero).exists():
        hero_info = get_image_info("pages/" + hero)
    elif hero:
        hero_info = get_image_info(hero)
    else:
        hero_info = {"exists": False, "size_kb": 0, "width": 0, "height": 0}
    return render_template(
        "page-images.html",
        pages=config,
        current_page=page_key,
        page_data=page_data,
        hero_info=hero_info,
        product_map=product_map,
    )


@app.route("/page-images/upload-hero", methods=["POST"])
@login_required
def upload_page_hero():
    config = load_page_config()
    page_key = request.form.get("page_key", "")
    if page_key not in config:
        flash("Page not found", "error")
        return redirect(url_for("page_images"))

    if "image" not in request.files or request.files["image"].filename == "":
        flash("No file selected", "error")
        return redirect(url_for("page_images", page=page_key))

    file = request.files["image"]
    if not allowed_file(file.filename):
        flash(f"Invalid file type. Allowed: {', '.join(ALLOWED_EXTENSIONS)}", "error")
        return redirect(url_for("page_images", page=page_key))

    safe_page = page_key.replace(".html", "").replace("/", "-")
    output_name = f"{safe_page}_hero.webp"
    tmp_path = PAGE_IMAGES_DIR / f"_tmp_{secure_filename(file.filename)}"
    output_path = PAGE_IMAGES_DIR / output_name

    try:
        file.save(str(tmp_path))
        new_size = optimize_image(tmp_path, output_path)
        config[page_key]["hero_image"] = output_name
        save_page_config(config)
        flash(f"Hero image updated — {new_size[0]}x{new_size[1]}", "success")
    except Exception as e:
        flash(f"Error processing image: {e}", "error")
    finally:
        if tmp_path.exists():
            tmp_path.unlink()

    return redirect(url_for("page_images", page=page_key))


@app.route("/page-images/upload-section", methods=["POST"])
@login_required
def upload_page_section():
    config = load_page_config()
    page_key = request.form.get("page_key", "")
    product_id = request.form.get("product_id", "")

    if page_key not in config:
        flash("Page not found", "error")
        return redirect(url_for("page_images"))

    section = next(
        (s for s in config[page_key].get("sections", []) if s["product_id"] == product_id),
        None,
    )
    if not section:
        flash("Section not found", "error")
        return redirect(url_for("page_images", page=page_key))

    if "image" not in request.files or request.files["image"].filename == "":
        flash("No file selected", "error")
        return redirect(url_for("page_images", page=page_key))

    file = request.files["image"]
    if not allowed_file(file.filename):
        flash(f"Invalid file type. Allowed: {', '.join(ALLOWED_EXTENSIONS)}", "error")
        return redirect(url_for("page_images", page=page_key))

    safe_page = page_key.replace(".html", "").replace("/", "-")
    output_name = f"{safe_page}_{product_id}.webp"
    tmp_path = PAGE_IMAGES_DIR / f"_tmp_{secure_filename(file.filename)}"
    output_path = PAGE_IMAGES_DIR / output_name

    try:
        file.save(str(tmp_path))
        new_size = optimize_image(tmp_path, output_path)
        section["image"] = output_name
        save_page_config(config)
        flash(f"Image updated for {product_id} — {new_size[0]}x{new_size[1]}", "success")
    except Exception as e:
        flash(f"Error processing image: {e}", "error")
    finally:
        if tmp_path.exists():
            tmp_path.unlink()

    return redirect(url_for("page_images", page=page_key))


@app.route("/api/page-config/<path:page_name>")
def api_page_config(page_name):
    config = load_page_config()
    page_data = config.get(page_name, {})
    if not page_data:
        return jsonify({})

    hero = page_data.get("hero_image", "")
    hero_path = (
        f"/images/pages/{hero}" if hero and (PAGE_IMAGES_DIR / hero).exists()
        else f"/images/{hero}"
    )

    sections = {}
    for s in page_data.get("sections", []):
        img = s.get("image", "")
        if not img:
            continue
        img_path = (
            f"/images/pages/{img}" if (PAGE_IMAGES_DIR / img).exists()
            else f"/images/{img}"
        )
        sections[s["product_id"]] = {"image": img_path}

    return jsonify({"hero_image": hero_path, "sections": sections})


@app.route("/settings")
@login_required
def settings():
    users = load_users()
    usernames = sorted(users.keys())
    return render_template(
        "settings.html",
        usernames=usernames,
        current_user=session.get("username"),
    )


@app.route("/settings/change-password", methods=["POST"])
@login_required
def change_password():
    current = request.form.get("current_password", "")
    new_pw = request.form.get("new_password", "")
    confirm = request.form.get("confirm_password", "")

    if not new_pw or len(new_pw) < 8:
        flash("Password must be at least 8 characters", "error")
        return redirect(url_for("settings"))

    if new_pw != confirm:
        flash("Passwords do not match", "error")
        return redirect(url_for("settings"))

    users = load_users()
    username = session.get("username", "admin")

    if username not in users or not check_password_hash(users[username], current):
        flash("Current password is incorrect", "error")
        return redirect(url_for("settings"))

    users[username] = generate_password_hash(new_pw)
    USERS_FILE.write_text(json.dumps(users, indent=2))
    flash("Password updated successfully", "success")
    return redirect(url_for("settings"))


@app.route("/settings/add-user", methods=["POST"])
@login_required
def add_user():
    username = request.form.get("username", "").strip().lower()
    password = request.form.get("password", "")
    confirm = request.form.get("confirm_password", "")

    if not username or len(username) < 3:
        flash("Username must be at least 3 characters", "error")
        return redirect(url_for("settings"))

    if not re.match(r"^[a-z0-9_.@+-]+$", username):
        flash("Username contains invalid characters", "error")
        return redirect(url_for("settings"))

    if not password or len(password) < 8:
        flash("Password must be at least 8 characters", "error")
        return redirect(url_for("settings"))

    if password != confirm:
        flash("Passwords do not match", "error")
        return redirect(url_for("settings"))

    users = load_users()
    if username in users:
        flash(f"User '{username}' already exists", "error")
        return redirect(url_for("settings"))

    users[username] = generate_password_hash(password)
    USERS_FILE.write_text(json.dumps(users, indent=2))
    flash(f"User '{username}' created successfully", "success")
    return redirect(url_for("settings"))


@app.route("/settings/delete-user", methods=["POST"])
@login_required
def delete_user():
    username = request.form.get("username", "")
    current_user = session.get("username")

    if username == current_user:
        flash("You cannot delete your own account", "error")
        return redirect(url_for("settings"))

    users = load_users()
    if username not in users:
        flash(f"User '{username}' not found", "error")
        return redirect(url_for("settings"))

    if len(users) <= 1:
        flash("Cannot delete the last remaining user", "error")
        return redirect(url_for("settings"))

    del users[username]
    USERS_FILE.write_text(json.dumps(users, indent=2))
    flash(f"User '{username}' deleted", "success")
    return redirect(url_for("settings"))


def load_enquiries():
    if not ENQUIRIES_FILE.exists():
        ENQUIRIES_FILE.write_text("[]")
    return json.loads(ENQUIRIES_FILE.read_text())


def save_enquiry(data):
    enquiries = load_enquiries()
    enquiry = {
        "id": secrets.token_hex(8),
        "name": data.get("name", "").strip(),
        "email": data.get("email", "").strip(),
        "phone": data.get("phone", "").strip(),
        "event_date": data.get("event_date", "").strip(),
        "event_type": data.get("event_type", "").strip(),
        "booth_type": data.get("booth_type", "").strip(),
        "venue": data.get("venue", "").strip(),
        "venue_full_address": data.get("venue_full_address", "").strip(),
        # False only when the customer ticked "I don't know the venue yet"
        "venue_known": data.get("venue_known") is not False,
        "partner_name": data.get("partner_name", "").strip(),
        "found_us": data.get("found_us", "").strip(),
        "message": data.get("message", "").strip(),
        "gclid": (data.get("gclid", "") or "").strip(),
        "submitted_at": datetime.now(timezone.utc).isoformat(),
        "read": False,
    }
    enquiries.insert(0, enquiry)
    ENQUIRIES_FILE.write_text(json.dumps(enquiries, indent=2))
    return enquiry


def load_spam():
    if not SPAM_FILE.exists():
        SPAM_FILE.write_text("[]")
    return json.loads(SPAM_FILE.read_text())


def save_spam(data, reason):
    spam_entries = load_spam()
    entry = {
        "id": secrets.token_hex(8),
        "name": data.get("name", "").strip(),
        "email": data.get("email", "").strip(),
        "phone": data.get("phone", "").strip(),
        "event_date": data.get("event_date", "").strip(),
        "event_type": data.get("event_type", "").strip(),
        "booth_type": data.get("booth_type", "").strip(),
        "venue": data.get("venue", "").strip(),
        "venue_full_address": data.get("venue_full_address", "").strip(),
        "message": data.get("message", "").strip(),
        "submitted_at": datetime.now(timezone.utc).isoformat(),
        "blocked_reason": reason,
    }
    spam_entries.insert(0, entry)
    # Keep max 100 spam entries to avoid unbounded growth
    spam_entries = spam_entries[:100]
    SPAM_FILE.write_text(json.dumps(spam_entries, indent=2))
    return entry


BOOKINGS_JSON_PATH = "/root/Checkout/bookings.json"

def get_bookings_on_date(event_date):
    if not event_date:
        return []
    try:
        with open(BOOKINGS_JSON_PATH) as f:
            bookings = json.load(f)
    except Exception as e:
        logging.warning(f"Could not load bookings.json: {e}")
        return []
    return [b for b in bookings if b.get("event_date") == event_date]


def _post_json(url, payload, timeout=10):
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _alert_admin(title, body):
    """Best-effort push alert to the checkout app (admin's phone)."""
    try:
        _post_json(
            os.environ.get("CHECKOUT_ALERT_URL", "http://127.0.0.1:5000/api/push/alert"),
            {"title": title, "body": body, "url": "/backend"},
            timeout=8,
        )
    except Exception as e:
        logging.error("Alert push failed: %s", e)


def send_enquiry_email(enquiry):
    """Fan out a new enquiry to:
      1) responses-integration -> Gmail draft (info@photoboothguys.ie Drafts)
      2) checkout app /api/enquiries -> phone push notification
    If either step fails, send a warning push so the admin is alerted.
    """
    draft_endpoint = os.environ.get(
        "ENQUIRY_DRAFT_URL",
        "http://127.0.0.1:3002/api/create-enquiry-draft",
    )
    checkout_endpoint = os.environ.get(
        "CHECKOUT_ENQUIRY_URL",
        "http://127.0.0.1:5000/api/enquiries",
    )

    draft_payload = {
        "name": enquiry.get("name", ""),
        "email": enquiry.get("email", ""),
        "phone": enquiry.get("phone", ""),
        "event_date": enquiry.get("event_date", ""),
        "event_type": enquiry.get("event_type", ""),
        "booth_type": enquiry.get("booth_type", ""),
        "venue": enquiry.get("venue", ""),
        "venue_full_address": enquiry.get("venue_full_address", ""),
        "partner_name": enquiry.get("partner_name", ""),
        "found_us": enquiry.get("found_us", ""),
        "message": enquiry.get("message", ""),
    }
    checkout_payload = {
        "data": {
            "Name": enquiry.get("name", ""),
            "Email": enquiry.get("email", ""),
            "Phone Number": enquiry.get("phone", ""),
            "Event Date": enquiry.get("event_date", ""),
            "Venue": enquiry.get("venue_full_address") or enquiry.get("venue", ""),
            "Venue Known": enquiry.get("venue_known", True),
            "Booking Type": enquiry.get("event_type", ""),
            "Product": enquiry.get("booth_type", ""),
            "Message": enquiry.get("message", ""),
            "Found Us": enquiry.get("found_us", "") or "Website Contact Form",
            "Source": "Website Contact Form",
            "Partners": enquiry.get("partner_name", ""),
            "Submission Date": enquiry.get("submitted_at", ""),
            "Gclid": enquiry.get("gclid", ""),
        }
    }

    draft_ok = False
    draft_info = {}
    try:
        body = _post_json(draft_endpoint, draft_payload, timeout=15)
        draft_ok = True
        try:
            parsed = json.loads(body)
            if isinstance(parsed, dict):
                draft_info = parsed
        except (ValueError, TypeError):
            pass
        logging.info("Enquiry notification sent: %s", body)
    except Exception as e:
        logging.error("Failed to send enquiry notification: %s", e)

    # Pass the Gmail thread of the notification email through to Checkout so
    # its AI gate can park a reply draft on the same thread (bridge endpoint
    # /api/create-reply-draft on :3002). Missing values just mean no draft.
    if draft_info.get("threadId"):
        checkout_payload["data"]["Gmail Thread Id"] = draft_info.get("threadId", "")
        checkout_payload["data"]["Gmail Message Id"] = draft_info.get("messageId", "")
        checkout_payload["data"]["Gmail Rfc Message Id"] = draft_info.get("rfcMessageId", "") or ""
        checkout_payload["data"]["Notification Subject"] = draft_info.get("subject", "")

    checkout_ok = False
    try:
        body = _post_json(checkout_endpoint, checkout_payload, timeout=10)
        checkout_ok = True
        logging.info("Enquiry forwarded to checkout: %s", body)
    except Exception as e:
        logging.error("Failed to forward enquiry to checkout: %s", e)

    if not (draft_ok and checkout_ok):
        broken = []
        if not draft_ok:
            broken.append("Gmail draft")
        if not checkout_ok:
            broken.append("checkout forward")
        _alert_admin(
            "Enquiry pipeline issue",
            f"{enquiry.get('name','?')} ({enquiry.get('email','?')}) — failed: {', '.join(broken)}. Saved in admin only.",
        )


# --- Spam protection ---
_enquiry_rate_limit = {}  # {ip: [timestamp, ...]}
RATE_LIMIT_MAX = 3
RATE_LIMIT_WINDOW = 3600  # 1 hour

SPAM_KEYWORDS = [
    "keyword placements", "premium keyword", "search terms",
    "guaranteed traffic", "seo", "backlink", "rank your",
    "traffic projections", "secure them before",
    "check availability", "competitors do",
    "marketing campaign", "link building",
]


def _is_spam(data):
    """Check multiple signals. Returns reason string if spam, None if clean."""
    # 1. Honeypot field filled
    if data.get("website", "").strip():
        logging.info("Spam blocked: honeypot field filled")
        return "Honeypot field filled"

    # 2. Time-based check - reject if submitted in under 3 seconds
    token = data.get("form_token", "")
    if token:
        try:
            load_time_ms = int(base64.b64decode(token).decode())
            elapsed_s = (time.time() * 1000 - load_time_ms) / 1000
            # load_time_ms comes from the visitor's own device clock, so a phone
            # running ahead of the server produces a negative elapsed time. That is
            # clock skew, not a bot - fail open, because blocking here silently
            # discards a real enquiry while still showing the customer a success
            # message. (Cost us at least 3 genuine leads before this was fixed.)
            if elapsed_s < 0:
                logging.warning(
                    "Enquiry form clock skew: elapsed %.1fs (device clock ahead of server) - allowing",
                    elapsed_s,
                )
            elif elapsed_s < 3:
                logging.info("Spam blocked: form submitted in %.1fs", elapsed_s)
                return "Submitted too fast (%.1fs)" % elapsed_s
        except (ValueError, Exception):
            logging.info("Spam blocked: invalid form token")
            return "Invalid form token"
    else:
        logging.info("Spam blocked: missing form token")
        return "Missing form token"

    # 3. Event date sanity check - reject dates more than 3 years out
    event_date = data.get("event_date", "").strip()
    if event_date:
        try:
            parsed = datetime.strptime(event_date, "%Y-%m-%d")
            max_date = datetime.now() + timedelta(days=3 * 365)
            if parsed > max_date:
                logging.info("Spam blocked: event date too far in future: %s", event_date)
                return "Event date too far in future (%s)" % event_date
        except ValueError:
            pass

    # 4. Spam keyword detection in message
    message = data.get("message", "").lower()
    matches = sum(1 for kw in SPAM_KEYWORDS if kw in message)
    if matches >= 2:
        logging.info("Spam blocked: %d spam keywords found in message", matches)
        return "Spam keywords detected (%d matches)" % matches

    return None


def _check_rate_limit(ip):
    """Return True if rate limited."""
    now = time.time()
    timestamps = _enquiry_rate_limit.get(ip, [])
    timestamps = [t for t in timestamps if now - t < RATE_LIMIT_WINDOW]
    if len(timestamps) >= RATE_LIMIT_MAX:
        return True
    timestamps.append(now)
    _enquiry_rate_limit[ip] = timestamps
    return False



@app.route("/health")
def health():
    """Liveness probe for monitoring/watchdog — exercises the gunicorn worker."""
    return jsonify({"ok": True})


@app.route("/enquiry", methods=["POST"])
def receive_enquiry():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "error": "Invalid request"}), 400

    # Rate limiting
    client_ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    if client_ip:
        client_ip = client_ip.split(",")[0].strip()
    if _check_rate_limit(client_ip):
        logging.info("Spam blocked: rate limit exceeded for %s", client_ip)
        return jsonify({"success": False, "error": "Too many submissions. Please try again later."}), 429

    # Spam detection - save to spam log, silently accept to not tip off bots
    spam_reason = _is_spam(data)
    if spam_reason:
        save_spam(data, spam_reason)
        return jsonify({"success": True})

    name = data.get("name", "").strip()
    email = data.get("email", "").strip()
    event_type = data.get("event_type", "").strip()

    if not name or not email or not event_type:
        return jsonify({"success": False, "error": "Name, email, and event type are required"}), 400

    if not re.match(r"^[^@]+@[^@]+\.[^@]+$", email):
        return jsonify({"success": False, "error": "Invalid email address"}), 400

    # Telemetry: log when a venue full-address is missing so we can see how often
    # the contact-form fallback fires (Maps script failed, or user picked "venue unknown").
    if not data.get("venue_full_address", "").strip():
        logging.warning(
            "Enquiry without venue_full_address: venue=%r venue_known=%s places_loaded=%s ip=%s",
            data.get("venue", ""),
            data.get("venue_known", None),
            data.get("places_loaded", None),
            client_ip,
        )

    enquiry = save_enquiry(data)
    send_enquiry_email(enquiry)
    return jsonify({"success": True})


@app.route("/maps-key")
def maps_key():
    key = os.environ.get("GOOGLE_MAPS_API_KEY", "")
    return jsonify({"key": key})


@app.route("/enquiries")
@login_required
def enquiries():
    all_enquiries = load_enquiries()
    spam = load_spam()
    unread = sum(1 for e in all_enquiries if not e.get("read"))
    return render_template("enquiries.html", enquiries=all_enquiries, spam=spam, unread_count=unread, active_tab="enquiries")


@app.route("/enquiries/mark-read", methods=["POST"])
@login_required
def mark_enquiry_read():
    enquiry_id = request.form.get("enquiry_id", "")
    all_enquiries = load_enquiries()
    for e in all_enquiries:
        if e["id"] == enquiry_id:
            e["read"] = True
            break
    ENQUIRIES_FILE.write_text(json.dumps(all_enquiries, indent=2))
    return redirect(url_for("enquiries"))


@app.route("/enquiries/delete", methods=["POST"])
@login_required
def delete_enquiry():
    enquiry_id = request.form.get("enquiry_id", "")
    all_enquiries = load_enquiries()
    all_enquiries = [e for e in all_enquiries if e["id"] != enquiry_id]
    ENQUIRIES_FILE.write_text(json.dumps(all_enquiries, indent=2))
    flash("Enquiry deleted", "success")
    return redirect(url_for("enquiries"))


@app.route("/enquiries/spam")
@login_required
def spam_enquiries():
    spam = load_spam()
    all_enquiries = load_enquiries()
    unread = sum(1 for e in all_enquiries if not e.get("read"))
    return render_template("enquiries.html", enquiries=all_enquiries, spam=spam, unread_count=unread, active_tab="spam")


@app.route("/enquiries/spam/restore", methods=["POST"])
@login_required
def restore_spam():
    spam_id = request.form.get("spam_id", "")
    spam = load_spam()
    entry = None
    remaining = []
    for s in spam:
        if s["id"] == spam_id and entry is None:
            entry = s
        else:
            remaining.append(s)
    if entry:
        SPAM_FILE.write_text(json.dumps(remaining, indent=2))
        enquiry = {
            "id": secrets.token_hex(8),
            "name": entry.get("name", ""),
            "email": entry.get("email", ""),
            "phone": entry.get("phone", ""),
            "event_date": entry.get("event_date", ""),
            "event_type": entry.get("event_type", ""),
            "booth_type": entry.get("booth_type", ""),
            "venue": entry.get("venue", ""),
            "message": entry.get("message", ""),
            "submitted_at": entry.get("submitted_at", datetime.now(timezone.utc).isoformat()),
            "read": False,
        }
        enquiries = load_enquiries()
        enquiries.insert(0, enquiry)
        ENQUIRIES_FILE.write_text(json.dumps(enquiries, indent=2))
        flash("Restored to enquiries", "success")
    return redirect(url_for("spam_enquiries"))


@app.route("/enquiries/spam/delete", methods=["POST"])
@login_required
def delete_spam():
    spam_id = request.form.get("spam_id", "")
    spam = load_spam()
    spam = [s for s in spam if s["id"] != spam_id]
    SPAM_FILE.write_text(json.dumps(spam, indent=2))
    flash("Spam entry deleted", "success")
    return redirect(url_for("spam_enquiries"))


@app.route("/enquiries/spam/clear", methods=["POST"])
@login_required
def clear_spam():
    SPAM_FILE.write_text("[]")
    flash("All spam cleared", "success")
    return redirect(url_for("spam_enquiries"))


@app.route("/image-seo")
@login_required
def image_seo():
    scan_dirs = [
        ("", BASE_DIR),
        ("services/", BASE_DIR / "services"),
        ("locations/", BASE_DIR / "locations"),
    ]
    pages_data = []
    total_images = 0
    images_with_alt = 0
    images_missing_alt = 0

    for prefix, scan_dir in scan_dirs:
        if not scan_dir.exists():
            continue
        for html_file in sorted(scan_dir.glob("*.html")):
            rel_path = prefix + html_file.name
            html_content = html_file.read_text()
            img_tags = re.findall(r"<img[^>]*>", html_content, re.IGNORECASE)
            if not img_tags:
                continue
            images = []
            for tag in img_tags:
                src_match = re.search(r'src="([^"]*)"', tag)
                alt_match = re.search(r'alt="([^"]*)"', tag)
                src = src_match.group(1) if src_match else ""
                alt = alt_match.group(1) if alt_match else ""
                has_alt = bool(alt_match and alt.strip())
                total_images += 1
                if has_alt:
                    images_with_alt += 1
                else:
                    images_missing_alt += 1
                images.append({
                    "src": src,
                    "alt": alt,
                    "has_alt": has_alt,
                })
            pages_data.append({
                "page": rel_path,
                "images": images,
            })

    return render_template(
        "image-seo.html",
        pages_data=pages_data,
        total_images=total_images,
        images_with_alt=images_with_alt,
        images_missing_alt=images_missing_alt,
    )


@app.route("/image-seo/update", methods=["POST"])
@login_required
def image_seo_update():
    page = request.form.get("page", "")
    src = request.form.get("src", "")
    old_alt = request.form.get("old_alt", "")
    new_alt = request.form.get("new_alt", "")

    if not page or not src:
        flash("Missing required fields", "error")
        return redirect(url_for("image_seo"))

    filepath = BASE_DIR / page
    if not filepath.exists():
        flash(f"File not found: {page}", "error")
        return redirect(url_for("image_seo"))

    html = filepath.read_text()
    original = html

    escaped_src = re.escape(src)
    escaped_old_alt = re.escape(old_alt)
    pattern = re.compile(
        r'(<img\s[^>]*?src="' + escaped_src + r'"[^>]*?)alt="'
        + escaped_old_alt + r'"',
        re.IGNORECASE,
    )
    html = pattern.sub(r'\1alt="' + new_alt.replace("\\", "\\\\") + '"', html, count=1)

    if html == original:
        pattern2 = re.compile(
            r'(<img\s[^>]*?)alt="' + escaped_old_alt
            + r'"([^>]*?src="' + escaped_src + r'")',
            re.IGNORECASE,
        )
        html = pattern2.sub(
            r'\1alt="' + new_alt.replace("\\", "\\\\") + r'"\2', html, count=1
        )

    if html != original:
        filepath.write_text(html)
        flash(f"Alt text updated for {src} on {page}", "success")
    else:
        flash(f"Could not find matching image tag to update", "error")

    return redirect(url_for("image_seo"))


@app.route("/image-seo/bulk-update", methods=["POST"])
@login_required
def image_seo_bulk_update():
    data = request.get_json()
    if not data or "page" not in data or "updates" not in data:
        return jsonify({"success": False, "error": "Invalid request"}), 400

    page = data["page"]
    updates = data["updates"]

    filepath = BASE_DIR / page
    if not filepath.exists():
        return jsonify({"success": False, "error": f"File not found: {page}"}), 404

    html = filepath.read_text()
    original = html
    changed = 0

    for item in updates:
        src = item.get("src", "")
        old_alt = item.get("old_alt", "")
        new_alt = item.get("new_alt", "")
        if not src or old_alt == new_alt:
            continue

        escaped_src = re.escape(src)
        escaped_old_alt = re.escape(old_alt)
        pattern = re.compile(
            r'(<img\s[^>]*?src="' + escaped_src + r'"[^>]*?)alt="'
            + escaped_old_alt + r'"',
            re.IGNORECASE,
        )
        new_html = pattern.sub(
            r'\1alt="' + new_alt.replace("\\", "\\\\") + '"', html, count=1
        )
        if new_html == html:
            pattern2 = re.compile(
                r'(<img\s[^>]*?)alt="' + escaped_old_alt
                + r'"([^>]*?src="' + escaped_src + r'")',
                re.IGNORECASE,
            )
            new_html = pattern2.sub(
                r'\1alt="' + new_alt.replace("\\", "\\\\") + r'"\2',
                html, count=1,
            )
        if new_html != html:
            html = new_html
            changed += 1

    if html != original:
        filepath.write_text(html)

    return jsonify({"success": True, "changed": changed})


# ── SEO Analysis ─────────────────────────────────────────────────

from seo_analyzer import (
    run_full_analysis, get_git_changes, get_file_at_commit,
    fetch_serp_data, fetch_pagespeed_data,
)

GSC_TOKEN_FILE = ADMIN_DIR / "gsc-token.json"


def _gsc_connected():
    return GSC_TOKEN_FILE.exists()


def _get_gsc_credentials():
    if not GSC_TOKEN_FILE.exists():
        return None
    try:
        from google.oauth2.credentials import Credentials
        token_data = json.loads(GSC_TOKEN_FILE.read_text())
        creds = Credentials(
            token=token_data.get("token"),
            refresh_token=token_data.get("refresh_token"),
            token_uri="https://oauth2.googleapis.com/token",
            client_id=os.environ.get("GSC_CLIENT_ID", ""),
            client_secret=os.environ.get("GSC_CLIENT_SECRET", ""),
        )
        return creds
    except Exception:
        return None


def _save_report(report, report_type="manual"):
    conn = get_analytics_db()
    conn.execute(
        """INSERT INTO seo_reports
           (report_type, overall_score, summary_json, keywords_json,
            technical_json, content_json, recommendations_json)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (
            report_type,
            report["score"],
            json.dumps(report["summary"]),
            json.dumps(report.get("keywords")),
            json.dumps(report["technical"]),
            json.dumps(report.get("content")),
            json.dumps(report["recommendations"]),
        ),
    )
    conn.commit()
    conn.close()


def _save_git_changes():
    """Detect and store git commits, saving file snapshots for undo."""
    conn = get_analytics_db()
    changes = get_git_changes(str(BASE_DIR), since_days=30)
    for change in changes:
        try:
            conn.execute(
                """INSERT OR IGNORE INTO seo_changes
                   (commit_hash, commit_date, commit_message, files_changed)
                   VALUES (?, ?, ?, ?)""",
                (
                    change["commit_hash"],
                    change["commit_date"],
                    change["commit_message"],
                    json.dumps(change["files_changed"]),
                ),
            )
            # Save file snapshots for undo
            for fpath in change["files_changed"]:
                if fpath.endswith(".html") and not fpath.startswith("admin"):
                    prev = get_file_at_commit(str(BASE_DIR), change["commit_hash"], fpath)
                    if prev:
                        try:
                            conn.execute(
                                """INSERT OR IGNORE INTO seo_snapshots
                                   (commit_hash, file_path, previous_content)
                                   VALUES (?, ?, ?)""",
                                (change["commit_hash"], fpath, prev),
                            )
                        except Exception:
                            pass
        except Exception:
            pass
    conn.commit()
    conn.close()


def _run_scheduled_analysis():
    """Run the daily scheduled SEO analysis."""
    with app.app_context():
        creds = _get_gsc_credentials()
        report = run_full_analysis(str(BASE_DIR), gsc_credentials=creds)
        _save_report(report, report_type="scheduled")
        _save_git_changes()
        # Save keyword snapshots
        if report.get("keywords"):
            conn = get_analytics_db()
            for kw in report["keywords"]:
                conn.execute(
                    """INSERT INTO seo_keywords
                       (keyword, page, position, clicks, impressions, ctr)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (kw["keyword"], kw.get("page", ""), kw["position"],
                     kw["clicks"], kw["impressions"], kw.get("ctr", 0)),
                )
            conn.commit()
            conn.close()


@app.route("/seo")
@login_required
def seo_dashboard():
    conn = get_analytics_db()
    row = conn.execute(
        "SELECT * FROM seo_reports ORDER BY created_at DESC LIMIT 1"
    ).fetchone()

    report = None
    if row:
        report = {
            "id": row[0],
            "created_at": row[1],
            "report_type": row[2],
            "overall_score": row[3],
            "summary": json.loads(row[4]) if row[4] else {},
            "keywords": json.loads(row[5]) if row[5] else None,
            "technical": json.loads(row[6]) if row[6] else [],
            "content": json.loads(row[7]) if row[7] else None,
            "recommendations": json.loads(row[8]) if row[8] else [],
        }

    # Get recent changes for timeline
    changes = conn.execute(
        "SELECT * FROM seo_changes ORDER BY commit_date DESC LIMIT 20"
    ).fetchall()
    change_list = []
    for c in changes:
        change_list.append({
            "id": c[0],
            "commit_hash": c[1],
            "commit_date": c[2],
            "commit_message": c[3],
            "files_changed": json.loads(c[4]) if c[4] else [],
            "reverted": c[5],
        })

    # Get report history
    history = conn.execute(
        "SELECT id, created_at, report_type, overall_score FROM seo_reports ORDER BY created_at DESC LIMIT 20"
    ).fetchall()
    history_list = [
        {"id": h[0], "created_at": h[1], "report_type": h[2], "score": h[3]}
        for h in history
    ]

    # Get latest SERP check (for specific keyword if provided, otherwise most recent)
    serp_keyword = request.args.get("keyword")
    if serp_keyword:
        serp_row = conn.execute(
            "SELECT results_json, created_at FROM serp_checks WHERE keyword = ? ORDER BY created_at DESC LIMIT 1",
            (serp_keyword,),
        ).fetchone()
    else:
        serp_row = conn.execute(
            "SELECT results_json, created_at FROM serp_checks ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
    serp_data = None
    if serp_row:
        serp_data = json.loads(serp_row[0])
        serp_data["checked_at"] = serp_row[1]

    # Get SERP position history
    serp_history = conn.execute(
        "SELECT keyword, our_position, created_at FROM serp_checks ORDER BY created_at DESC LIMIT 100"
    ).fetchall()
    serp_history_list = [
        {"keyword": s[0], "position": s[1], "date": s[2]}
        for s in serp_history
    ]

    # Get latest PageSpeed check
    ps_row = conn.execute(
        "SELECT results_json, created_at FROM pagespeed_checks ORDER BY created_at DESC LIMIT 1"
    ).fetchone()
    pagespeed_data = None
    if ps_row:
        pagespeed_data = json.loads(ps_row[0])
        pagespeed_data["checked_at"] = ps_row[1]

    conn.close()
    return render_template(
        "seo.html",
        report=report,
        changes=change_list,
        history=history_list,
        gsc_connected=_gsc_connected(),
        has_gsc_config=bool(os.environ.get("GSC_CLIENT_ID")),
        has_serper=bool(os.environ.get("SERPER_API_KEY")),
        has_pagespeed=bool(os.environ.get("PAGESPEED_API_KEY")),
        serp_data=serp_data,
        serp_history=serp_history_list,
        pagespeed_data=pagespeed_data,
        active_tab=request.args.get("tab", "recommendations" if report else "serp"),
    )


@app.route("/seo/report/<int:report_id>")
@login_required
def seo_report(report_id):
    conn = get_analytics_db()
    row = conn.execute(
        "SELECT * FROM seo_reports WHERE id = ?", (report_id,)
    ).fetchone()
    conn.close()

    if not row:
        flash("Report not found", "error")
        return redirect(url_for("seo_dashboard"))

    report = {
        "id": row[0],
        "created_at": row[1],
        "report_type": row[2],
        "overall_score": row[3],
        "summary": json.loads(row[4]) if row[4] else {},
        "keywords": json.loads(row[5]) if row[5] else None,
        "technical": json.loads(row[6]) if row[6] else [],
        "content": json.loads(row[7]) if row[7] else None,
        "recommendations": json.loads(row[8]) if row[8] else [],
    }

    conn2 = get_analytics_db()
    history = conn2.execute(
        "SELECT id, created_at, report_type, overall_score FROM seo_reports ORDER BY created_at DESC LIMIT 20"
    ).fetchall()
    history_list = [
        {"id": h[0], "created_at": h[1], "report_type": h[2], "score": h[3]}
        for h in history
    ]
    conn2.close()

    return render_template(
        "seo.html",
        report=report,
        changes=[],
        history=history_list,
        gsc_connected=_gsc_connected(),
        has_gsc_config=bool(os.environ.get("GSC_CLIENT_ID")),
        has_serper=bool(os.environ.get("SERPER_API_KEY")),
        has_pagespeed=bool(os.environ.get("PAGESPEED_API_KEY")),
        serp_data=None,
        serp_history=[],
        pagespeed_data=None,
    )


@app.route("/seo/run-analysis", methods=["POST"])
@login_required
def seo_run_analysis():
    # Rate limit: max once per hour
    conn = get_analytics_db()
    last = conn.execute(
        "SELECT created_at FROM seo_reports WHERE report_type='manual' ORDER BY created_at DESC LIMIT 1"
    ).fetchone()
    conn.close()

    if last:
        last_time = datetime.fromisoformat(last[0])
        now = datetime.now()
        if (now - last_time).total_seconds() < 3600:
            mins_left = 60 - int((now - last_time).total_seconds() / 60)
            flash(f"Rate limited. Try again in {mins_left} minutes.", "error")
            return redirect(url_for("seo_dashboard"))

    creds = _get_gsc_credentials()
    report = run_full_analysis(str(BASE_DIR), gsc_credentials=creds)
    _save_report(report, report_type="manual")
    _save_git_changes()

    # Save keyword snapshots
    if report.get("keywords"):
        conn = get_analytics_db()
        for kw in report["keywords"]:
            conn.execute(
                """INSERT INTO seo_keywords
                   (keyword, page, position, clicks, impressions, ctr)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (kw["keyword"], kw.get("page", ""), kw["position"],
                 kw["clicks"], kw["impressions"], kw.get("ctr", 0)),
            )
        conn.commit()
        conn.close()

    flash(f"Analysis complete. SEO Score: {report['score']}/100", "success")
    return redirect(url_for("seo_dashboard"))


# ── Google Search Console OAuth ──────────────────────────────────
# Allow OAuth over HTTP behind reverse proxy (actual traffic is HTTPS)
os.environ["OAUTHLIB_INSECURE_TRANSPORT"] = "1"

@app.route("/seo/connect-gsc")
@login_required
def seo_connect_gsc():
    client_id = os.environ.get("GSC_CLIENT_ID")
    client_secret = os.environ.get("GSC_CLIENT_SECRET")
    if not client_id or not client_secret:
        flash("GSC_CLIENT_ID and GSC_CLIENT_SECRET must be set in .env", "error")
        return redirect(url_for("seo_dashboard"))

    from google_auth_oauthlib.flow import Flow

    flow = Flow.from_client_config(
        {
            "web": {
                "client_id": client_id,
                "client_secret": client_secret,
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
            }
        },
        scopes=["https://www.googleapis.com/auth/webmasters.readonly"],
        redirect_uri="https://www.photoboothguys.ie/admin/seo/oauth-callback",
    )

    auth_url, state = flow.authorization_url(
        access_type="offline", prompt="consent"
    )
    session["gsc_oauth_state"] = state
    # Store PKCE code verifier for the callback
    session["gsc_code_verifier"] = flow.code_verifier
    return redirect(auth_url)


@app.route("/seo/oauth-callback")
@login_required
def seo_oauth_callback():
    from google_auth_oauthlib.flow import Flow

    client_id = os.environ.get("GSC_CLIENT_ID", "")
    client_secret = os.environ.get("GSC_CLIENT_SECRET", "")

    flow = Flow.from_client_config(
        {
            "web": {
                "client_id": client_id,
                "client_secret": client_secret,
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
            }
        },
        scopes=["https://www.googleapis.com/auth/webmasters.readonly"],
        redirect_uri="https://www.photoboothguys.ie/admin/seo/oauth-callback",
        state=session.get("gsc_oauth_state"),
    )

    try:
        # Behind reverse proxy, request.url is http:// but Google expects https://
        auth_response = request.url.replace("http://", "https://", 1)
        flow.code_verifier = session.get("gsc_code_verifier")
        flow.fetch_token(authorization_response=auth_response)
        creds = flow.credentials

        token_data = {
            "token": creds.token,
            "refresh_token": creds.refresh_token,
            "token_uri": creds.token_uri,
            "client_id": creds.client_id,
            "client_secret": creds.client_secret,
        }
        GSC_TOKEN_FILE.write_text(json.dumps(token_data))

        flash("Google Search Console connected successfully!", "success")
    except Exception as e:
        import traceback
        app.logger.error(f"GSC OAuth callback error: {e}\n{traceback.format_exc()}")
        flash(f"Failed to connect GSC: {e}", "error")
    return redirect(url_for("seo_dashboard"))


@app.route("/seo/disconnect-gsc", methods=["POST"])
@login_required
def seo_disconnect_gsc():
    if GSC_TOKEN_FILE.exists():
        GSC_TOKEN_FILE.unlink()
    flash("Google Search Console disconnected.", "success")
    return redirect(url_for("seo_dashboard"))


# ── SERP Check (Serper.dev) ───────────────────────────────────────

@app.route("/seo/serp-check", methods=["POST"])
@login_required
def seo_serp_check():
    keyword = request.form.get("keyword", "photo booth dublin").strip()
    location = request.form.get("location", "Dublin, Ireland").strip()
    api_key = os.environ.get("SERPER_API_KEY", "")

    if not api_key:
        flash("SERPER_API_KEY not set in .env", "error")
        return redirect(url_for("seo_dashboard"))

    result = fetch_serp_data(keyword, api_key, location=location)

    if result and "error" not in result:
        conn = get_analytics_db()
        conn.execute(
            """INSERT INTO serp_checks
               (keyword, location, our_position, our_url, results_json)
               VALUES (?, ?, ?, ?, ?)""",
            (keyword, location, result.get("our_position"),
             result.get("our_url"), json.dumps(result)),
        )
        conn.commit()
        conn.close()
        pos = result.get("our_position")
        if pos:
            flash(f'SERP check complete: "{keyword}" — Position {pos}', "success")
        else:
            flash(f'SERP check complete: "{keyword}" — Not found in top 20', "error")
    else:
        error_msg = result.get("error", "Unknown error") if result else "No response"
        flash(f"SERP check failed: {error_msg}", "error")

    return redirect(url_for("seo_dashboard", tab="serp", keyword=keyword))


# ── PageSpeed Insights ───────────────────────────────────────────

@app.route("/seo/pagespeed-check", methods=["POST"])
@login_required
def seo_pagespeed_check():
    url = request.form.get("url", "https://www.photoboothguys.ie/").strip()
    strategy = request.form.get("strategy", "mobile")
    api_key = os.environ.get("PAGESPEED_API_KEY", "")

    result = fetch_pagespeed_data(url, api_key=api_key, strategy=strategy)

    if result and "error" not in result:
        conn = get_analytics_db()
        conn.execute(
            """INSERT INTO pagespeed_checks
               (url, strategy, perf_score, seo_score, results_json)
               VALUES (?, ?, ?, ?, ?)""",
            (url, strategy,
             result.get("scores", {}).get("performance"),
             result.get("scores", {}).get("seo"),
             json.dumps(result)),
        )
        conn.commit()
        conn.close()
        perf = result.get("scores", {}).get("performance", "?")
        seo = result.get("scores", {}).get("seo", "?")
        flash(f"PageSpeed ({strategy}): Performance {perf}/100, SEO {seo}/100", "success")
    else:
        error_msg = result.get("error", "Unknown error") if result else "No response"
        flash(f"PageSpeed check failed: {error_msg}", "error")

    return redirect(url_for("seo_dashboard", tab="pagespeed"))


# ── Undo/Rollback ───────────────────────────────────────────────

@app.route("/seo/undo/<commit_hash>", methods=["POST"])
@login_required
def seo_undo_change(commit_hash):
    conn = get_analytics_db()

    # Get snapshots for this commit
    snapshots = conn.execute(
        "SELECT file_path, previous_content FROM seo_snapshots WHERE commit_hash = ? AND restored = 0",
        (commit_hash,),
    ).fetchall()

    if not snapshots:
        conn.close()
        flash("No snapshots available for this commit or already restored.", "error")
        return redirect(url_for("seo_dashboard"))

    restored_files = []
    for fpath, content in snapshots:
        target = BASE_DIR / fpath
        if target.exists():
            target.write_text(content)
            restored_files.append(fpath)

    if restored_files:
        # Mark snapshots as restored
        conn.execute(
            "UPDATE seo_snapshots SET restored = 1 WHERE commit_hash = ?",
            (commit_hash,),
        )
        conn.execute(
            "UPDATE seo_changes SET reverted = 1 WHERE commit_hash = ?",
            (commit_hash,),
        )
        conn.commit()

        # Create a revert git commit
        try:
            import subprocess
            for fpath in restored_files:
                subprocess.run(
                    ["git", "add", fpath],
                    cwd=str(BASE_DIR), capture_output=True, timeout=10,
                )
            change_row = conn.execute(
                "SELECT commit_message FROM seo_changes WHERE commit_hash = ?",
                (commit_hash,),
            ).fetchone()
            msg = change_row[0] if change_row else commit_hash[:8]
            subprocess.run(
                ["git", "commit", "-m", f"revert: Undo SEO change '{msg}'"],
                cwd=str(BASE_DIR), capture_output=True, timeout=10,
            )
        except Exception:
            pass

        flash(f"Reverted {len(restored_files)} file(s) to pre-change state.", "success")
    else:
        flash("Could not restore files.", "error")

    conn.close()
    return redirect(url_for("seo_dashboard"))


# ── Backups ──────────────────────────────────────────────────────

BACKUPS_DIR = ADMIN_DIR / "backups"
BACKUPS_DIR.mkdir(exist_ok=True)
BACKUP_SETTINGS_FILE = ADMIN_DIR / "backup-settings.json"
GDRIVE_TOKEN_FILE = ADMIN_DIR / "gdrive-token.json"

# Files and directories to back up
BACKUP_JSON_FILES = [
    PRODUCTS_FILE, USERS_FILE, ENQUIRIES_FILE, SPAM_FILE,
    ADMIN_DIR / "page-config.json", ADMIN_DIR / "gsc-token.json",
    GDRIVE_TOKEN_FILE, BACKUP_SETTINGS_FILE,
]
BACKUP_DB_FILES = [ANALYTICS_DB]

# System/server config files to include
BACKUP_SYSTEM_FILES = [
    Path("/etc/nginx/sites-available/photobooth-guys"),
    Path("/etc/systemd/system/pbg-admin.service"),
    Path("/etc/systemd/system/checkout.service"),
    BASE_DIR / "nginx-redirects.conf",
]


def _load_backup_settings():
    if BACKUP_SETTINGS_FILE.exists():
        return json.loads(BACKUP_SETTINGS_FILE.read_text())
    return {
        "auto_enabled": False,
        "schedule": "daily",
        "time": "03:00",
        "include_images": True,
        "include_website": False,
        "include_database": True,
        "include_config": True,
        "max_local_backups": 10,
        "gdrive_folder_id": "",
        "auto_upload_gdrive": False,
    }


def _save_backup_settings(settings):
    BACKUP_SETTINGS_FILE.write_text(json.dumps(settings, indent=2))


def _list_local_backups():
    """Return list of backup metadata sorted newest first."""
    backups = []
    for f in sorted(BACKUPS_DIR.glob("backup-*.tar.gz"), reverse=True):
        meta_file = f.with_suffix("").with_suffix(".json")
        if meta_file.exists():
            meta = json.loads(meta_file.read_text())
        else:
            meta = {
                "filename": f.name,
                "created_at": datetime.fromtimestamp(
                    f.stat().st_mtime, tz=timezone.utc
                ).isoformat(),
                "type": "unknown",
            }
        meta["filename"] = f.name
        meta["size_bytes"] = f.stat().st_size
        backups.append(meta)
    return backups


def _create_backup(backup_type="manual"):
    """Create a tar.gz backup and return (filename, metadata)."""
    settings = _load_backup_settings()
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    archive_name = f"backup-{ts}.tar.gz"
    archive_path = BACKUPS_DIR / archive_name

    with tarfile.open(archive_path, "w:gz") as tar:
        # Always include config JSON files
        if settings.get("include_config", True):
            for jf in BACKUP_JSON_FILES:
                if jf.exists():
                    tar.add(str(jf), arcname=f"config/{jf.name}")

        # Database
        if settings.get("include_database", True):
            for db in BACKUP_DB_FILES:
                if db.exists():
                    # Create a safe copy of SQLite DB
                    tmp_db = BACKUPS_DIR / f"_tmp_{db.name}"
                    try:
                        conn = sqlite3.connect(str(db))
                        bak = sqlite3.connect(str(tmp_db))
                        conn.backup(bak)
                        bak.close()
                        conn.close()
                        tar.add(str(tmp_db), arcname=f"database/{db.name}")
                    finally:
                        if tmp_db.exists():
                            tmp_db.unlink()

        # Images
        if settings.get("include_images", True):
            if IMAGES_DIR.exists():
                for img in IMAGES_DIR.rglob("*"):
                    if img.is_file():
                        tar.add(
                            str(img),
                            arcname=f"images/{img.relative_to(IMAGES_DIR)}",
                        )

        # Website HTML/CSS/JS
        if settings.get("include_website", False):
            for pattern in ["*.html", "css/*.css", "css/*.min.css",
                            "js/*.js", "js/*.min.js", "sitemap.xml",
                            "robots.txt"]:
                for f in BASE_DIR.glob(pattern):
                    if f.is_file():
                        tar.add(
                            str(f), arcname=f"website/{f.relative_to(BASE_DIR)}"
                        )
            # Include services/ and locations/ HTML
            for subdir in ["services", "locations", "blog"]:
                sd = BASE_DIR / subdir
                if sd.exists():
                    for f in sd.rglob("*.html"):
                        tar.add(
                            str(f),
                            arcname=f"website/{f.relative_to(BASE_DIR)}",
                        )

            # Fonts
            fonts_dir = BASE_DIR / "fonts"
            if fonts_dir.exists():
                for f in fonts_dir.rglob("*"):
                    if f.is_file():
                        tar.add(
                            str(f),
                            arcname=f"website/fonts/{f.relative_to(fonts_dir)}",
                        )

            # Root-level assets (favicons, logos)
            for pattern in ["*.png", "*.jpg", "*.ico", "*.webp"]:
                for f in BASE_DIR.glob(pattern):
                    if f.is_file():
                        tar.add(
                            str(f), arcname=f"website/{f.name}"
                        )

        # Admin application code (always included)
        for py_file in ADMIN_DIR.glob("*.py"):
            tar.add(str(py_file), arcname=f"admin/{py_file.name}")
        templates_dir = ADMIN_DIR / "templates"
        if templates_dir.exists():
            for tmpl in templates_dir.rglob("*"):
                if tmpl.is_file():
                    tar.add(
                        str(tmpl),
                        arcname=f"admin/templates/{tmpl.relative_to(templates_dir)}",
                    )
        static_dir = ADMIN_DIR / "static"
        if static_dir.exists():
            for sf in static_dir.rglob("*"):
                if sf.is_file():
                    tar.add(
                        str(sf),
                        arcname=f"admin/static/{sf.relative_to(static_dir)}",
                    )
        req_file = ADMIN_DIR / "requirements.txt"
        if req_file.exists():
            tar.add(str(req_file), arcname="admin/requirements.txt")

        # System/server config files
        for sys_file in BACKUP_SYSTEM_FILES:
            if sys_file.exists():
                tar.add(str(sys_file), arcname=f"system/{sys_file.name}")

    meta = {
        "filename": archive_name,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "type": backup_type,
        "size_bytes": archive_path.stat().st_size,
        "include_images": settings.get("include_images", True),
        "include_website": settings.get("include_website", False),
        "include_database": settings.get("include_database", True),
        "include_config": settings.get("include_config", True),
        "include_admin_code": True,
        "include_system_config": True,
        "gdrive_uploaded": False,
    }
    meta_path = archive_path.with_suffix("").with_suffix(".json")
    meta_path.write_text(json.dumps(meta, indent=2))

    # Enforce max local backups
    max_keep = settings.get("max_local_backups", 10)
    all_backups = sorted(BACKUPS_DIR.glob("backup-*.tar.gz"))
    while len(all_backups) > max_keep:
        oldest = all_backups.pop(0)
        oldest.unlink(missing_ok=True)
        oldest.with_suffix("").with_suffix(".json").unlink(missing_ok=True)

    return archive_name, meta


def _get_gdrive_service():
    """Build a Google Drive API service from stored token."""
    if not GDRIVE_TOKEN_FILE.exists():
        return None
    try:
        from google.oauth2.credentials import Credentials
        from googleapiclient.discovery import build

        token_data = json.loads(GDRIVE_TOKEN_FILE.read_text())
        creds = Credentials(
            token=token_data.get("token"),
            refresh_token=token_data.get("refresh_token"),
            token_uri=token_data.get("token_uri", "https://oauth2.googleapis.com/token"),
            client_id=token_data.get("client_id"),
            client_secret=token_data.get("client_secret"),
        )
        return build("drive", "v3", credentials=creds, cache_discovery=False)
    except Exception:
        return None


def _upload_to_gdrive(filepath, folder_id=""):
    """Upload a file to Google Drive. Returns file ID or None."""
    service = _get_gdrive_service()
    if not service:
        return None
    try:
        from googleapiclient.http import MediaFileUpload

        file_metadata = {"name": Path(filepath).name}
        if folder_id:
            file_metadata["parents"] = [folder_id]

        media = MediaFileUpload(str(filepath), mimetype="application/gzip", resumable=True)
        result = service.files().create(
            body=file_metadata, media_body=media, fields="id"
        ).execute()
        return result.get("id")
    except Exception as e:
        app.logger.error(f"Google Drive upload failed: {e}")
        return None


@app.route("/backups")
@login_required
def backups_page():
    settings = _load_backup_settings()
    local_backups = _list_local_backups()
    gdrive_connected = GDRIVE_TOKEN_FILE.exists()
    return render_template(
        "backups.html",
        settings=settings,
        backups=local_backups,
        gdrive_connected=gdrive_connected,
    )


@app.route("/backups/create", methods=["POST"])
@login_required
def backups_create():
    try:
        filename, meta = _create_backup("manual")
        settings = _load_backup_settings()

        # Auto-upload to Google Drive if enabled
        if settings.get("auto_upload_gdrive") and GDRIVE_TOKEN_FILE.exists():
            gdrive_id = _upload_to_gdrive(
                BACKUPS_DIR / filename,
                folder_id=settings.get("gdrive_folder_id", ""),
            )
            if gdrive_id:
                meta["gdrive_uploaded"] = True
                meta["gdrive_file_id"] = gdrive_id
                meta_path = (BACKUPS_DIR / filename).with_suffix("").with_suffix(".json")
                meta_path.write_text(json.dumps(meta, indent=2))
                flash(f"Backup created and uploaded to Google Drive", "success")
            else:
                flash(f"Backup created but Google Drive upload failed", "error")
        else:
            size_mb = meta["size_bytes"] / (1024 * 1024)
            flash(f"Backup created: {filename} ({size_mb:.1f} MB)", "success")
    except Exception as e:
        flash(f"Backup failed: {e}", "error")
    return redirect(url_for("backups_page"))


@app.route("/backups/download/<filename>")
@login_required
def backups_download(filename):
    """Download a backup file."""
    safe_name = secure_filename(filename)
    filepath = BACKUPS_DIR / safe_name
    if not filepath.exists() or not safe_name.startswith("backup-"):
        flash("Backup not found", "error")
        return redirect(url_for("backups_page"))

    from flask import send_file
    return send_file(str(filepath), as_attachment=True, download_name=safe_name)


@app.route("/backups/delete/<filename>", methods=["POST"])
@login_required
def backups_delete(filename):
    safe_name = secure_filename(filename)
    filepath = BACKUPS_DIR / safe_name
    if filepath.exists() and safe_name.startswith("backup-"):
        filepath.unlink(missing_ok=True)
        filepath.with_suffix("").with_suffix(".json").unlink(missing_ok=True)
        flash(f"Backup deleted: {safe_name}", "success")
    else:
        flash("Backup not found", "error")
    return redirect(url_for("backups_page"))


@app.route("/backups/restore/<filename>", methods=["POST"])
@login_required
def backups_restore(filename):
    """Restore files from a backup archive."""
    safe_name = secure_filename(filename)
    filepath = BACKUPS_DIR / safe_name
    if not filepath.exists() or not safe_name.startswith("backup-"):
        flash("Backup not found", "error")
        return redirect(url_for("backups_page"))

    restored = []
    try:
        with tarfile.open(filepath, "r:gz") as tar:
            # Security: check for path traversal
            for member in tar.getmembers():
                if member.name.startswith("/") or ".." in member.name:
                    flash("Backup contains unsafe paths, aborting", "error")
                    return redirect(url_for("backups_page"))

            for member in tar.getmembers():
                if not member.isfile():
                    continue

                if member.name.startswith("config/"):
                    dest = ADMIN_DIR / Path(member.name).name
                    f = tar.extractfile(member)
                    if f:
                        dest.write_bytes(f.read())
                        restored.append(member.name)

                elif member.name.startswith("database/"):
                    dest = ADMIN_DIR / Path(member.name).name
                    f = tar.extractfile(member)
                    if f:
                        dest.write_bytes(f.read())
                        restored.append(member.name)

                elif member.name.startswith("images/"):
                    rel = member.name[len("images/"):]
                    dest = IMAGES_DIR / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    f = tar.extractfile(member)
                    if f:
                        dest.write_bytes(f.read())
                        restored.append(member.name)

                elif member.name.startswith("website/"):
                    rel = member.name[len("website/"):]
                    dest = BASE_DIR / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    f = tar.extractfile(member)
                    if f:
                        dest.write_bytes(f.read())
                        restored.append(member.name)

                elif member.name.startswith("admin/"):
                    rel = member.name[len("admin/"):]
                    dest = ADMIN_DIR / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    f = tar.extractfile(member)
                    if f:
                        dest.write_bytes(f.read())
                        restored.append(member.name)

                elif member.name.startswith("system/"):
                    # Map system config files back to their original locations
                    fname = Path(member.name).name
                    dest_map = {
                        "photobooth-guys": Path("/etc/nginx/sites-available/photobooth-guys"),
                        "pbg-admin.service": Path("/etc/systemd/system/pbg-admin.service"),
                        "checkout.service": Path("/etc/systemd/system/checkout.service"),
                        "nginx-redirects.conf": BASE_DIR / "nginx-redirects.conf",
                    }
                    dest = dest_map.get(fname)
                    if dest:
                        f = tar.extractfile(member)
                        if f:
                            try:
                                dest.write_bytes(f.read())
                                restored.append(member.name)
                            except PermissionError:
                                restored.append(f"{member.name} (skipped - permission denied)")

        flash(f"Restored {len(restored)} files from {safe_name}", "success")
    except Exception as e:
        flash(f"Restore failed: {e}", "error")
    return redirect(url_for("backups_page"))


@app.route("/backups/upload-gdrive/<filename>", methods=["POST"])
@login_required
def backups_upload_gdrive(filename):
    """Upload a specific backup to Google Drive."""
    safe_name = secure_filename(filename)
    filepath = BACKUPS_DIR / safe_name
    if not filepath.exists() or not safe_name.startswith("backup-"):
        flash("Backup not found", "error")
        return redirect(url_for("backups_page"))

    settings = _load_backup_settings()
    gdrive_id = _upload_to_gdrive(filepath, folder_id=settings.get("gdrive_folder_id", ""))
    if gdrive_id:
        # Update metadata
        meta_path = filepath.with_suffix("").with_suffix(".json")
        if meta_path.exists():
            meta = json.loads(meta_path.read_text())
            meta["gdrive_uploaded"] = True
            meta["gdrive_file_id"] = gdrive_id
            meta_path.write_text(json.dumps(meta, indent=2))
        flash(f"Uploaded {safe_name} to Google Drive", "success")
    else:
        flash("Google Drive upload failed. Check your connection.", "error")
    return redirect(url_for("backups_page"))


@app.route("/backups/settings", methods=["POST"])
@login_required
def backups_save_settings():
    settings = _load_backup_settings()
    settings["auto_enabled"] = request.form.get("auto_enabled") == "on"
    settings["schedule"] = request.form.get("schedule", "daily")
    settings["time"] = request.form.get("time", "03:00")
    settings["include_images"] = request.form.get("include_images") == "on"
    settings["include_website"] = request.form.get("include_website") == "on"
    settings["include_database"] = request.form.get("include_database") == "on"
    settings["include_config"] = request.form.get("include_config") == "on"
    settings["max_local_backups"] = int(request.form.get("max_local_backups", 10))
    settings["gdrive_folder_id"] = request.form.get("gdrive_folder_id", "").strip()
    settings["auto_upload_gdrive"] = request.form.get("auto_upload_gdrive") == "on"
    _save_backup_settings(settings)

    # Reschedule backup job
    _reschedule_backup_job(settings)

    flash("Backup settings saved", "success")
    return redirect(url_for("backups_page"))


@app.route("/backups/connect-gdrive")
@login_required
def backups_connect_gdrive():
    client_id = os.environ.get("GDRIVE_CLIENT_ID") or os.environ.get("GSC_CLIENT_ID")
    client_secret = os.environ.get("GDRIVE_CLIENT_SECRET") or os.environ.get("GSC_CLIENT_SECRET")
    if not client_id or not client_secret:
        flash("GDRIVE_CLIENT_ID and GDRIVE_CLIENT_SECRET (or GSC_CLIENT_ID/GSC_CLIENT_SECRET) must be set in .env", "error")
        return redirect(url_for("backups_page"))

    from google_auth_oauthlib.flow import Flow

    flow = Flow.from_client_config(
        {
            "web": {
                "client_id": client_id,
                "client_secret": client_secret,
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
            }
        },
        scopes=["https://www.googleapis.com/auth/drive.file"],
        redirect_uri="https://www.photoboothguys.ie/admin/backups/gdrive-callback",
    )

    auth_url, state = flow.authorization_url(
        access_type="offline", prompt="consent"
    )
    session["gdrive_oauth_state"] = state
    session["gdrive_code_verifier"] = flow.code_verifier
    return redirect(auth_url)


@app.route("/backups/gdrive-callback")
@login_required
def backups_gdrive_callback():
    from google_auth_oauthlib.flow import Flow

    client_id = os.environ.get("GDRIVE_CLIENT_ID") or os.environ.get("GSC_CLIENT_ID", "")
    client_secret = os.environ.get("GDRIVE_CLIENT_SECRET") or os.environ.get("GSC_CLIENT_SECRET", "")

    flow = Flow.from_client_config(
        {
            "web": {
                "client_id": client_id,
                "client_secret": client_secret,
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
            }
        },
        scopes=["https://www.googleapis.com/auth/drive.file"],
        redirect_uri="https://www.photoboothguys.ie/admin/backups/gdrive-callback",
        state=session.get("gdrive_oauth_state"),
    )

    try:
        auth_response = request.url.replace("http://", "https://", 1)
        flow.code_verifier = session.get("gdrive_code_verifier")
        flow.fetch_token(authorization_response=auth_response)
        creds = flow.credentials

        token_data = {
            "token": creds.token,
            "refresh_token": creds.refresh_token,
            "token_uri": creds.token_uri,
            "client_id": creds.client_id,
            "client_secret": creds.client_secret,
        }
        GDRIVE_TOKEN_FILE.write_text(json.dumps(token_data))
        flash("Google Drive connected successfully!", "success")
    except Exception as e:
        app.logger.error(f"Google Drive OAuth error: {e}")
        flash(f"Failed to connect Google Drive: {e}", "error")
    return redirect(url_for("backups_page"))


@app.route("/backups/disconnect-gdrive", methods=["POST"])
@login_required
def backups_disconnect_gdrive():
    if GDRIVE_TOKEN_FILE.exists():
        GDRIVE_TOKEN_FILE.unlink()
    flash("Google Drive disconnected.", "success")
    return redirect(url_for("backups_page"))


def _run_scheduled_backup():
    """Run a scheduled automatic backup."""
    with app.app_context():
        try:
            filename, meta = _create_backup("scheduled")
            settings = _load_backup_settings()
            if settings.get("auto_upload_gdrive") and GDRIVE_TOKEN_FILE.exists():
                gdrive_id = _upload_to_gdrive(
                    BACKUPS_DIR / filename,
                    folder_id=settings.get("gdrive_folder_id", ""),
                )
                if gdrive_id:
                    meta["gdrive_uploaded"] = True
                    meta["gdrive_file_id"] = gdrive_id
                    meta_path = (BACKUPS_DIR / filename).with_suffix("").with_suffix(".json")
                    meta_path.write_text(json.dumps(meta, indent=2))
            app.logger.info(f"Scheduled backup created: {filename}")
        except Exception as e:
            app.logger.error(f"Scheduled backup failed: {e}")


def _reschedule_backup_job(settings=None):
    """Update the APScheduler backup job based on current settings."""
    if settings is None:
        settings = _load_backup_settings()
    try:
        from apscheduler.triggers.cron import CronTrigger

        if hasattr(app, "_scheduler") and app._scheduler:
            # Remove existing job if any
            try:
                app._scheduler.remove_job("scheduled_backup")
            except Exception:
                pass

            if settings.get("auto_enabled"):
                hour, minute = 3, 0
                time_str = settings.get("time", "03:00")
                if ":" in time_str:
                    parts = time_str.split(":")
                    hour, minute = int(parts[0]), int(parts[1])

                schedule = settings.get("schedule", "daily")
                if schedule == "weekly":
                    trigger = CronTrigger(
                        day_of_week="sun", hour=hour, minute=minute,
                        timezone=pytz.timezone("Europe/Dublin"),
                    )
                else:
                    trigger = CronTrigger(
                        hour=hour, minute=minute,
                        timezone=pytz.timezone("Europe/Dublin"),
                    )

                app._scheduler.add_job(
                    _run_scheduled_backup, trigger,
                    id="scheduled_backup", replace_existing=True,
                )
    except Exception:
        pass


# ── Media Library (email-campaign image hosting) ─────────────────
MEDIA_DIR = IMAGES_DIR / "media"
MEDIA_DIR.mkdir(parents=True, exist_ok=True)
MEDIA_URL_PREFIX = "/images/media"
SITE_BASE_URL = "https://www.photoboothguys.ie"
MEDIA_ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}


def _media_allowed(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in MEDIA_ALLOWED_EXTENSIONS


def _unique_media_name(filename):
    """Sanitise a filename and de-duplicate it within MEDIA_DIR."""
    name = secure_filename(filename)
    if "." in name:
        stem, ext = name.rsplit(".", 1)
        ext = "." + ext.lower()
    else:
        stem, ext = name, ""
    stem = stem.lower().strip("-_") or "image"
    candidate = f"{stem}{ext}"
    i = 2
    while (MEDIA_DIR / candidate).exists():
        candidate = f"{stem}-{i}{ext}"
        i += 1
    return candidate


def _list_media():
    items = []
    for p in sorted(MEDIA_DIR.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
        if not p.is_file() or p.name.startswith("_tmp_") or p.name.startswith("."):
            continue
        if not _media_allowed(p.name):
            continue
        st = p.stat()
        items.append({
            "name": p.name,
            "url": f"{SITE_BASE_URL}{MEDIA_URL_PREFIX}/{p.name}",
            "path": f"{MEDIA_URL_PREFIX}/{p.name}",
            "size_kb": round(st.st_size / 1024, 1),
            "mtime": datetime.fromtimestamp(st.st_mtime).strftime("%-d %b %Y, %H:%M"),
        })
    return items


@app.route("/media")
@login_required
def media_library():
    return render_template("media.html", items=_list_media(), base_url=SITE_BASE_URL)


@app.route("/media/upload", methods=["POST"])
@login_required
def media_upload():
    files = request.files.getlist("images")
    if not files or all(f.filename == "" for f in files):
        flash("No files selected", "error")
        return redirect(url_for("media_library"))

    saved, skipped = [], []
    for file in files:
        if file.filename == "":
            continue
        if not _media_allowed(file.filename):
            skipped.append(file.filename)
            continue
        name = _unique_media_name(file.filename)
        try:
            file.save(str(MEDIA_DIR / name))
            saved.append(name)
        except Exception as e:
            skipped.append(f"{file.filename} ({e})")

    if saved:
        flash(f"Uploaded {len(saved)} image(s): {', '.join(saved)}", "success")
    if skipped:
        flash(f"Skipped (not an allowed image): {', '.join(skipped)}", "error")
    return redirect(url_for("media_library"))


@app.route("/media/delete", methods=["POST"])
@login_required
def media_delete():
    safe = secure_filename(request.form.get("name", ""))
    target = (MEDIA_DIR / safe).resolve() if safe else None
    if target and target.parent == MEDIA_DIR.resolve() and target.is_file():
        try:
            target.unlink()
            flash(f"Deleted {safe}", "success")
        except Exception as e:
            flash(f"Could not delete: {e}", "error")
    else:
        flash("File not found", "error")
    return redirect(url_for("media_library"))


# ── Scheduler ────────────────────────────────────────────────────

ensure_users_file()
init_analytics_db()

try:
    from apscheduler.schedulers.background import BackgroundScheduler
    from apscheduler.triggers.cron import CronTrigger
    import pytz

    scheduler = BackgroundScheduler()
    scheduler.add_job(
        _run_scheduled_analysis,
        CronTrigger(hour=7, minute=0, timezone=pytz.timezone("Europe/Dublin")),
        id="daily_seo_analysis",
        replace_existing=True,
    )
    app._scheduler = scheduler
    _reschedule_backup_job()
    scheduler.start()
except Exception:
    app._scheduler = None

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5050, debug=True)
