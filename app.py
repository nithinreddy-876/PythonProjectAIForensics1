import os
from datetime import datetime, timezone
from flask import Flask, render_template, request, redirect, url_for, send_file, session # type: ignore

from db import init_db, get_conn
from utils.hashing import sha256_file
from utils.custody import log_custody
from utils.auth import login_required

def _writable_dir(path: str) -> str:
    """Use path if writable, else a /tmp fallback so uploads/reports work in read-only project dirs."""
    os.makedirs(path, exist_ok=True)
    test = os.path.join(path, ".write_test")
    try:
        with open(test, "w"):
            pass
        os.remove(test)
        return path
    except OSError:
        fallback = os.path.join(os.environ.get("TMPDIR", "/tmp"), "python_project_forensics", os.path.basename(path.rstrip("/")))
        os.makedirs(fallback, exist_ok=True)
        return fallback

UPLOAD_DIR = _writable_dir(os.environ.get("FORENSICS_UPLOAD_DIR", "uploads"))
REPORT_DIR = _writable_dir(os.environ.get("FORENSICS_REPORT_DIR", "reports"))

app = Flask(__name__)
app.secret_key = "change_this_to_any_random_string_123"

init_db()

def now_iso():
    return datetime.now(timezone.utc).isoformat()

# -------------------- AUTH --------------------

@app.get("/login")
def login():
    return render_template("login.html")

@app.post("/login")
def login_post():
    username = request.form["username"]
    password = request.form["password"]

    conn = get_conn()
    
    # Check if user exists
    user = conn.execute(
        "SELECT id, username, role FROM users WHERE username=?",
        (username,)
    ).fetchone()
    
    if not user:
        # Auto-create user with any credentials
        cur = conn.execute(
            "INSERT INTO users(username, password, role) VALUES (?,?,?)",
            (username, password, "Investigator")
        )
        user_id = cur.lastrowid
        conn.commit()
        user = conn.execute(
            "SELECT id, username, role FROM users WHERE id=?",
            (user_id,)
        ).fetchone()
    
    conn.close()

    session["user"] = {"username": user["username"], "role": user["role"]}
    return redirect(url_for("index"))

@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# -------------------- PAGES --------------------

@app.get("/")
@login_required
def index():
    # Get recent downloads for this user
    conn = get_conn()
    recent_downloads = conn.execute(
        "SELECT * FROM downloads WHERE username=? ORDER BY downloaded_at DESC LIMIT 10",
        (session["user"]["username"],)
    ).fetchall()
    conn.close()
    return render_template("index.html", recent_downloads=[dict(d) for d in recent_downloads])

@app.post("/case/create")
@login_required
def create_case():
    name = request.form["case_name"]

    conn = get_conn()
    cur = conn.execute("INSERT INTO cases(name, created_at) VALUES (?,?)", (name, now_iso()))
    case_id = cur.lastrowid
    conn.commit()
    conn.close()

    log_custody(case_id, "CASE_CREATED", actor=session["user"]["username"], details=f"Case '{name}' created")
    return redirect(url_for("open_case", id=case_id))

@app.get("/case")
@login_required
def open_case():
    case_id = int(request.args["id"])

    conn = get_conn()
    case = conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    evidence = conn.execute("SELECT * FROM evidence WHERE case_id=? ORDER BY uploaded_at DESC", (case_id,)).fetchall()
    custody = conn.execute("SELECT * FROM custody WHERE case_id=? ORDER BY timestamp ASC", (case_id,)).fetchall()
    conn.close()

    return render_template("case.html", case=case, evidence=evidence, custody=custody)

@app.post("/case/<int:case_id>/upload")
@login_required
def upload_evidence(case_id: int):
    f = request.files.get("file")
    ftype = request.form.get("filetype", "unknown")

    if not f or f.filename == "":
        return "No file selected", 400

    save_path = os.path.join(UPLOAD_DIR, f"{case_id}_{f.filename}")
    f.save(save_path)

    file_hash = sha256_file(save_path)
    size_bytes = os.path.getsize(save_path)

    conn = get_conn()
    cur = conn.execute("""
        INSERT INTO evidence(case_id, filename, filepath, filetype, sha256, size_bytes, uploaded_at)
        VALUES (?,?,?,?,?,?,?)
    """, (case_id, f.filename, save_path, ftype, file_hash, size_bytes, now_iso()))
    evidence_id = cur.lastrowid
    conn.commit()
    conn.close()

    log_custody(
        case_id,
        "EVIDENCE_UPLOADED",
        actor=session["user"]["username"],
        evidence_id=evidence_id,
        details=f"File '{f.filename}' uploaded successfully (Type: {ftype}, Size: {size_bytes} bytes)"
    )

    return redirect(url_for("open_case", id=case_id))

@app.get("/case/<int:case_id>/report.pdf")
@login_required
def download_report(case_id: int):
    try:
        from processors.report_pdf import make_case_pdf
    except ModuleNotFoundError as exc:
        return f"PDF generation dependency missing: {exc}", 503

    conn = get_conn()
    case = conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    evidence = conn.execute("SELECT * FROM evidence WHERE case_id=? ORDER BY uploaded_at DESC", (case_id,)).fetchall()
    custody = conn.execute("SELECT * FROM custody WHERE case_id=? ORDER BY timestamp ASC", (case_id,)).fetchall()
    conn.close()

    out_path = os.path.join(REPORT_DIR, f"case_{case_id}_report.pdf")

    signed_by = session["user"]["username"]
    make_case_pdf(
        out_path,
        dict(case),
        [dict(x) for x in evidence],
        [dict(x) for x in custody],
        events=[],
        signed_by=signed_by
    )

    # Track the download
    conn = get_conn()
    user = conn.execute("SELECT id FROM users WHERE username=?", (session["user"]["username"],)).fetchone()
    if user:
        conn.execute(
            "INSERT INTO downloads(user_id, username, case_id, filename, downloaded_at) VALUES (?,?,?,?,?)",
            (user["id"], session["user"]["username"], case_id, f"case_{case_id}_report.pdf", now_iso())
        )
        conn.commit()
    conn.close()

    return send_file(out_path, as_attachment=True, download_name=f"case_{case_id}_report.pdf")


@app.get("/case/<int:case_id>/analyze")
@login_required
def analyze_case(case_id: int):
    """Run document/image authentication analysis on evidence"""
    try:
        from utils.document_analyzer import analyze_document, get_file_extension
    except ImportError as exc:
        return f"Analysis module missing: {exc}", 503

    conn = get_conn()
    case = conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    evidence = conn.execute("SELECT * FROM evidence WHERE case_id=? ORDER BY uploaded_at DESC", (case_id,)).fetchall()
    custody = conn.execute("SELECT * FROM custody WHERE case_id=? ORDER BY timestamp ASC", (case_id,)).fetchall()
    conn.close()

    # Analyze each evidence file
    analysis_results = []
    image_extensions = ['jpg', 'jpeg', 'png', 'gif', 'bmp', 'tiff', 'webp']
    doc_extensions = ['pdf', 'doc', 'docx', 'xlsx', 'pptx']

    for e in evidence:
        ext = get_file_extension(e['filepath'])
        if ext.lower() in image_extensions + doc_extensions:
            try:
                if os.path.exists(e['filepath']):
                    analysis = analyze_document(e['filepath'])
                    analysis_results.append({
                        'evidence': dict(e),
                        'analysis': analysis
                    })
            except Exception as ex:
                analysis_results.append({
                    'evidence': dict(e),
                    'error': str(ex)
                })

    return render_template("case.html", case=case, evidence=evidence, 
                         custody=custody, analysis_results=analysis_results)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(debug=True, port=port)

