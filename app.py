
import os
import math
from io import BytesIO
from datetime import timedelta, date, datetime, timezone
from functools import wraps
import tempfile


from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, g, send_file
)

from dotenv import load_dotenv
from supabase import create_client
from flask_session import Session
from cachelib.file import FileSystemCache

cache_path = os.path.join(tempfile.gettempdir(), "flask_session")

# =========================================
# 1. KONFIGURASI
# =========================================

load_dotenv()

app = Flask(__name__)

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")
FLASK_SECRET_KEY = os.getenv("FLASK_SECRET_KEY")

if not all([SUPABASE_URL, SUPABASE_KEY, FLASK_SECRET_KEY]):
    raise RuntimeError("Konfigurasi .env belum lengkap.")

app.config.update(
    SECRET_KEY=FLASK_SECRET_KEY,
    SESSION_TYPE="cachelib",
    SESSION_CACHELIB=FileSystemCache(
        cache_dir=cache_path,
        threshold=500
    ),
    SESSION_SERIALIZATION_FORMAT="json",
    SESSION_PERMANENT=True,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False
)

Session(app)


# =========================================
# 2. KONEKSI SUPABASE
# =========================================

def get_supabase():
    return create_client(SUPABASE_URL, SUPABASE_KEY)


# =========================================
# 3. AUTENTIKASI DAN PEMBATASAN AKSES BERDASARKAN ROLE
# =========================================

VALID_ROLES = {"admin", "kepala", "ketua_tim", "kasubbag"}

ROLE_DASHBOARD_ENDPOINTS = {
    "admin": "admin_dashboard",
    "kepala": "kepala_dashboard",
    "ketua_tim": "ketua_tim_dashboard",
    "kasubbag": "kasubbag_dashboard",
}


ROLE_ASSESSMENTS_ENDPOINTS = {
    "kepala": "kepala_penilaian_saya",
    "ketua_tim": "ketua_tim_penilaian_saya",
    "kasubbag": "kasubbag_penilaian_saya",
}

ROLE_LABELS = {
    "admin": "Administrator",
    "kepala": "Kepala BPS Kabupaten Konawe",
    "ketua_tim": "Ketua Tim",
    "kasubbag": "Kasubbag",
}


def role_required(required_role):
    """Memvalidasi sesi Supabase dan membatasi route untuk role tertentu."""
    def decorator(function):
        @wraps(function)
        def wrapper(*args, **kwargs):
            access_token = session.get("sb_access_token")
            refresh_token = session.get("sb_refresh_token")

            if not access_token or not refresh_token:
                return redirect(url_for("login"))

            try:
                sb = get_supabase()
                sb.auth.set_session(access_token, refresh_token)

                auth_result = sb.auth.get_user()
                user = auth_result.user
                if not user:
                    raise ValueError("User tidak ditemukan.")

                profile_result = (
                    sb.table("profiles")
                    .select("id, full_name, role")
                    .eq("id", user.id)
                    .limit(1)
                    .execute()
                )

                if not profile_result.data:
                    raise ValueError("Profil pengguna tidak ditemukan.")

                profile = profile_result.data[0]
                actual_role = profile.get("role")
                if actual_role not in VALID_ROLES:
                    raise ValueError("Role pengguna tidak dikenali.")

                # Simpan token terbaru jika Supabase memperbaruinya.
                current_session = sb.auth.get_session()
                if current_session:
                    session["sb_access_token"] = current_session.access_token
                    session["sb_refresh_token"] = current_session.refresh_token

                session["profile_id"] = profile["id"]
                session["role"] = actual_role

                g.supabase = sb
                g.current_profile = profile
                if actual_role == "admin":
                    g.admin_profile = profile

                if actual_role != required_role:
                    flash("Anda tidak memiliki akses ke halaman tersebut.", "error")
                    endpoint = ROLE_DASHBOARD_ENDPOINTS[actual_role]
                    return redirect(url_for(endpoint))

            except Exception:
                app.logger.exception("Validasi sesi pengguna gagal")
                session.clear()
                flash("Sesi berakhir. Silakan login kembali.", "error")
                return redirect(url_for("login"))

            return function(*args, **kwargs)

        return wrapper
    return decorator


def admin_required(function):
    """Kompatibilitas dengan seluruh route Admin yang sudah ada."""
    return role_required("admin")(function)


# =========================================
# 4. HALAMAN UTAMA DAN LOGIN BERSAMA
# =========================================

@app.route("/")
def index():
    role = session.get("role")
    endpoint = ROLE_DASHBOARD_ENDPOINTS.get(role)
    if endpoint and session.get("sb_access_token"):
        return redirect(url_for(endpoint))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"], endpoint="login")
@app.route("/admin/login", methods=["GET", "POST"], endpoint="admin_login")
def login():
    """Satu halaman login untuk Admin, Kepala, Ketua Tim, dan Kasubbag."""
    current_role = session.get("role")
    if current_role in ROLE_DASHBOARD_ENDPOINTS and session.get("sb_access_token"):
        return redirect(url_for(ROLE_DASHBOARD_ENDPOINTS[current_role]))

    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Email dan password wajib diisi.", "error")
            return render_template("login_admin.html")

        sb = None
        try:
            sb = get_supabase()
            result = sb.auth.sign_in_with_password({
                "email": email,
                "password": password
            })

            user = result.user
            auth_session = result.session
            if not user or not auth_session:
                raise ValueError("Autentikasi gagal.")

            profile_result = (
                sb.table("profiles")
                .select("id, full_name, role")
                .eq("id", user.id)
                .limit(1)
                .execute()
            )

            if not profile_result.data:
                sb.auth.sign_out()
                flash("Profil pengguna belum terdaftar. Hubungi Admin.", "error")
                return render_template("login_admin.html")

            profile = profile_result.data[0]
            role = profile.get("role")

            if role not in VALID_ROLES:
                sb.auth.sign_out()
                flash("Role akun tidak dikenali. Hubungi Admin.", "error")
                return render_template("login_admin.html")

            # Membuat sesi aplikasi baru setelah role diverifikasi.
            session.clear()
            session.permanent = True
            session["sb_access_token"] = auth_session.access_token
            session["sb_refresh_token"] = auth_session.refresh_token
            session["profile_id"] = profile["id"]
            session["role"] = role
            if role == "admin":
                session["admin_id"] = user.id

            flash(f"Login berhasil. Selamat datang, {profile.get('full_name') or 'Pengguna'}!", "success")
            return redirect(url_for(ROLE_DASHBOARD_ENDPOINTS[role]))

        except Exception:
            app.logger.exception("Login pengguna gagal")
            if sb is not None:
                try:
                    sb.auth.sign_out()
                except Exception:
                    app.logger.exception("Pembersihan sesi login gagal")
            flash("Login gagal. Periksa email, password, dan koneksi Anda.", "error")

    return render_template("login_admin.html")


# =========================================
# 6. DASHBOARD ADMIN
# =========================================

# =========================================
# 7. DATA PEGAWAI - MENAMPILKAN DATA
# =========================================

@app.route("/admin/pegawai")
@admin_required
def admin_employees():

    keyword = request.args.get("q", "").strip()
    search_field = request.args.get("field", "full_name")

    if search_field not in ["full_name", "employee_number"]:
        search_field = "full_name"

    try:
        query = (
            g.supabase
            .table("employees")
            .select("*")
            .order("full_name")
        )

        if keyword:
            query = query.ilike(search_field, f"%{keyword}%")

        result = query.execute()

        return render_template(
            "pegawai.html",
            employees=result.data or [],
            keyword=keyword,
            search_field=search_field
        )

    except Exception:
        app.logger.exception("Gagal mengambil data pegawai")
        flash("Gagal mengambil data pegawai.", "error")

        return render_template(
            "pegawai.html",
            employees=[],
            keyword=keyword,
            search_field=search_field
        )


# =========================================
# 8. MENAMBAHKAN PEGAWAI
# =========================================


@app.route("/admin/pegawai/tambah", methods=["GET", "POST"])
@admin_required
def admin_employee_new():

    if request.method == "GET":
        return render_template(
            "pegawai_form.html",
            employee=None,
            page_title="Tambah Pegawai",
            form_data={}
        )

    employee_number = request.form.get(
        "employee_number", ""
    ).strip()

    full_name = request.form.get(
        "full_name", ""
    ).strip()

    position = request.form.get(
        "position", ""
    ).strip()

    department = request.form.get(
        "department", ""
    ).strip()

    email = request.form.get(
        "email", ""
    ).strip()

    phone = request.form.get(
        "phone", ""
    ).strip()

    is_active = request.form.get("is_active") == "true"

    form_data = request.form.to_dict()

    # Validasi data wajib
    if not employee_number or not full_name:
        flash("NIP dan nama pegawai wajib diisi.", "error")

        return render_template(
            "pegawai_form.html",
            employee=None,
            page_title="Tambah Pegawai",
            form_data=form_data
        ), 400

    if len(employee_number) > 50 or len(full_name) > 150:
        flash("NIP atau nama melebihi batas karakter.", "error")

        return render_template(
            "pegawai_form.html",
            employee=None,
            page_title="Tambah Pegawai",
            form_data=form_data
        ), 400

    try:
        # CEK APAKAH NIP SUDAH TERDAFTAR
        duplicate = (
            g.supabase
            .table("employees")
            .select("id")
            .eq("employee_number", employee_number)
            .limit(1)
            .execute()
        )

        if duplicate.data:
            flash(
                f"NIP {employee_number} sudah terdaftar. "
                "Silakan gunakan NIP yang berbeda.",
                "error"
            )

            return render_template(
                "pegawai_form.html",
                employee=None,
                page_title="Tambah Pegawai",
                form_data=form_data
            ), 409

        # DATA YANG AKAN DISIMPAN
        payload = {
            "employee_number": employee_number,
            "full_name": full_name,
            "position": position or None,
            "department": department or None,
            "email": email or None,
            "phone": phone or None,
            "is_active": is_active
        }

        # SIMPAN KE SUPABASE
        g.supabase.table("employees").insert(
            payload
        ).execute()

        # PESAN BERHASIL
        flash(
            f"Data pegawai {full_name} berhasil disimpan!",
            "success"
        )

        # LANGSUNG KEMBALI KE DAFTAR PEGAWAI
        return redirect(
            url_for("admin_employees"),
            code=303
        )

    except Exception as error:
        app.logger.exception("Gagal menyimpan pegawai")

        if (
            getattr(error, "code", None) == "23505"
            or "23505" in str(error)
        ):
            flash(
                "NIP sudah terdaftar. Silakan periksa kembali.",
                "error"
            )
        else:
            flash(
                "Data pegawai gagal disimpan. "
                "Silakan periksa kembali.",
                "error"
            )

        return render_template(
            "pegawai_form.html",
            employee=None,
            page_title="Tambah Pegawai",
            form_data=form_data
        ), 400

# =========================================
# 9. MENGUBAH DATA PEGAWAI
# =========================================

@app.route(
    "/admin/pegawai/<uuid:employee_id>/edit",
    methods=["GET", "POST"]
)
@admin_required
def admin_employee_edit(employee_id):

    employee_id = str(employee_id)

    try:
        result = (
            g.supabase.table("employees")
            .select("*")
            .eq("id", employee_id)
            .limit(1)
            .execute()
        )

        if not result.data:
            flash("Data pegawai tidak ditemukan.", "error")
            return redirect(url_for("admin_employees"))

        employee = result.data[0]

        if request.method == "POST":

            employee_number = request.form.get(
                "employee_number", ""
            ).strip()

            full_name = request.form.get(
                "full_name", ""
            ).strip()

            if not employee_number or not full_name:
                flash("NIP dan nama wajib diisi.", "error")
                return redirect(
                    url_for("admin_employee_edit", employee_id=employee_id)
                )

            if len(employee_number) > 50 or len(full_name) > 150:
                flash("NIP atau nama melebihi batas karakter.", "error")
                return redirect(
                    url_for("admin_employee_edit", employee_id=employee_id)
                )

            payload = {
                "employee_number": employee_number,
                "full_name": full_name,
                "position": request.form.get("position", "").strip() or None,
                "department": request.form.get("department", "").strip() or None,
                "email": request.form.get("email", "").strip() or None,
                "phone": request.form.get("phone", "").strip() or None,
                "is_active": request.form.get("is_active") == "true"
            }

            g.supabase.table("employees").update(
                payload
            ).eq("id", employee_id).execute()

            flash("Data pegawai berhasil diperbarui.", "success")

            return redirect(url_for("admin_employees"))

        return render_template(
            "pegawai_form.html",
            employee=employee,
            page_title="Edit Data Pegawai"
        )

    except Exception:
        app.logger.exception("Gagal memproses edit pegawai")
        flash("Gagal memproses data pegawai.", "error")
        return redirect(url_for("admin_employees"))


# =========================================
# 10. MENGHAPUS DATA PEGAWAI
# =========================================

@app.route(
    "/admin/pegawai/<uuid:employee_id>/hapus",
    methods=["POST"]
)
@admin_required
def admin_employee_delete(employee_id):

    try:
        g.supabase.table("employees").delete().eq(
            "id", str(employee_id)
        ).execute()

        flash("Data pegawai berhasil dihapus.", "success")

    except Exception:
        app.logger.exception("Gagal menghapus pegawai")

        flash(
            "Data tidak dapat dihapus. "
            "Pegawai mungkin sudah memiliki riwayat penilaian. "
            "Gunakan status nonaktif jika masih memiliki riwayat.",
            "error"
        )

    return redirect(url_for("admin_employees"))



# =========================================
# DASHBOARD ADMIN DINAMIS
# =========================================

@app.route("/admin/dashboard")
@admin_required
def admin_dashboard():

    try:
        # Mengambil data pegawai
        employee_result = (
            g.supabase
            .table("employees")
            .select("id, is_active")
            .execute()
        )

        employees = employee_result.data or []

        total_employees = len(employees)

        active_employees = sum(
            1 for employee in employees
            if employee["is_active"]
        )

        # Mengambil data periode
        period_result = (
            g.supabase
            .table("assessment_periods")
            .select("id, status")
            .execute()
        )

        periods = period_result.data or []

        total_periods = len(periods)

        active_periods = sum(
            1 for period in periods
            if period["status"] == "active"
        )

        # Mengambil data penilaian
        assessment_result = (
            g.supabase
            .table("assessments")
            .select("id, status")
            .execute()
        )

        assessments = assessment_result.data or []

        total_assessments = len(assessments)

        draft_assessments = sum(
            1 for item in assessments
            if item["status"] == "draft"
        )

        approved_assessments = sum(
            1 for item in assessments
            if item["status"] == "approved"
        )

        return render_template(
            "admin_dashboard.html",
            admin_name=g.admin_profile["full_name"],
            total_employees=total_employees,
            active_employees=active_employees,
            total_periods=total_periods,
            active_periods=active_periods,
            total_assessments=total_assessments,
            draft_assessments=draft_assessments,
            approved_assessments=approved_assessments
        )

    except Exception:
        app.logger.exception("Gagal memuat dashboard")

        flash(
            "Gagal mengambil statistik dashboard.",
            "error"
        )

        return redirect(url_for("admin_login"))



# =========================================
# DASHBOARD KEPALA BPS, KETUA TIM, DAN KASUBBAG
# =========================================

def render_role_dashboard(role):
    """Mengambil bagian penilaian yang menjadi tanggung jawab role aktif."""
    try:
        section_result = (
            g.supabase.table("assessment_sections")
            .select("id, assessment_id, responsible_role, status, submitted_at, created_at")
            .eq("responsible_role", role)
            .order("created_at", desc=True)
            .execute()
        )
        sections = section_result.data or []

        assessment_ids = list({item["assessment_id"] for item in sections})
        assessments = []
        if assessment_ids:
            assessment_result = (
                g.supabase.table("assessments")
                .select("id, employee_id, period_id, status, created_at")
                .in_("id", assessment_ids)
                .execute()
            )
            assessments = assessment_result.data or []

        assessment_map = {item["id"]: item for item in assessments}
        employee_ids = list({item["employee_id"] for item in assessments})
        period_ids = list({item["period_id"] for item in assessments})

        employees = []
        periods = []
        if employee_ids:
            employee_result = (
                g.supabase.table("employees")
                .select("id, employee_number, full_name, position, department")
                .in_("id", employee_ids)
                .execute()
            )
            employees = employee_result.data or []

        if period_ids:
            period_result = (
                g.supabase.table("assessment_periods")
                .select("id, period_name, month, year")
                .in_("id", period_ids)
                .execute()
            )
            periods = period_result.data or []

        employee_map = {item["id"]: item for item in employees}
        period_map = {item["id"]: item for item in periods}

        rows = []
        for section in sections:
            assessment = assessment_map.get(section["assessment_id"], {})
            employee = employee_map.get(assessment.get("employee_id"), {})
            period = period_map.get(assessment.get("period_id"), {})
            rows.append({
                "section": section,
                "assessment": assessment,
                "employee": employee,
                "period": period,
            })

        counts = {
            "total": len(rows),
            "pending": sum(1 for item in rows if item["section"].get("status") == "pending"),
            "in_progress": sum(1 for item in rows if item["section"].get("status") == "in_progress"),
            "submitted": sum(1 for item in rows if item["section"].get("status") == "submitted"),
        }

        return render_template(
            "assessor_dashboard.html",
            profile=g.current_profile,
            role=role,
            role_label=ROLE_LABELS[role],
            dashboard_endpoint=ROLE_DASHBOARD_ENDPOINTS[role],
            assessments_endpoint=ROLE_ASSESSMENTS_ENDPOINTS[role],
            rows=rows,
            counts=counts,
        )

    except Exception:
        app.logger.exception("Gagal memuat dashboard penilai: %s", role)
        flash("Gagal mengambil daftar penilaian. Periksa koneksi dan izin database.", "error")
        return render_template(
            "assessor_dashboard.html",
            profile=g.current_profile,
            role=role,
            role_label=ROLE_LABELS[role],
            dashboard_endpoint=ROLE_DASHBOARD_ENDPOINTS[role],
            assessments_endpoint=ROLE_ASSESSMENTS_ENDPOINTS[role],
            rows=[],
            counts={"total": 0, "pending": 0, "in_progress": 0, "submitted": 0},
        )


@app.route("/kepala/dashboard")
@role_required("kepala")
def kepala_dashboard():
    """Dashboard Kepala BPS: rekap nilai sementara dan nilai yang telah di-ACC Admin."""
    try:
        selected_period = (request.args.get("periode") or "").strip()
        context = _get_rekap_context(g.supabase, selected_period)

        assessment_ids = [item["id"] for item in context["recap_data"]]
        section_map = {}
        if assessment_ids:
            section_rows = (
                g.supabase.table("assessment_sections")
                .select("assessment_id, responsible_role, status, submitted_at")
                .in_("assessment_id", assessment_ids)
                .execute()
            ).data or []
            for section in section_rows:
                section_map.setdefault(section["assessment_id"], {})[section["responsible_role"]] = section

        role_labels = {"kepala": "Kepala BPS", "ketua_tim": "Ketua Tim", "kasubbag": "Kasubbag"}
        for item in context["recap_data"]:
            sections = section_map.get(item["id"], {})
            item["section_statuses"] = {
                role: sections.get(role, {}).get("status", "pending")
                for role in ("kepala", "ketua_tim", "kasubbag")
            }
            item["section_status_labels"] = {
                role: ("Terkirim" if sections.get(role, {}).get("status") == "submitted" else
                       "Sedang diproses" if sections.get(role, {}).get("status") == "in_progress" else "Belum dimulai")
                for role in ("kepala", "ketua_tim", "kasubbag")
            }
            item["status_label"] = {
                "draft": "Draft / Sementara",
                "submitted": "Menunggu ACC Admin",
                "approved": "Disetujui Admin",
            }.get(item.get("status"), item.get("status", "-"))

        approved_count = sum(1 for item in context["recap_data"] if item.get("status") == "approved")
        pending_count = len(context["recap_data"]) - approved_count
        return render_template(
            "kepala_dashboard_rekap.html",
            profile=g.current_profile,
            role_label=ROLE_LABELS["kepala"],
            dashboard_endpoint=ROLE_DASHBOARD_ENDPOINTS["kepala"],
            **context,
            approved_count=approved_count,
            pending_count=pending_count,
        )
    except Exception:
        app.logger.exception("Gagal memuat rekapitulasi Kepala BPS")
        flash("Rekapitulasi belum dapat dimuat. Periksa koneksi dan izin database.", "error")
        return render_role_dashboard("kepala")


@app.route("/ketua-tim/dashboard")
@role_required("ketua_tim")
def ketua_tim_dashboard():
    return render_role_dashboard("ketua_tim")


@app.route("/kasubbag/dashboard")
@role_required("kasubbag")
def kasubbag_dashboard():
    return render_role_dashboard("kasubbag")


# =========================================
# HALAMAN TERPISAH: PENILAIAN SAYA
# =========================================

def render_role_assessments(role):
    """Menampilkan seluruh tugas penilaian khusus untuk role yang sedang login."""
    empty_counts = {"total": 0, "pending": 0, "in_progress": 0, "submitted": 0}
    try:
        section_result = (
            g.supabase.table("assessment_sections")
            .select("id, assessment_id, responsible_role, status, submitted_at, created_at")
            .eq("responsible_role", role)
            .order("created_at", desc=True)
            .execute()
        )
        sections = section_result.data or []

        assessment_ids = list({item["assessment_id"] for item in sections})
        assessments = []
        if assessment_ids:
            assessment_result = (
                g.supabase.table("assessments")
                .select("id, employee_id, period_id, status, created_at")
                .in_("id", assessment_ids)
                .execute()
            )
            assessments = assessment_result.data or []

        assessment_map = {item["id"]: item for item in assessments}
        employee_ids = list({item["employee_id"] for item in assessments if item.get("employee_id")})
        period_ids = list({item["period_id"] for item in assessments if item.get("period_id")})

        employees = []
        periods = []
        if employee_ids:
            employee_result = (
                g.supabase.table("employees")
                .select("id, employee_number, full_name, position, department")
                .in_("id", employee_ids)
                .execute()
            )
            employees = employee_result.data or []

        if period_ids:
            period_result = (
                g.supabase.table("assessment_periods")
                .select("id, period_name, month, year")
                .in_("id", period_ids)
                .execute()
            )
            periods = period_result.data or []

        employee_map = {item["id"]: item for item in employees}
        period_map = {item["id"]: item for item in periods}
        rows = []
        for section in sections:
            assessment = assessment_map.get(section["assessment_id"], {})
            employee = employee_map.get(assessment.get("employee_id"), {})
            period = period_map.get(assessment.get("period_id"), {})
            rows.append({
                "section": section,
                "assessment": assessment,
                "employee": employee,
                "period": period,
            })

        counts = {
            "total": len(rows),
            "pending": sum(1 for item in rows if item["section"].get("status") == "pending"),
            "in_progress": sum(1 for item in rows if item["section"].get("status") == "in_progress"),
            "submitted": sum(1 for item in rows if item["section"].get("status") == "submitted"),
        }

        return render_template(
            "assessor_penilaian_saya.html",
            profile=g.current_profile,
            role=role,
            role_label=ROLE_LABELS[role],
            dashboard_endpoint=ROLE_DASHBOARD_ENDPOINTS[role],
            assessments_endpoint=ROLE_ASSESSMENTS_ENDPOINTS[role],
            rows=rows,
            counts=counts,
        )
    except Exception:
        app.logger.exception("Gagal memuat halaman Penilaian Saya: %s", role)
        flash("Gagal mengambil daftar penilaian. Periksa koneksi dan izin database.", "error")
        return render_template(
            "assessor_penilaian_saya.html",
            profile=g.current_profile,
            role=role,
            role_label=ROLE_LABELS[role],
            dashboard_endpoint=ROLE_DASHBOARD_ENDPOINTS[role],
            assessments_endpoint=ROLE_ASSESSMENTS_ENDPOINTS[role],
            rows=[],
            counts=empty_counts,
        )


@app.route("/kepala/penilaian-saya")
@role_required("kepala")
def kepala_penilaian_saya():
    return render_role_assessments("kepala")


@app.route("/ketua-tim/penilaian-saya")
@role_required("ketua_tim")
def ketua_tim_penilaian_saya():
    return render_role_assessments("ketua_tim")


@app.route("/kasubbag/penilaian-saya")
@role_required("kasubbag")
def kasubbag_penilaian_saya():
    return render_role_assessments("kasubbag")


# =========================================
# FORM PENILAIAN KETUA TIM
# =========================================

@app.route("/ketua-tim/penilaian/<uuid:assessment_id>", methods=["GET", "POST"])
@role_required("ketua_tim")
def ketua_tim_assessment_form(assessment_id):
    """Form Ketua Tim untuk Kuantitas, Kecepatan, dan Kualitas IK."""
    assessment_id = str(assessment_id)
    profile_id = g.current_profile["id"]

    try:
        section_result = (
            g.supabase.table("assessment_sections")
            .select("id, assessment_id, responsible_role, status, submitted_by, submitted_at")
            .eq("assessment_id", assessment_id)
            .eq("responsible_role", "ketua_tim")
            .limit(1)
            .execute()
        )
        if not section_result.data:
            flash("Bagian penilaian Ketua Tim tidak ditemukan atau bukan tugas akun ini.", "error")
            return redirect(url_for("ketua_tim_dashboard"))
        section = section_result.data[0]

        assessment_result = (
            g.supabase.table("assessments")
            .select("id, employee_id, period_id, status")
            .eq("id", assessment_id)
            .limit(1)
            .execute()
        )
        if not assessment_result.data:
            flash("Data penilaian tidak ditemukan.", "error")
            return redirect(url_for("ketua_tim_dashboard"))
        assessment = assessment_result.data[0]

        employee_result = (
            g.supabase.table("employees")
            .select("id, employee_number, full_name, position, department")
            .eq("id", assessment["employee_id"])
            .limit(1)
            .execute()
        )
        period_result = (
            g.supabase.table("assessment_periods")
            .select("id, period_name, month, year, start_date, end_date")
            .eq("id", assessment["period_id"])
            .limit(1)
            .execute()
        )
        employee = employee_result.data[0] if employee_result.data else {}
        period = period_result.data[0] if period_result.data else {}

        indicator_result = (
            g.supabase.table("indicators")
            .select("id, indicator_name, category, scoring_method, description, max_score, deduction_percent, responsible_role")
            .eq("responsible_role", "ketua_tim")
            .eq("is_active", True)
            .order("indicator_name")
            .execute()
        )
        indicators = indicator_result.data or []
        if len(indicators) != 3:
            raise RuntimeError(
                "Jumlah indikator aktif Ketua Tim bukan 3. Periksa responsible_role dan status is_active pada tabel indicators."
            )

        score_result = (
            g.supabase.table("assessment_scores")
            .select("id, indicator_id, raw_value, score, notes, valid_count, total_count, recorded_by")
            .eq("assessment_id", assessment_id)
            .execute()
        )
        scores = score_result.data or []
        score_map = {item["indicator_id"]: item for item in scores}

        if request.method == "POST":
            if section.get("status") == "submitted":
                flash("Bagian penilaian ini sudah dikirim dan tidak dapat diubah.", "error")
                return redirect(url_for("ketua_tim_assessment_form", assessment_id=assessment_id))

            if assessment.get("status") != "draft":
                flash("Penilaian sudah tidak berstatus draft sehingga tidak dapat diubah.", "error")
                return redirect(url_for("ketua_tim_dashboard"))

            pending_payloads = []
            for indicator in indicators:
                indicator_id = indicator["id"]
                raw_text = request.form.get(f"indicator_{indicator_id}", "").strip()
                valid_count_text = request.form.get(f"valid_count_{indicator_id}", "").strip()
                total_count_text = request.form.get(f"total_count_{indicator_id}", "").strip()
                additional_notes = request.form.get(f"notes_{indicator_id}", "").strip()

                result = calculate_indicator_score(
                    indicator,
                    raw_text,
                    valid_count_text,
                    total_count_text
                )
                notes = result["notes"]
                if additional_notes:
                    notes = f"{notes} Catatan: {additional_notes}".strip()

                pending_payloads.append({
                    "assessment_id": assessment_id,
                    "indicator_id": indicator_id,
                    "raw_value": result["raw_value"],
                    "score": result["score"],
                    "notes": notes or None,
                    "valid_count": result["valid_count"],
                    "total_count": result["total_count"],
                    "recorded_by": profile_id,
                })

            # Simpan per indikator. Jika terjadi kegagalan di tengah proses,
            # status bagian belum dikirim sehingga pengguna dapat mencoba lagi.
            for payload in pending_payloads:
                existing = score_map.get(payload["indicator_id"])
                if existing:
                    (
                        g.supabase.table("assessment_scores")
                        .update(payload)
                        .eq("id", existing["id"])
                        .execute()
                    )
                else:
                    g.supabase.table("assessment_scores").insert(payload).execute()

            section_update = (
                g.supabase.table("assessment_sections")
                .update({
                    "status": "submitted",
                    "submitted_by": profile_id,
                    "submitted_at": datetime.now(timezone.utc).isoformat(),
                })
                .eq("id", section["id"])
                .eq("responsible_role", "ketua_tim")
                .select("id")
                .execute()
            )
            if not section_update.data:
                raise RuntimeError("Nilai tersimpan, tetapi status bagian belum berhasil diperbarui. Muat ulang halaman dan periksa statusnya.")

            flash("Tiga indikator penilaian Ketua Tim berhasil disimpan dan dikirim.", "success")
            return redirect(url_for("ketua_tim_dashboard"), code=303)

        return render_template(
            "ketua_tim_assessment_form.html",
            profile=g.current_profile,
            role_label=ROLE_LABELS["ketua_tim"],
            dashboard_endpoint=ROLE_DASHBOARD_ENDPOINTS["ketua_tim"],
            assessment=assessment,
            section=section,
            employee=employee,
            period=period,
            indicators=indicators,
            score_map=score_map,
            read_only=(section.get("status") == "submitted" or assessment.get("status") != "draft"),
        )

    except ValueError as error:
        flash(str(error), "error")
        return redirect(url_for("ketua_tim_assessment_form", assessment_id=assessment_id))
    except Exception:
        app.logger.exception("Gagal memuat atau menyimpan penilaian Ketua Tim")
        flash("Penilaian gagal diproses. Periksa terminal Flask untuk detail error.", "error")
        return redirect(url_for("ketua_tim_dashboard"))


# =========================================
# FORM PENILAIAN KEPALA BPS
# =========================================

@app.route("/kepala/penilaian/<uuid:assessment_id>", methods=["GET", "POST"])
@role_required("kepala")
def kepala_assessment_form(assessment_id):
    """Form Kepala BPS untuk indikator Kualitas (Penilaian Pimpinan)."""
    assessment_id = str(assessment_id)
    profile_id = g.current_profile["id"]

    try:
        section_result = (
            g.supabase.table("assessment_sections")
            .select("id, assessment_id, responsible_role, status, submitted_by, submitted_at")
            .eq("assessment_id", assessment_id)
            .eq("responsible_role", "kepala")
            .limit(1)
            .execute()
        )
        if not section_result.data:
            flash("Bagian penilaian Kepala BPS tidak ditemukan atau bukan tugas akun ini.", "error")
            return redirect(url_for("kepala_dashboard"))
        section = section_result.data[0]

        assessment_result = (
            g.supabase.table("assessments")
            .select("id, employee_id, period_id, status")
            .eq("id", assessment_id)
            .limit(1)
            .execute()
        )
        if not assessment_result.data:
            flash("Data penilaian tidak ditemukan.", "error")
            return redirect(url_for("kepala_dashboard"))
        assessment = assessment_result.data[0]

        employee_result = (
            g.supabase.table("employees")
            .select("id, employee_number, full_name, position, department")
            .eq("id", assessment["employee_id"])
            .limit(1)
            .execute()
        )
        period_result = (
            g.supabase.table("assessment_periods")
            .select("id, period_name, month, year, start_date, end_date")
            .eq("id", assessment["period_id"])
            .limit(1)
            .execute()
        )
        employee = employee_result.data[0] if employee_result.data else {}
        period = period_result.data[0] if period_result.data else {}

        indicator_result = (
            g.supabase.table("indicators")
            .select("id, indicator_name, category, scoring_method, description, max_score, responsible_role")
            .eq("responsible_role", "kepala")
            .eq("is_active", True)
            .order("indicator_name")
            .execute()
        )
        indicators = indicator_result.data or []
        if len(indicators) != 1:
            raise RuntimeError(
                "Jumlah indikator aktif Kepala BPS bukan 1. Periksa responsible_role dan status is_active pada tabel indicators."
            )

        indicator = indicators[0]
        if indicator.get("scoring_method") != "percentage":
            raise RuntimeError(
                "Indikator Kualitas (Penilaian Pimpinan) harus menggunakan metode percentage."
            )

        score_result = (
            g.supabase.table("assessment_scores")
            .select("id, indicator_id, raw_value, score, notes, recorded_by")
            .eq("assessment_id", assessment_id)
            .eq("indicator_id", indicator["id"])
            .limit(1)
            .execute()
        )
        saved_score = score_result.data[0] if score_result.data else {}

        if request.method == "POST":
            if section.get("status") == "submitted":
                flash("Bagian penilaian Kepala BPS sudah dikirim dan tidak dapat diubah.", "error")
                return redirect(url_for("kepala_assessment_form", assessment_id=assessment_id))

            if assessment.get("status") != "draft":
                flash("Penilaian sudah tidak berstatus draft sehingga tidak dapat diubah.", "error")
                return redirect(url_for("kepala_dashboard"))

            raw_text = request.form.get(f"indicator_{indicator['id']}", "").strip()
            if not raw_text:
                raise ValueError("Nilai Kualitas (Penilaian Pimpinan) wajib diisi.")

            try:
                value = float(raw_text)
            except ValueError as exc:
                raise ValueError("Nilai kualitas harus berupa angka.") from exc

            max_score = min(float(indicator.get("max_score") or 100), 100.0)
            if not math.isfinite(value) or not 0 <= value <= max_score:
                raise ValueError(
                    f"Nilai kualitas harus berada antara 0 sampai {max_score:g}."
                )

            additional_notes = request.form.get(
                f"notes_{indicator['id']}", ""
            ).strip()
            notes = "Penilaian kualitas oleh Kepala BPS."
            if additional_notes:
                notes = f"{notes} Catatan: {additional_notes}"

            payload = {
                "assessment_id": assessment_id,
                "indicator_id": indicator["id"],
                "raw_value": value,
                "score": round(value, 2),
                "notes": notes,
                "valid_count": None,
                "total_count": None,
                "recorded_by": profile_id,
            }

            if saved_score:
                (
                    g.supabase.table("assessment_scores")
                    .update(payload)
                    .eq("id", saved_score["id"])
                    .execute()
                )
            else:
                g.supabase.table("assessment_scores").insert(payload).execute()

            section_update = (
                g.supabase.table("assessment_sections")
                .update({
                    "status": "submitted",
                    "submitted_by": profile_id,
                    "submitted_at": datetime.now(timezone.utc).isoformat(),
                })
                .eq("id", section["id"])
                .eq("responsible_role", "kepala")
                .select("id")
                .execute()
            )
            if not section_update.data:
                raise RuntimeError(
                    "Nilai tersimpan, tetapi status bagian belum berhasil diperbarui. Muat ulang halaman dan periksa statusnya."
                )

            flash("Penilaian Kualitas oleh Kepala BPS berhasil disimpan dan dikirim.", "success")
            return redirect(url_for("kepala_dashboard"), code=303)

        return render_template(
            "kepala_assessment_form.html",
            profile=g.current_profile,
            role_label=ROLE_LABELS["kepala"],
            dashboard_endpoint=ROLE_DASHBOARD_ENDPOINTS["kepala"],
            assessment=assessment,
            section=section,
            employee=employee,
            period=period,
            indicator=indicator,
            saved_score=saved_score,
            read_only=(section.get("status") == "submitted" or assessment.get("status") != "draft"),
        )

    except ValueError as error:
        flash(str(error), "error")
        return redirect(url_for("kepala_assessment_form", assessment_id=assessment_id))
    except Exception:
        app.logger.exception("Gagal memuat atau menyimpan penilaian Kepala BPS")
        flash("Penilaian Kepala BPS gagal diproses. Periksa terminal Flask untuk detail error.", "error")
        return redirect(url_for("kepala_dashboard"))


# =========================================
# FORM PENILAIAN KASUBBAG
# =========================================

@app.route("/kasubbag/penilaian/<uuid:assessment_id>", methods=["GET", "POST"])
@role_required("kasubbag")
def kasubbag_assessment_form(assessment_id):
    """Form Kasubbag untuk enam indikator perilaku kerja."""
    assessment_id = str(assessment_id)
    profile_id = g.current_profile["id"]

    try:
        section_result = (
            g.supabase.table("assessment_sections")
            .select("id, assessment_id, responsible_role, status, submitted_by, submitted_at")
            .eq("assessment_id", assessment_id)
            .eq("responsible_role", "kasubbag")
            .limit(1)
            .execute()
        )
        if not section_result.data:
            flash("Bagian penilaian Kasubbag tidak ditemukan atau bukan tugas akun ini.", "error")
            return redirect(url_for("kasubbag_dashboard"))
        section = section_result.data[0]

        assessment_result = (
            g.supabase.table("assessments")
            .select("id, employee_id, period_id, status, late_minutes")
            .eq("id", assessment_id)
            .limit(1)
            .execute()
        )
        if not assessment_result.data:
            flash("Data penilaian tidak ditemukan.", "error")
            return redirect(url_for("kasubbag_dashboard"))
        assessment = assessment_result.data[0]

        employee_result = (
            g.supabase.table("employees")
            .select("id, employee_number, full_name, position, department")
            .eq("id", assessment["employee_id"])
            .limit(1)
            .execute()
        )
        period_result = (
            g.supabase.table("assessment_periods")
            .select("id, period_name, month, year, start_date, end_date")
            .eq("id", assessment["period_id"])
            .limit(1)
            .execute()
        )
        employee = employee_result.data[0] if employee_result.data else {}
        period = period_result.data[0] if period_result.data else {}

        indicator_result = (
            g.supabase.table("indicators")
            .select("id, indicator_name, category, scoring_method, description, max_score, deduction_percent, responsible_role")
            .eq("responsible_role", "kasubbag")
            .eq("is_active", True)
            .order("indicator_name")
            .execute()
        )
        indicators = indicator_result.data or []
        if len(indicators) != 6:
            raise RuntimeError(
                "Jumlah indikator aktif Kasubbag bukan 6. Periksa responsible_role dan status is_active pada tabel indicators."
            )

        score_result = (
            g.supabase.table("assessment_scores")
            .select("id, indicator_id, raw_value, score, notes, recorded_by")
            .eq("assessment_id", assessment_id)
            .execute()
        )
        visible_scores = score_result.data or []
        score_map = {item["indicator_id"]: item for item in visible_scores}

        if request.method == "POST":
            if section.get("status") == "submitted":
                flash("Bagian penilaian Kasubbag sudah dikirim dan tidak dapat diubah.", "error")
                return redirect(url_for("kasubbag_assessment_form", assessment_id=assessment_id))

            if assessment.get("status") != "draft":
                flash("Penilaian sudah tidak berstatus draft sehingga tidak dapat diubah.", "error")
                return redirect(url_for("kasubbag_dashboard"))

            # Baca dan validasi total keterlambatan. Nilai 0 adalah input sah.
            late_minutes_text = request.form.get("late_minutes", "").strip()
            if not late_minutes_text:
                raise ValueError("Total keterlambatan wajib diisi. Masukkan 0 jika tidak terlambat.")
            try:
                late_minutes_number = float(late_minutes_text)
            except (TypeError, ValueError) as exc:
                raise ValueError("Total keterlambatan harus berupa angka bulat.") from exc

            if (
                not math.isfinite(late_minutes_number)
                or late_minutes_number < 0
                or not late_minutes_number.is_integer()
            ):
                raise ValueError("Total keterlambatan harus berupa bilangan bulat minimal 0 menit.")

            late_minutes = int(late_minutes_number)

            pending_payloads = []
            for indicator in indicators:
                indicator_id = indicator["id"]
                raw_text = request.form.get(f"indicator_{indicator_id}", "").strip()
                additional_notes = request.form.get(f"notes_{indicator_id}", "").strip()

                result = calculate_indicator_score(indicator, raw_text)
                notes = result["notes"]
                if additional_notes:
                    notes = f"{notes} Catatan: {additional_notes}".strip()

                pending_payloads.append({
                    "assessment_id": assessment_id,
                    "indicator_id": indicator_id,
                    "raw_value": result["raw_value"],
                    "score": result["score"],
                    "notes": notes or None,
                    "valid_count": result.get("valid_count"),
                    "total_count": result.get("total_count"),
                    "recorded_by": profile_id,
                })

            # Simpan seluruh enam skor; jika ada kegagalan, bagian belum dikirim.
            for payload in pending_payloads:
                existing = score_map.get(payload["indicator_id"])
                if existing:
                    (
                        g.supabase.table("assessment_scores")
                        .update(payload)
                        .eq("id", existing["id"])
                        .execute()
                    )
                else:
                    g.supabase.table("assessment_scores").insert(payload).execute()

            # Simpan keterlambatan melalui RPC SECURITY DEFINER agar tidak
            # bergantung pada izin UPDATE langsung tabel assessments bagi Kasubbag.
            g.supabase.rpc(
                "save_assessment_late_minutes",
                {
                    "p_assessment_id": assessment_id,
                    "p_late_minutes": late_minutes,
                },
            ).execute()

            section_update = (
                g.supabase.table("assessment_sections")
                .update({
                    "status": "submitted",
                    "submitted_by": profile_id,
                    "submitted_at": datetime.now(timezone.utc).isoformat(),
                })
                .eq("id", section["id"])
                .eq("responsible_role", "kasubbag")
                .select("id")
                .execute()
            )
            if not section_update.data:
                raise RuntimeError(
                    "Enam nilai tersimpan, tetapi status bagian belum berhasil diperbarui. Periksa status bagian sebelum mencoba mengirim ulang."
                )

            flash("Enam indikator perilaku kerja dan total keterlambatan berhasil disimpan dan dikirim.", "success")
            return redirect(url_for("kasubbag_dashboard"), code=303)

        return render_template(
            "kasubbag_assessment_form.html",
            profile=g.current_profile,
            role_label=ROLE_LABELS["kasubbag"],
            dashboard_endpoint=ROLE_DASHBOARD_ENDPOINTS["kasubbag"],
            assessment=assessment,
            section=section,
            employee=employee,
            period=period,
            indicators=indicators,
            score_map=score_map,
            read_only=(section.get("status") == "submitted" or assessment.get("status") != "draft"),
        )

    except ValueError as error:
        flash(str(error), "error")
        return redirect(url_for("kasubbag_assessment_form", assessment_id=assessment_id))
    except Exception:
        app.logger.exception("Gagal memuat atau menyimpan penilaian Kasubbag")
        flash("Penilaian Kasubbag gagal diproses. Periksa terminal Flask untuk detail error.", "error")
        return redirect(url_for("kasubbag_dashboard"))


# =========================================
# LOGOUT SEMUA ROLE
# =========================================

@app.route("/logout", methods=["POST"], endpoint="logout")
@app.route("/admin/logout", methods=["POST"], endpoint="admin_logout")
def admin_logout():
    access_token = session.get("sb_access_token")
    refresh_token = session.get("sb_refresh_token")

    try:
        if access_token and refresh_token:
            sb = get_supabase()
            sb.auth.set_session(access_token, refresh_token)
            sb.auth.sign_out()
    except Exception:
        app.logger.exception("Logout Supabase gagal")
    finally:
        session.clear()

    flash("Anda berhasil logout.", "success")
    return redirect(url_for("login"))


# =========================================
# 8. MENJALANKAN SERVER
# =========================================

# =========================================
# RULE-BASED SCORING ALGORITHM
# =========================================


# =========================================
# RULE-BASED SCORING ALGORITHM
# =========================================

def calculate_indicator_score(
    indicator,
    raw_text,
    valid_count_text=None,
    total_count_text=None
):

    method = indicator["scoring_method"]
    indicator_name = indicator["indicator_name"].lower()

    rate = float(indicator.get("deduction_percent") or 0)
    max_score = float(indicator.get("max_score") or 100)

    valid_count = None
    total_count = None
    notes = ""

    # =====================================
    # 1. KUANTITAS
    # =====================================

    if method == "percentage":

        value = float(raw_text)

        if not 0 <= value <= min(max_score, 100):
            raise ValueError(
                "Nilai kuantitas harus berada antara 0–100%."
            )

        raw_value = value
        score = value

    # =====================================
    # 2. INDEKS KUALITAS
    # =====================================

    elif method == "quality_index":

        valid_count = int(valid_count_text)
        total_count = int(total_count_text)

        if total_count <= 0:
            raise ValueError(
                "Total pengecekan harus lebih besar dari nol."
            )

        if valid_count < 0 or valid_count > total_count:
            raise ValueError(
                "Jumlah validasi benar tidak valid."
            )

        score = round(
            (valid_count / total_count) * 100,
            2
        )

        raw_value = score

        notes = (
            f"{valid_count} validasi benar dari "
            f"{total_count} total pengecekan."
        )

    # =====================================
    # 3. KECEPATAN PENYELESAIAN
    # =====================================

    elif method == "rule_based":

        days = int(raw_text)

        raw_value = days

        if days <= 0:
            score = 100
            notes = "Sangat cepat sampai sesuai batas waktu."

        elif 1 <= days <= 2:
            score = 95
            notes = "Terlambat 1 sampai 2 hari."

        else:
            score = 90
            notes = "Sangat terlambat, minimal 3 hari."

    # =====================================
    # 4. POTONGAN PERILAKU KERJA
    # =====================================

    elif method == "deduction":

        # KIPAPP
        if indicator_name == "kipapp":

            if raw_text not in ["lengkap", "tidak_lengkap"]:
                raise ValueError(
                    "Pilih status pengisian KipApp."
                )

            if raw_text == "lengkap":
                raw_value = 0
                score = 0
                notes = "Pengisian KipApp lengkap."

            else:
                raw_value = 1
                score = rate
                notes = (
                    f"Pengisian KipApp tidak lengkap. "
                    f"Potongan CKP {rate}%."
                )

        # PRESENSI SIKEREN
        elif indicator_name == "presensi sikeren":

            hours = float(raw_text)

            if hours < 0:
                raise ValueError(
                    "Jumlah jam KJK tidak boleh negatif."
                )

            raw_value = hours
            score = round(hours * rate, 2)

            notes = (
                f"Kekurangan Jam Kerja {hours} jam. "
                f"Potongan {score}%."
            )

        # PAKAIAN, APEL, SENAM, DAN INDIKATOR SEJENIS
        else:

            count = int(raw_text)

            if count < 0:
                raise ValueError(
                    "Jumlah pelanggaran tidak boleh negatif."
                )

            raw_value = count
            score = round(count * rate, 2)

            notes = (
                f"{count} pelanggaran; "
                f"potongan CKP {score}%."
            )

    # =====================================
    # 5. ADMINISTRASI KEUANGAN
    # =====================================

    elif method == "checklist":

        if raw_text not in ["lengkap", "tidak_lengkap"]:
            raise ValueError(
                "Pilih status kelengkapan administrasi."
            )

        if raw_text == "lengkap":
            raw_value = 1
            score = 100
            notes = "Dokumen administrasi lengkap."

        else:
            raw_value = 0
            score = 95
            notes = (
                "Tidak lengkap. Nilai CKP maksimal "
                "dibatasi 95%, bukan potongan 5%."
            )

    else:
        raise ValueError("Metode penilaian tidak dikenali.")

    return {
        "raw_value": raw_value,
        "score": round(score, 2),
        "valid_count": valid_count,
        "total_count": total_count,
        "notes": notes
    }

# =========================================
# DAFTAR PENILAIAN KINERJA
# =========================================

@app.route("/admin/penilaian")
@admin_required
def admin_assessments():

    try:
        result = (
            g.supabase
            .table("assessments")
            .select("*")
            .order("created_at", desc=True)
            .execute()
        )

        assessments = result.data or []

        employee_result = (
            g.supabase
            .table("employees")
            .select("id, employee_number, full_name")
            .execute()
        )

        period_result = (
            g.supabase
            .table("assessment_periods")
            .select("id, period_name")
            .execute()
        )

        employee_map = {
            item["id"]: item
            for item in (employee_result.data or [])
        }

        period_map = {
            item["id"]: item
            for item in (period_result.data or [])
        }

        for item in assessments:

            item["employee"] = employee_map.get(
                item["employee_id"], {}
            )

            item["period"] = period_map.get(
                item["period_id"], {}
            )

        return render_template(
            "penilaian.html",
            assessments=assessments
        )

    except Exception:
        app.logger.exception("Gagal mengambil daftar penilaian")

        flash("Gagal mengambil data penilaian.", "error")
        return redirect(url_for("admin_dashboard"))


# =========================================
# FORM INPUT PENILAIAN
# =========================================

def get_assessment_form_data():

    employees = (
        g.supabase
        .table("employees")
        .select("id, employee_number, full_name")
        .eq("is_active", True)
        .order("full_name")
        .execute()
    )

    periods = (
        g.supabase
        .table("assessment_periods")
        .select("id, period_name, start_date, end_date")
        .eq("status", "active")
        .order("year", desc=True)
        .order("month", desc=True)
        .execute()
    )

    indicators = (
        g.supabase
        .table("indicators")
        .select("*")
        .eq("is_active", True)
        .order("category")
        .order("indicator_name")
        .execute()
    )

    return (
        employees.data or [],
        periods.data or [],
        indicators.data or []
    )


@app.route("/admin/penilaian/tambah", methods=["GET", "POST"])
@admin_required
def admin_assessment_new():
    try:
        employees, periods, _indicators = get_assessment_form_data()
    except Exception:
        app.logger.exception("Gagal memuat formulir penilaian")
        flash("Gagal memuat data formulir.", "error")
        return redirect(url_for("admin_dashboard"))

    if request.method == "GET":
        return render_template(
            "penilaian_form.html",
            employees=employees,
            periods=periods,
            form_data={}
        )

    form_data = request.form.to_dict()
    employee_id = form_data.get("employee_id", "").strip()
    period_id = form_data.get("period_id", "").strip()

    if not employee_id or not period_id:
        flash("Pegawai dan periode wajib dipilih.", "error")
        return render_template(
            "penilaian_form.html",
            employees=employees,
            periods=periods,
            form_data=form_data
        ), 400

    # Validasi bahwa pegawai dan periode berasal dari daftar aktif.
    valid_employee_ids = {str(item["id"]) for item in employees}
    valid_period_ids = {str(item["id"]) for item in periods}

    if employee_id not in valid_employee_ids:
        flash("Pegawai tidak valid atau sudah tidak aktif.", "error")
        return render_template(
            "penilaian_form.html",
            employees=employees,
            periods=periods,
            form_data=form_data
        ), 400

    if period_id not in valid_period_ids:
        flash("Periode tidak valid atau tidak sedang aktif.", "error")
        return render_template(
            "penilaian_form.html",
            employees=employees,
            periods=periods,
            form_data=form_data
        ), 400

    try:
        # Cegah satu pegawai memiliki dua penilaian pada periode yang sama.
        duplicate = (
            g.supabase.table("assessments")
            .select("id")
            .eq("employee_id", employee_id)
            .eq("period_id", period_id)
            .limit(1)
            .execute()
        )

        if duplicate.data:
            raise ValueError(
                "Pegawai tersebut sudah memiliki penilaian pada periode yang dipilih."
            )

        # Buat header penilaian saja. Trigger PostgreSQL otomatis
        # membuat tiga assessment_sections untuk para penilai.
        payload = {
            "employee_id": employee_id,
            "period_id": period_id,
            "evaluator_id": g.admin_profile["id"],
            "status": "draft"
        }

        insert_result = (
            g.supabase.table("assessments")
            .insert(payload)
            .select("id")
            .execute()
        )

        if not insert_result.data:
            raise RuntimeError("Database tidak mengembalikan ID penilaian.")

        flash(
            "Penilaian berhasil dibuat. Tiga bagian penilaian telah disiapkan untuk para penilai.",
            "success"
        )
        return redirect(url_for("admin_assessments"), code=303)

    except ValueError as error:
        flash(str(error), "error")
        return render_template(
            "penilaian_form.html",
            employees=employees,
            periods=periods,
            form_data=form_data
        ), 400

    except Exception as error:
        app.logger.exception("Gagal membuat penilaian baru")
        if "23505" in str(error):
            flash(
                "Penilaian pegawai pada periode tersebut sudah ada.",
                "error"
            )
        else:
            flash(
                "Penilaian gagal dibuat. Periksa kembali koneksi dan aturan database.",
                "error"
            )

        return render_template(
            "penilaian_form.html",
            employees=employees,
            periods=periods,
            form_data=form_data
        ), 400


# =========================================
# DETAIL PENILAIAN PEGAWAI
# =========================================

def calculate_assessment_final_values(score_rows, indicator_rows):
    """Hitung nilai akhir internal dari 4 indikator kinerja dikurangi potongan perilaku.

    Formula internal:
      - Rata-rata empat indikator kinerja dengan bobot sama.
      - Jika Administrasi Keuangan tidak lengkap, nilai kinerja dibatasi maksimal 95.
      - Kurangi jumlah potongan dari lima indikator deduction.
    """
    active_indicators = [item for item in indicator_rows if item.get("is_active")]
    expected_role_counts = {"ketua_tim": 3, "kepala": 1, "kasubbag": 6}
    actual_role_counts = {}
    for item in active_indicators:
        role = item.get("responsible_role")
        actual_role_counts[role] = actual_role_counts.get(role, 0) + 1

    if len(active_indicators) != 10 or actual_role_counts != expected_role_counts:
        raise ValueError(
            "Komposisi indikator aktif belum sesuai. Pastikan terdapat 3 indikator Ketua Tim, "
            "1 indikator Kepala BPS, dan 6 indikator Kasubbag."
        )

    score_map = {item.get("indicator_id"): item for item in score_rows}
    missing = [
        item.get("indicator_name", "Indikator")
        for item in active_indicators
        if item.get("id") not in score_map
    ]
    if missing:
        raise ValueError(
            "Penilaian belum lengkap. Indikator yang belum memiliki nilai: "
            + ", ".join(missing)
        )

    def score_for(indicator):
        row = score_map[indicator["id"]]
        if row.get("score") is None:
            raise ValueError(f"Nilai indikator {indicator['indicator_name']} masih kosong.")
        return float(row["score"])

    quantity = next(
        (i for i in active_indicators if i.get("indicator_name", "").strip().lower() == "kuantitas"),
        None,
    )
    speed = next(
        (i for i in active_indicators if i.get("indicator_name", "").strip().lower() == "kecepatan penyelesaian"),
        None,
    )
    quality_ik = next(
        (i for i in active_indicators if i.get("scoring_method") == "quality_index"),
        None,
    )
    quality_leader = next(
        (
            i for i in active_indicators
            if i.get("responsible_role") == "kepala"
            and i.get("category") == "KINERJA"
        ),
        None,
    )
    required_performance = [quantity, speed, quality_ik, quality_leader]
    if any(item is None for item in required_performance) or len({item["id"] for item in required_performance}) != 4:
        raise ValueError(
            "Empat indikator kinerja wajib tidak dapat dikenali. Periksa nama, kategori, metode, dan responsible_role indikator."
        )

    performance_components = [
        {"name": item["indicator_name"], "score": round(score_for(item), 2)}
        for item in required_performance
    ]
    raw_performance_average = sum(item["score"] for item in performance_components) / 4
    performance_before_cap = round(raw_performance_average, 2)

    administration = next(
        (
            i for i in active_indicators
            if i.get("indicator_name", "").strip().lower() == "administrasi keuangan"
        ),
        None,
    )
    if administration is None or administration.get("scoring_method") != "checklist":
        raise ValueError("Indikator Administrasi Keuangan dengan metode checklist tidak ditemukan.")

    administration_raw = score_map[administration["id"]].get("raw_value")
    if administration_raw is None:
        raise ValueError("Status Administrasi Keuangan belum diisi.")
    administration_complete = float(administration_raw) == 1.0
    performance_score = min(performance_before_cap, 95.0) if not administration_complete else performance_before_cap
    performance_score = round(performance_score, 2)

    deduction_indicators = [
        i for i in active_indicators
        if i.get("category") == "PERILAKU" and i.get("scoring_method") == "deduction"
    ]
    if len(deduction_indicators) != 5:
        raise ValueError(
            "Harus ada lima indikator potongan perilaku aktif (Pakaian/Atribut, Apel, Senam, KipApp, dan Presensi Sikeren)."
        )

    deduction_details = []
    for indicator in deduction_indicators:
        value = score_for(indicator)
        deduction_details.append({
            "name": indicator["indicator_name"],
            "deduction": round(value, 2),
        })
    total_deduction = round(sum(item["deduction"] for item in deduction_details), 2)
    final_score = round(max(0.0, performance_score - total_deduction), 2)

    return {
        "performance_components": performance_components,
        "performance_before_cap": performance_before_cap,
        "performance_score": performance_score,
        "administration_complete": administration_complete,
        "administration_cap_applied": not administration_complete and performance_before_cap > 95,
        "deduction_details": deduction_details,
        "total_deduction": total_deduction,
        "final_score": final_score,
    }


@app.route("/admin/penilaian/<uuid:assessment_id>/detail")
@admin_required
def admin_assessment_detail(assessment_id):
    """Halaman pemeriksaan seluruh penilaian sebelum persetujuan Admin."""
    assessment_id = str(assessment_id)
    try:
        assessment_result = (
            g.supabase.table("assessments")
            .select("*")
            .eq("id", assessment_id)
            .limit(1)
            .execute()
        )
        if not assessment_result.data:
            flash("Data penilaian tidak ditemukan.", "error")
            return redirect(url_for("admin_assessments"))
        assessment = assessment_result.data[0]

        employee_result = (
            g.supabase.table("employees").select("*")
            .eq("id", assessment["employee_id"]).limit(1).execute()
        )
        period_result = (
            g.supabase.table("assessment_periods").select("*")
            .eq("id", assessment["period_id"]).limit(1).execute()
        )
        sections_result = (
            g.supabase.table("assessment_sections")
            .select("id, assessment_id, responsible_role, status, submitted_by, submitted_at")
            .eq("assessment_id", assessment_id)
            .execute()
        )
        indicators_result = (
            g.supabase.table("indicators")
            .select("id, indicator_name, category, scoring_method, description, max_score, deduction_percent, responsible_role, is_active")
            .eq("is_active", True)
            .execute()
        )
        scores_result = (
            g.supabase.table("assessment_scores").select("*")
            .eq("assessment_id", assessment_id).execute()
        )

        employee = employee_result.data[0] if employee_result.data else {}
        period = period_result.data[0] if period_result.data else {}
        sections = sections_result.data or []
        indicators = indicators_result.data or []
        scores = scores_result.data or []
        score_map = {item["indicator_id"]: item for item in scores}

        role_order = {"kepala": 1, "ketua_tim": 2, "kasubbag": 3}
        sections.sort(key=lambda item: role_order.get(item.get("responsible_role"), 99))
        role_labels = {
            "kepala": "Kepala BPS",
            "ketua_tim": "Ketua Tim",
            "kasubbag": "Kasubbag",
        }
        for section in sections:
            section["role_label"] = role_labels.get(section.get("responsible_role"), section.get("responsible_role"))

        category_order = {"KINERJA": 1, "PERILAKU": 2}
        indicators.sort(key=lambda item: (
            category_order.get(item.get("category"), 99),
            role_order.get(item.get("responsible_role"), 99),
            item.get("indicator_name", ""),
        ))
        review_rows = []
        for indicator in indicators:
            score = score_map.get(indicator["id"])
            review_rows.append({"indicator": indicator, "score": score})

        expected_roles = {"kepala", "ketua_tim", "kasubbag"}
        section_statuses = {
            item.get("responsible_role"): item.get("status")
            for item in sections
        }
        all_sections_submitted = (
            set(section_statuses.keys()) == expected_roles
            and all(section_statuses.get(role) == "submitted" for role in expected_roles)
        )

        preview = None
        preview_error = None
        if all_sections_submitted and len(scores) >= len(indicators):
            try:
                preview = calculate_assessment_final_values(scores, indicators)
            except ValueError as error:
                preview_error = str(error)
        elif all_sections_submitted:
            preview_error = "Sebagian indikator belum memiliki skor. Periksa kembali seluruh 10 indikator."

        can_approve = (
            assessment.get("status") == "submitted"
            and all_sections_submitted
            and preview is not None
        )

        return render_template(
            "admin_review.html",
            assessment=assessment,
            employee=employee,
            period=period,
            sections=sections,
            review_rows=review_rows,
            preview=preview,
            preview_error=preview_error,
            can_approve=can_approve,
            role_labels=role_labels,
        )

    except Exception:
        app.logger.exception("Gagal membuka pemeriksaan penilaian Admin")
        flash("Gagal mengambil detail penilaian. Periksa terminal Flask.", "error")
        return redirect(url_for("admin_assessments"))


@app.route("/admin/penilaian/<uuid:assessment_id>/setujui", methods=["POST"])
@admin_required
def admin_assessment_approve(assessment_id):
    """Validasi kelengkapan, hitung nilai akhir, lalu setujui penilaian."""
    assessment_id = str(assessment_id)
    try:
        assessment_result = (
            g.supabase.table("assessments").select("id, status")
            .eq("id", assessment_id).limit(1).execute()
        )
        if not assessment_result.data:
            raise ValueError("Data penilaian tidak ditemukan.")
        assessment = assessment_result.data[0]
        if assessment.get("status") == "approved":
            flash("Penilaian ini sudah disetujui sebelumnya.", "info")
            return redirect(url_for("admin_assessment_detail", assessment_id=assessment_id))
        if assessment.get("status") != "submitted":
            raise ValueError("Penilaian belum berstatus submitted. Ketiga penilai harus menyelesaikan bagiannya terlebih dahulu.")

        sections_result = (
            g.supabase.table("assessment_sections")
            .select("responsible_role, status")
            .eq("assessment_id", assessment_id).execute()
        )
        sections = sections_result.data or []
        expected_roles = {"kepala", "ketua_tim", "kasubbag"}
        statuses = {item.get("responsible_role"): item.get("status") for item in sections}
        if set(statuses) != expected_roles or any(statuses.get(role) != "submitted" for role in expected_roles):
            raise ValueError("Persetujuan ditolak: semua bagian Kepala BPS, Ketua Tim, dan Kasubbag harus berstatus submitted.")

        indicators_result = (
            g.supabase.table("indicators")
            .select("id, indicator_name, category, scoring_method, deduction_percent, responsible_role, is_active")
            .eq("is_active", True).execute()
        )
        scores_result = (
            g.supabase.table("assessment_scores").select("*")
            .eq("assessment_id", assessment_id).execute()
        )
        indicators = indicators_result.data or []
        scores = scores_result.data or []
        calculation = calculate_assessment_final_values(scores, indicators)

        now = datetime.now(timezone.utc).isoformat()
        update_result = (
            g.supabase.table("assessments")
            .update({
                "performance_score": calculation["performance_score"],
                "total_deduction": calculation["total_deduction"],
                "final_score": calculation["final_score"],
                "status": "approved",
                "assessed_at": now,
                "updated_at": now,
            })
            .eq("id", assessment_id)
            .eq("status", "submitted")
            .select("id, final_score, status")
            .execute()
        )
        if not update_result.data:
            raise RuntimeError("Penilaian tidak berhasil diperbarui. Pastikan status masih submitted dan kebijakan UPDATE Admin mengizinkan perubahan.")

        flash(
            f"Penilaian berhasil disetujui. Nilai akhir: {calculation['final_score']:.2f}.",
            "success",
        )
        return redirect(url_for("admin_assessment_detail", assessment_id=assessment_id), code=303)

    except ValueError as error:
        flash(str(error), "error")
        return redirect(url_for("admin_assessment_detail", assessment_id=assessment_id))
    except Exception:
        app.logger.exception("Gagal menyetujui penilaian")
        flash("Penilaian gagal disetujui. Periksa terminal Flask untuk detail error.", "error")
        return redirect(url_for("admin_assessment_detail", assessment_id=assessment_id))


# =========================================
# MANAJEMEN PERIODE PENILAIAN
# =========================================

NAMA_BULAN = [
    "Januari", "Februari", "Maret", "April",
    "Mei", "Juni", "Juli", "Agustus",
    "September", "Oktober", "November", "Desember"
]

STATUS_PERIODE = ["draft", "active", "closed"]


# MENAMPILKAN DAFTAR PERIODE
@app.route("/admin/periode")
@admin_required
def admin_periods():

    keyword = request.args.get("q", "").strip()
    status = request.args.get("status", "").strip()

    try:
        query = (
            g.supabase
            .table("assessment_periods")
            .select("*")
            .order("year", desc=True)
            .order("month", desc=True)
        )

        if keyword:
            query = query.ilike("period_name", f"%{keyword}%")

        if status in STATUS_PERIODE:
            query = query.eq("status", status)

        result = query.execute()

        return render_template(
            "periode.html",
            periods=result.data or [],
            keyword=keyword,
            selected_status=status
        )

    except Exception:
        app.logger.exception("Gagal mengambil periode")

        flash("Gagal mengambil data periode.", "error")

        return redirect(url_for("admin_dashboard"))


# MEMBUAT PERIODE BARU
@app.route("/admin/periode/tambah", methods=["GET", "POST"])
@admin_required
def admin_period_new():

    if request.method == "GET":
        return render_template(
            "periode_form.html",
            period=None,
            page_title="Tambah Periode",
            form_data={}
        )

    form_data = request.form.to_dict()

    try:
        month = int(request.form.get("month", ""))
        year = int(request.form.get("year", ""))

        start_date = date.fromisoformat(
            request.form.get("start_date", "")
        )

        end_date = date.fromisoformat(
            request.form.get("end_date", "")
        )

        status = request.form.get("status", "draft")

        if not 1 <= month <= 12:
            raise ValueError("Bulan penilaian tidak valid.")

        if not 2000 <= year <= 2100:
            raise ValueError("Tahun penilaian tidak valid.")

        if start_date > end_date:
            raise ValueError(
                "Tanggal mulai tidak boleh melebihi tanggal selesai."
            )

        if start_date.month != month or start_date.year != year:
            raise ValueError(
                "Tanggal mulai harus sesuai bulan dan tahun periode."
            )

        if end_date.month != month or end_date.year != year:
            raise ValueError(
                "Tanggal selesai harus sesuai bulan dan tahun periode."
            )

        if status not in STATUS_PERIODE:
            raise ValueError("Status periode tidak valid.")

        # Periksa periode yang sudah ada
        duplicate = (
            g.supabase
            .table("assessment_periods")
            .select("id")
            .eq("month", month)
            .eq("year", year)
            .limit(1)
            .execute()
        )

        if duplicate.data:
            raise ValueError(
                "Periode bulan dan tahun tersebut sudah terdaftar."
            )

        period_name = f"{NAMA_BULAN[month - 1]} {year}"

        payload = {
            "period_name": period_name,
            "month": month,
            "year": year,
            "start_date": start_date.isoformat(),
            "end_date": end_date.isoformat(),
            "status": status
        }

        g.supabase.table("assessment_periods").insert(
            payload
        ).execute()

        flash(
            f"Periode {period_name} berhasil dibuat!",
            "success"
        )

        return redirect(url_for("admin_periods"), code=303)

    except ValueError as error:
        flash(str(error), "error")

    except Exception as error:
        app.logger.exception("Gagal membuat periode")

        if (
            getattr(error, "code", None) == "23505"
            or "23505" in str(error)
        ):
            flash("Periode bulan dan tahun tersebut sudah terdaftar.", "error")
        else:
            flash("Gagal menyimpan periode penilaian.", "error")

    return render_template(
        "periode_form.html",
        period=None,
        page_title="Tambah Periode",
        form_data=form_data
    ), 400


# MENGUBAH PERIODE
@app.route(
    "/admin/periode/<uuid:period_id>/edit",
    methods=["GET", "POST"]
)
@admin_required
def admin_period_edit(period_id):

    period_id = str(period_id)

    try:
        result = (
            g.supabase
            .table("assessment_periods")
            .select("*")
            .eq("id", period_id)
            .limit(1)
            .execute()
        )

        if not result.data:
            flash("Periode tidak ditemukan.", "error")
            return redirect(url_for("admin_periods"))

        period = result.data[0]

        if request.method == "GET":
            return render_template(
                "periode_form.html",
                period=period,
                page_title="Edit Periode",
                form_data=period
            )

        form_data = request.form.to_dict()

        month = int(request.form.get("month", ""))
        year = int(request.form.get("year", ""))

        start_date = date.fromisoformat(
            request.form.get("start_date", "")
        )

        end_date = date.fromisoformat(
            request.form.get("end_date", "")
        )

        status = request.form.get("status", "")

        if not 1 <= month <= 12:
            raise ValueError("Bulan tidak valid.")

        if not 2000 <= year <= 2100:
            raise ValueError("Tahun tidak valid.")

        if start_date > end_date:
            raise ValueError("Tanggal mulai melebihi tanggal selesai.")

        if start_date.month != month or start_date.year != year:
            raise ValueError("Tanggal mulai tidak sesuai periode.")

        if end_date.month != month or end_date.year != year:
            raise ValueError("Tanggal selesai tidak sesuai periode.")

        if status not in STATUS_PERIODE:
            raise ValueError("Status periode tidak valid.")

        # Hindari periode ganda
        duplicate = (
            g.supabase
            .table("assessment_periods")
            .select("id")
            .eq("month", month)
            .eq("year", year)
            .neq("id", period_id)
            .limit(1)
            .execute()
        )

        if duplicate.data:
            raise ValueError("Periode bulan dan tahun tersebut sudah digunakan.")

        payload = {
            "period_name": f"{NAMA_BULAN[month - 1]} {year}",
            "month": month,
            "year": year,
            "start_date": start_date.isoformat(),
            "end_date": end_date.isoformat(),
            "status": status
        }

        g.supabase.table("assessment_periods").update(
            payload
        ).eq("id", period_id).execute()

        flash("Periode berhasil diperbarui!", "success")

        return redirect(url_for("admin_periods"), code=303)

    except ValueError as error:
        flash(str(error), "error")

        return render_template(
            "periode_form.html",
            period=period,
            page_title="Edit Periode",
            form_data=form_data
        ), 400

    except Exception:
        app.logger.exception("Gagal memperbarui periode")

        flash("Gagal memperbarui periode.", "error")

        return redirect(url_for("admin_periods"))

# =========================================
# 11. MANAJEMEN INDIKATOR PENILAIAN
# =========================================

INDICATOR_METHODS = [
    "percentage",
    "rule_based",
    "quality_index",
    "deduction",
    "checklist"
]

INDICATOR_CATEGORIES = ["KINERJA", "PERILAKU"]


# MENAMPILKAN DAFTAR INDIKATOR
@app.route("/admin/indikator")
@admin_required
def admin_indicators():

    keyword = request.args.get("q", "").strip()
    category = request.args.get("category", "").strip()

    try:
        query = (
            g.supabase
            .table("indicators")
            .select("*")
            .order("indicator_name")
        )

        if keyword:
            query = query.ilike("indicator_name", f"%{keyword}%")

        if category in INDICATOR_CATEGORIES:
            query = query.eq("category", category)

        result = query.execute()

        method_labels = {
            "percentage": "Persentase",
            "rule_based": "Berbasis Aturan",
            "quality_index": "Indeks Kualitas",
            "deduction": "Potongan CKP",
            "checklist": "Checklist"
        }

        return render_template(
            "indikator.html",
            indicators=result.data or [],
            keyword=keyword,
            selected_category=category,
            method_labels=method_labels
        )

    except Exception:
        app.logger.exception("Gagal mengambil indikator")

        flash("Gagal mengambil data indikator.", "error")

        return redirect(url_for("admin_dashboard"))


# MENAMBAHKAN INDIKATOR
@app.route("/admin/indikator/tambah", methods=["GET", "POST"])
@admin_required
def admin_indicator_new():

    if request.method == "GET":
        return render_template(
            "indikator_form.html",
            indicator=None,
            page_title="Tambah Indikator",
            form_data={}
        )

    form_data = request.form.to_dict()

    indicator_name = request.form.get(
        "indicator_name", ""
    ).strip()

    category = request.form.get("category", "")
    scoring_method = request.form.get("scoring_method", "")
    description = request.form.get("description", "").strip()

    if not indicator_name or len(indicator_name) > 150:
        flash("Nama indikator wajib diisi dan maksimal 150 karakter.", "error")

        return render_template(
            "indikator_form.html",
            indicator=None,
            page_title="Tambah Indikator",
            form_data=form_data
        ), 400

    if category not in INDICATOR_CATEGORIES:
        flash("Kategori indikator tidak valid.", "error")

        return render_template(
            "indikator_form.html",
            indicator=None,
            page_title="Tambah Indikator",
            form_data=form_data
        ), 400

    if scoring_method not in INDICATOR_METHODS:
        flash("Metode penilaian tidak valid.", "error")

        return render_template(
            "indikator_form.html",
            indicator=None,
            page_title="Tambah Indikator",
            form_data=form_data
        ), 400

    try:
        max_score = float(request.form.get("max_score", "100"))
        deduction_percent = float(
            request.form.get("deduction_percent", "0")
        )

        if not 0 <= max_score <= 100:
            raise ValueError("Nilai maksimal harus antara 0–100.")

        if not 0 <= deduction_percent <= 100:
            raise ValueError("Potongan harus antara 0–100.")

        # Cek nama indikator agar tidak ganda
        duplicate = (
            g.supabase
            .table("indicators")
            .select("id")
            .eq("indicator_name", indicator_name)
            .limit(1)
            .execute()
        )

        if duplicate.data:
            flash("Nama indikator sudah terdaftar.", "error")

            return render_template(
                "indikator_form.html",
                indicator=None,
                page_title="Tambah Indikator",
                form_data=form_data
            ), 409

        payload = {
            "indicator_name": indicator_name,
            "category": category,
            "scoring_method": scoring_method,
            "description": description or None,
            "max_score": max_score,
            "deduction_percent": deduction_percent,
            "is_active": request.form.get("is_active") == "true"
        }

        g.supabase.table("indicators").insert(
            payload
        ).execute()

        flash(
            f"Indikator {indicator_name} berhasil ditambahkan!",
            "success"
        )

        return redirect(
            url_for("admin_indicators"),
            code=303
        )

    except ValueError as error:
        flash(str(error), "error")

    except Exception:
        app.logger.exception("Gagal menambahkan indikator")
        flash("Gagal menyimpan indikator.", "error")

    return render_template(
        "indikator_form.html",
        indicator=None,
        page_title="Tambah Indikator",
        form_data=form_data
    ), 400


# MENGUBAH INDIKATOR
@app.route(
    "/admin/indikator/<uuid:indicator_id>/edit",
    methods=["GET", "POST"]
)
@admin_required
def admin_indicator_edit(indicator_id):

    indicator_id = str(indicator_id)

    try:
        result = (
            g.supabase
            .table("indicators")
            .select("*")
            .eq("id", indicator_id)
            .limit(1)
            .execute()
        )

        if not result.data:
            flash("Indikator tidak ditemukan.", "error")
            return redirect(url_for("admin_indicators"))

        indicator = result.data[0]

        if request.method == "GET":
            return render_template(
                "indikator_form.html",
                indicator=indicator,
                page_title="Edit Indikator",
                form_data=indicator
            )

        form_data = request.form.to_dict()

        indicator_name = request.form.get(
            "indicator_name", ""
        ).strip()

        category = request.form.get("category", "")
        scoring_method = request.form.get("scoring_method", "")
        description = request.form.get("description", "").strip()

        if not indicator_name or len(indicator_name) > 150:
            raise ValueError("Nama indikator wajib diisi dan maksimal 150 karakter.")

        if category not in INDICATOR_CATEGORIES:
            raise ValueError("Kategori indikator tidak valid.")

        if scoring_method not in INDICATOR_METHODS:
            raise ValueError("Metode penilaian tidak valid.")

        max_score = float(request.form.get("max_score", "100"))
        deduction_percent = float(
            request.form.get("deduction_percent", "0")
        )

        if not 0 <= max_score <= 100:
            raise ValueError("Nilai maksimal harus antara 0–100.")

        if not 0 <= deduction_percent <= 100:
            raise ValueError("Potongan harus antara 0–100.")

        duplicate = (
            g.supabase
            .table("indicators")
            .select("id")
            .eq("indicator_name", indicator_name)
            .neq("id", indicator_id)
            .limit(1)
            .execute()
        )

        if duplicate.data:
            raise ValueError("Nama indikator sudah digunakan.")

        payload = {
            "indicator_name": indicator_name,
            "category": category,
            "scoring_method": scoring_method,
            "description": description or None,
            "max_score": max_score,
            "deduction_percent": deduction_percent,
            "is_active": request.form.get("is_active") == "true"
        }

        g.supabase.table("indicators").update(
            payload
        ).eq("id", indicator_id).execute()

        flash("Indikator berhasil diperbarui!", "success")

        return redirect(url_for("admin_indicators"), code=303)

    except ValueError as error:
        flash(str(error), "error")

        return render_template(
            "indikator_form.html",
            indicator=indicator,
            page_title="Edit Indikator",
            form_data=form_data
        ), 400

    except Exception:
        app.logger.exception("Gagal mengubah indikator")
        flash("Gagal memperbarui indikator.", "error")

        return redirect(url_for("admin_indicators"))


# =========================================
# LAPORAN, EKSPOR, REKAPITULASI, DAN PERANGKINGAN
# =========================================


def _fetch_periods(sb):
    result = (
        sb.table("assessment_periods")
        .select("id, period_name, month, year")
        .order("year", desc=True)
        .order("month", desc=True)
        .execute()
    )
    return result.data or []


def _normalize_late_minutes(value):
    """Mengubah nilai keterlambatan database menjadi integer menit yang valid.

    None/kosong tetap None; angka 0 dipertahankan sebagai nilai valid.
    Nilai negatif, pecahan, boolean, atau format tidak valid tidak dianggap 0.
    """
    if value is None or isinstance(value, bool):
        return None
    try:
        numeric_value = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(numeric_value) or numeric_value < 0 or not numeric_value.is_integer():
        return None
    return int(numeric_value)


def _make_ranked_rows(assessments, employee_map):
    """Bangun ranking umum dan kelayakan Top 3 sesuai aturan PRIMANOA.

    - Ranking umum diurutkan hanya berdasarkan nilai akhir tertinggi.
    - Keterlambatan tidak mengurangi nilai dan tidak mengubah ranking umum.
    - Kelayakan Top 3 hanya diberikan jika late_minutes tersimpan tepat 0.
    - NULL/kosong ditampilkan sebagai belum diinput, bukan dianggap 0.
    - Nilai akhir yang sama memperoleh peringkat yang sama.
    """
    rows = []
    for item in assessments:
        if item.get("final_score") is None:
            continue

        employee = employee_map.get(item["employee_id"], {})
        late_minutes = _normalize_late_minutes(item.get("late_minutes"))

        rows.append({
            "assessment_id": item["id"],
            "employee_id": item["employee_id"],
            "period_id": item["period_id"],
            "employee_number": employee.get("employee_number", "-"),
            "full_name": employee.get("full_name", "Nama tidak tersedia"),
            "position": employee.get("position") or "-",
            "department": employee.get("department") or "-",
            "performance_score": float(item.get("performance_score") or 0),
            "total_deduction": float(item.get("total_deduction") or 0),
            "final_score": float(item["final_score"]),
            "late_minutes": late_minutes,
            "best_employee_eligible": late_minutes == 0,
            "best_rank": None,
        })

    # Ranking umum tidak memakai faktor keterlambatan.
    rows.sort(key=lambda item: (-item["final_score"], item["full_name"].casefold()))
    previous_score = None
    previous_rank = 0
    for index, row in enumerate(rows, start=1):
        score_value = round(row["final_score"], 2)
        if previous_score is None or score_value != previous_score:
            previous_rank = index
        row["rank"] = previous_rank
        previous_score = score_value

    # Ranking Top 3 dihitung terpisah hanya dari pegawai dengan 0 menit.
    eligible_rows = [row for row in rows if row["best_employee_eligible"]]
    previous_best_score = None
    previous_best_rank = 0
    for index, row in enumerate(eligible_rows, start=1):
        score_value = round(row["final_score"], 2)
        if previous_best_score is None or score_value != previous_best_score:
            previous_best_rank = index
        row["best_rank"] = previous_best_rank
        previous_best_score = score_value

    return rows


def _get_ranking_context(sb, selected_period=""):
    periods = _fetch_periods(sb)
    period_ids = {str(item["id"]) for item in periods}

    if not selected_period and periods:
        selected_period = str(periods[0]["id"])
    elif selected_period and selected_period not in period_ids:
        raise ValueError("Periode yang dipilih tidak ditemukan.")

    query = (
        sb.table("assessments")
        .select("id, employee_id, period_id, performance_score, total_deduction, final_score, late_minutes, status")
        .eq("status", "approved")
    )
    if selected_period:
        query = query.eq("period_id", selected_period)
    else:
        query = query.limit(0)

    assessment_result = query.execute()
    assessments = assessment_result.data or []

    # Data pegawai dimuat lengkap untuk kebutuhan daftar pemilihan.
    employee_result = (
        sb.table("employees")
        .select("id, employee_number, full_name, position, department")
        .order("full_name")
        .execute()
    )
    employee_records = employee_result.data or []
    employee_map = {item["id"]: item for item in employee_records}

    rows = _make_ranked_rows(assessments, employee_map)
    ranking_by_employee = {str(item["employee_id"]): item for item in rows}

    # Pilihan tersimpan per periode akan dicentang kembali saat halaman dibuka.
    selected_ids = set()
    if selected_period:
        selection_result = (
            sb.table("top3_selections")
            .select("employee_id")
            .eq("period_id", selected_period)
            .execute()
        )
        selected_ids = {
            str(item["employee_id"])
            for item in (selection_result.data or [])
        }

    all_employees = []
    for employee in employee_records:
        ranked = ranking_by_employee.get(str(employee["id"]))
        can_select = bool(ranked and ranked["best_employee_eligible"])
        all_employees.append({
            "employee_id": employee["id"],
            "employee_number": employee.get("employee_number") or "-",
            "full_name": employee.get("full_name") or "Nama tidak tersedia",
            "position": employee.get("position") or "-",
            "final_score": ranked["final_score"] if ranked else None,
            "rank": ranked["rank"] if ranked else None,
            "late_minutes": ranked["late_minutes"] if ranked else None,
            "can_select_top3": can_select,
            "is_selected_top3": can_select and str(employee["id"]) in selected_ids,
            "selection_note": (
                "Memenuhi syarat" if can_select else
                "Belum ada penilaian disetujui" if not ranked else
                "Belum diinput" if ranked["late_minutes"] is None else
                "Tidak memenuhi syarat keterlambatan"
            ),
        })

    # Nilai akhir menentukan urutan tampilan tiga pegawai yang telah dikirim.
    top_three = [
        item for item in rows
        if str(item["employee_id"]) in selected_ids and item["best_employee_eligible"]
    ]
    top_three.sort(key=lambda item: (-item["final_score"], item["full_name"].casefold()))
    previous_score = None
    previous_position = 0
    for index, item in enumerate(top_three, start=1):
        score_value = round(item["final_score"], 2)
        if previous_score is None or score_value != previous_score:
            previous_position = index
        item["top3_position"] = previous_position
        previous_score = score_value

    selected_period_data = next(
        (item for item in periods if str(item["id"]) == selected_period), {}
    )
    return {
        "periods": periods,
        "selected_period": selected_period,
        "selected_period_data": selected_period_data,
        "ranking_rows": rows,
        "all_employees": all_employees,
        "top_three": top_three,
        "selected_top3_ids": selected_ids,
        "approved_count": len(rows),
    }


def _get_rekap_context(sb, selected_period=""):
    periods = _fetch_periods(sb)
    period_map = {str(item["id"]): item for item in periods}
    if selected_period and selected_period not in period_map:
        raise ValueError("Periode yang dipilih tidak ditemukan.")

    assessment_query = (
        sb.table("assessments")
        .select("id, employee_id, period_id, status, performance_score, total_deduction, final_score, late_minutes, created_at")
        .order("created_at", desc=True)
    )
    if selected_period:
        assessment_query = assessment_query.eq("period_id", selected_period)
    assessments = assessment_query.execute().data or []

    employee_ids = list({item["employee_id"] for item in assessments})
    employee_map = {}
    if employee_ids:
        employee_result = (
            sb.table("employees")
            .select("id, employee_number, full_name, position, department")
            .in_("id", employee_ids)
            .execute()
        )
        employee_map = {item["id"]: item for item in (employee_result.data or [])}

    indicators_result = (
        sb.table("indicators")
        .select("id, indicator_name, category, scoring_method, responsible_role, is_active")
        .eq("is_active", True)
        .execute()
    )
    indicators = indicators_result.data or []
    indicator_map = {item["id"]: item for item in indicators}

    assessment_ids = [item["id"] for item in assessments]
    score_rows = []
    if assessment_ids:
        score_rows = (
            sb.table("assessment_scores")
            .select("assessment_id, indicator_id, raw_value, score, valid_count, total_count")
            .in_("assessment_id", assessment_ids)
            .execute()
        ).data or []

    scores_by_assessment = {}
    for score in score_rows:
        scores_by_assessment.setdefault(score["assessment_id"], {})[score["indicator_id"]] = score

    recap_data = []
    for assessment in assessments:
        employee = employee_map.get(assessment["employee_id"], {})
        period = period_map.get(str(assessment["period_id"]), {})
        score_map = scores_by_assessment.get(assessment["id"], {})

        values = {
            "quantity": None,
            "speed": None,
            "quality_ik": None,
            "quality_leader": None,
            "clothing_deduction": None,
            "apel_deduction": None,
            "senam_deduction": None,
            "administration_status": "Belum diisi",
            "kipapp_status": "Belum diisi",
            "sikeren_hours": None,
        }
        calculated_deduction = 0.0

        for indicator in indicators:
            score = score_map.get(indicator["id"])
            if score is None:
                continue
            name = (indicator.get("indicator_name") or "").strip().casefold()
            method = indicator.get("scoring_method")
            role = indicator.get("responsible_role")
            score_value = float(score["score"]) if score.get("score") is not None else None

            if name == "kuantitas":
                values["quantity"] = score_value
            elif name == "kecepatan penyelesaian":
                values["speed"] = score_value
            elif method == "quality_index":
                values["quality_ik"] = score_value
            elif role == "kepala":
                values["quality_leader"] = score_value
            elif name == "pakaian/atribut":
                values["clothing_deduction"] = score_value
            elif name == "apel pagi/upacara":
                values["apel_deduction"] = score_value
            elif name == "senam/olahraga":
                values["senam_deduction"] = score_value
            elif name == "administrasi keuangan":
                raw = score.get("raw_value")
                values["administration_status"] = (
                    "Lengkap" if raw is not None and float(raw) == 1.0
                    else "Tidak Lengkap" if raw is not None else "Belum diisi"
                )
            elif name == "kipapp":
                raw = score.get("raw_value")
                values["kipapp_status"] = (
                    "Lengkap" if raw is not None and float(raw) == 0.0
                    else "Tidak Lengkap" if raw is not None else "Belum diisi"
                )
            elif name == "presensi sikeren":
                raw = score.get("raw_value")
                values["sikeren_hours"] = float(raw) if raw is not None else None

            if indicator.get("category") == "PERILAKU" and method == "deduction" and score_value is not None:
                calculated_deduction += score_value

        total_deduction = (
            float(assessment["total_deduction"])
            if assessment.get("total_deduction") is not None
            else round(calculated_deduction, 2)
        )
        recap_data.append({
            "id": assessment["id"],
            "period_id": str(assessment["period_id"]),
            "employee_number": employee.get("employee_number", "-"),
            "full_name": employee.get("full_name", "-"),
            "position": employee.get("position") or "-",
            "department": employee.get("department") or "-",
            "period_name": period.get("period_name", "-"),
            "quantity": values["quantity"],
            "speed": values["speed"],
            "quality_ik": values["quality_ik"],
            "quality_leader": values["quality_leader"],
            "clothing_deduction": values["clothing_deduction"],
            "apel_deduction": values["apel_deduction"],
            "senam_deduction": values["senam_deduction"],
            "administration_status": values["administration_status"],
            "kipapp_status": values["kipapp_status"],
            "sikeren_hours": values["sikeren_hours"],
            "performance_score": float(assessment["performance_score"]) if assessment.get("performance_score") is not None else None,
            "total_deduction": round(total_deduction, 2),
            "final_score": float(assessment["final_score"]) if assessment.get("final_score") is not None else None,
            "late_minutes": assessment.get("late_minutes"),
            "status": assessment.get("status", "draft"),
            "rank": None,
        })

    # Peringkat ringkas di rekap dihitung per periode, hanya untuk data approved.
    grouped = {}
    for item in recap_data:
        if item["status"] == "approved" and item["final_score"] is not None:
            grouped.setdefault(item["period_id"], []).append(item)
    for group_rows in grouped.values():
        group_rows.sort(key=lambda row: (-row["final_score"], row["full_name"].casefold()))
        previous_score = None
        previous_rank = 0
        for index, row in enumerate(group_rows, start=1):
            value = round(row["final_score"], 2)
            if previous_score is None or value != previous_score:
                previous_rank = index
            row["rank"] = previous_rank
            previous_score = value

    return {"recap_data": recap_data, "periods": periods, "selected_period": selected_period}


def _excel_response(title, subtitle, headers, rows, filename, sheet_name="Laporan"):
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill, Border, Side, Alignment
        from openpyxl.utils import get_column_letter
    except ImportError as exc:
        raise RuntimeError("Paket Excel belum terpasang. Jalankan: pip install openpyxl") from exc

    workbook = Workbook()
    worksheet = workbook.active
    worksheet.title = sheet_name[:31]
    last_col = max(1, len(headers))
    worksheet.merge_cells(start_row=1, start_column=1, end_row=1, end_column=last_col)
    title_cell = worksheet.cell(row=1, column=1, value=title)
    title_cell.font = Font(name="Arial", size=15, bold=True, color="FFFFFF")
    title_cell.fill = PatternFill("solid", fgColor="173B64")
    title_cell.alignment = Alignment(horizontal="center", vertical="center")
    worksheet.row_dimensions[1].height = 27

    worksheet.merge_cells(start_row=2, start_column=1, end_row=2, end_column=last_col)
    subtitle_cell = worksheet.cell(row=2, column=1, value=subtitle)
    subtitle_cell.font = Font(name="Arial", size=10, italic=True, color="526477")
    subtitle_cell.alignment = Alignment(horizontal="center")
    worksheet.row_dimensions[2].height = 21

    header_row = 4
    for col_index, header in enumerate(headers, start=1):
        cell = worksheet.cell(row=header_row, column=col_index, value=str(header))
        cell.font = Font(name="Arial", size=9, bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="28527A")
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = Border(bottom=Side(style="thin", color="D5DFE9"))

    for row_index, data_row in enumerate(rows, start=header_row + 1):
        for col_index, value in enumerate(data_row, start=1):
            if value is None:
                value = ""
            cell = worksheet.cell(row=row_index, column=col_index, value=value)
            if isinstance(value, str):
                # Force string storage to avoid interpreting user-entered text as formulas.
                cell.data_type = "s"
            cell.font = Font(name="Arial", size=9, color="243447")
            cell.alignment = Alignment(vertical="top", wrap_text=True)
            if row_index % 2 == 0:
                cell.fill = PatternFill("solid", fgColor="F3F7FB")

    worksheet.freeze_panes = "A5"
    last_row = max(header_row, header_row + len(rows))
    worksheet.auto_filter.ref = f"A{header_row}:{get_column_letter(last_col)}{last_row}"
    for col_index, header in enumerate(headers, start=1):
        lengths = [len(str(header))]
        for data_row in rows[:150]:
            if col_index <= len(data_row) and data_row[col_index - 1] is not None:
                lengths.append(len(str(data_row[col_index - 1])))
        worksheet.column_dimensions[get_column_letter(col_index)].width = min(30, max(12, max(lengths) + 2))
    worksheet.sheet_view.showGridLines = False
    worksheet.page_setup.orientation = "landscape"
    worksheet.page_setup.paperSize = worksheet.PAPERSIZE_A3
    worksheet.page_setup.fitToWidth = 1
    worksheet.page_setup.fitToHeight = 0
    worksheet.sheet_properties.pageSetUpPr.fitToPage = True

    output = BytesIO()
    workbook.save(output)
    output.seek(0)
    return send_file(
        output,
        as_attachment=True,
        download_name=filename,
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )


def _pdf_response(title, subtitle, headers, rows, filename, wide=False, notes=None):
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4, A3, landscape
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.enums import TA_CENTER
        from reportlab.lib.units import mm
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from xml.sax.saxutils import escape
    except ImportError as exc:
        raise RuntimeError("Paket PDF belum terpasang. Jalankan: pip install reportlab") from exc

    page_size = landscape(A3 if wide else A4)
    output = BytesIO()
    doc = SimpleDocTemplate(
        output, pagesize=page_size,
        rightMargin=10 * mm, leftMargin=10 * mm,
        topMargin=10 * mm, bottomMargin=12 * mm,
        title=title, author="SI Kinerja BPS Kabupaten Konawe",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle", parent=styles["Title"], fontName="Helvetica-Bold",
        fontSize=15, leading=18, textColor=colors.HexColor("#173B64"), alignment=TA_CENTER,
        spaceAfter=5,
    )
    subtitle_style = ParagraphStyle(
        "ReportSubtitle", parent=styles["Normal"], fontSize=8, leading=10,
        textColor=colors.HexColor("#526477"), alignment=TA_CENTER, spaceAfter=10,
    )
    header_style = ParagraphStyle(
        "TableHeader", parent=styles["Normal"], fontName="Helvetica-Bold",
        fontSize=5.5 if wide else 7, leading=6.5 if wide else 8,
        textColor=colors.white, alignment=TA_CENTER,
    )
    cell_style = ParagraphStyle(
        "TableCell", parent=styles["Normal"], fontSize=5.2 if wide else 7,
        leading=6.2 if wide else 8, textColor=colors.HexColor("#243447"),
    )

    story = [Paragraph(escape(title), title_style), Paragraph(escape(subtitle), subtitle_style)]
    if notes:
        note_style = ParagraphStyle("ReportNote", parent=styles["Normal"], fontSize=7, leading=9, textColor=colors.HexColor("#526477"))
        story.append(Paragraph(escape(notes), note_style))
        story.append(Spacer(1, 5))

    table_data = [[Paragraph(escape(str(header)), header_style) for header in headers]]
    for data_row in rows:
        table_data.append([
            Paragraph(escape("" if value is None else str(value)).replace("\n", "<br/>"), cell_style)
            for value in data_row
        ])

    available_width = page_size[0] - 20 * mm
    if headers:
        weights = []
        for header in headers:
            value = str(header).lower()
            if "nama" in value:
                weights.append(2.1)
            elif "nip" in value:
                weights.append(1.4)
            elif "jabatan" in value or "periode" in value:
                weights.append(1.5)
            elif "status" in value:
                weights.append(1.3)
            else:
                weights.append(1.0)
        total_weight = sum(weights)
        widths = [available_width * weight / total_weight for weight in weights]
    else:
        widths = None

    table = Table(table_data, colWidths=widths, repeatRows=1, hAlign="LEFT")
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#28527A")),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#D5DFE9")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F3F7FB")]),
    ]))
    story.append(table)
    doc.build(story)
    output.seek(0)
    return send_file(output, as_attachment=True, download_name=filename, mimetype="application/pdf")


def _recap_export_rows(recap_data):
    headers = [
        "No.", "NIP", "Nama Pegawai", "Jabatan", "Periode",
        "Kuantitas (%)", "Kecepatan (%)", "Kualitas IK (%)", "Kualitas Pimpinan (%)",
        "Pakaian/Atribut (potongan %)", "Apel Pagi/Upacara (potongan %)",
        "Senam/Olahraga (potongan %)", "Administrasi Keuangan", "KipApp",
        "Presensi Sikeren (jam KJK)", "Nilai Kinerja", "Total Potongan (%)",
        "Nilai Akhir", "Peringkat", "Status Penilaian",
    ]
    rows = []
    for index, item in enumerate(recap_data, start=1):
        status_label = {"draft": "Draft", "submitted": "Dikirim", "approved": "Disetujui"}.get(item["status"], item["status"])
        rows.append([
            index, item["employee_number"], item["full_name"], item["position"], item["period_name"],
            item["quantity"], item["speed"], item["quality_ik"], item["quality_leader"],
            item["clothing_deduction"], item["apel_deduction"], item["senam_deduction"],
            item["administration_status"], item["kipapp_status"], item["sikeren_hours"],
            item["performance_score"], item["total_deduction"], item["final_score"],
            item["rank"], status_label,
        ])
    return headers, rows


@app.route("/admin/perangkingan", methods=["GET", "POST"])
@admin_required
def admin_ranking():
    """Tampilkan ranking dan simpan tepat tiga pilihan Top 3 per periode."""
    if request.method == "POST":
        selected_period = request.form.get("period_id", "").strip()
        selected_employee_ids = list(dict.fromkeys(
            value.strip()
            for value in request.form.getlist("top3_employee_ids")
            if value and value.strip()
        ))

        if not selected_period:
            flash("Pilih periode penilaian terlebih dahulu.", "error")
            return redirect(url_for("admin_ranking"))

        if len(selected_employee_ids) != 3:
            flash("Pilih tepat 3 pegawai yang memenuhi syarat untuk Top 3.", "warning")
            return redirect(url_for("admin_ranking", period_id=selected_period))

        try:
            # Fungsi RPC memvalidasi role Admin, periode, status approved,
            # keterlambatan tepat 0 menit, dan jumlah pilihan tepat tiga.
            g.supabase.rpc("save_top3_selections", {
                "p_period_id": selected_period,
                "p_employee_ids": selected_employee_ids,
            }).execute()
            flash("Pilihan Top 3 berhasil dikirim dan disimpan untuk periode ini.", "success")
        except Exception:
            app.logger.exception("Gagal menyimpan pilihan Top 3")
            flash(
                "Pilihan Top 3 belum berhasil disimpan. Pastikan skrip SQL Top 3 sudah dijalankan di Supabase dan sesi Admin masih aktif.",
                "error",
            )
        return redirect(url_for("admin_ranking", period_id=selected_period), code=303)

    selected_period = request.args.get("period_id", "").strip()
    try:
        context = _get_ranking_context(g.supabase, selected_period)
        return render_template("perangkingan.html", **context)
    except ValueError as error:
        flash(str(error), "error")
        return redirect(url_for("admin_ranking"))
    except Exception:
        app.logger.exception("Gagal memuat perangkingan pegawai")
        flash(
            "Gagal memuat perangkingan. Pastikan tabel top3_selections sudah dibuat di Supabase.",
            "error",
        )
        return redirect(url_for("admin_dashboard"))


@app.route("/admin/perangkingan/export/excel")
@admin_required
def admin_ranking_export_excel():
    try:
        context = _get_ranking_context(g.supabase, request.args.get("period_id", "").strip())
        period_name = context["selected_period_data"].get("period_name", "Semua Periode")
        headers = [
            "Peringkat Umum", "NIP", "Nama Pegawai", "Jabatan",
            "Nilai Kinerja", "Total Potongan", "Nilai Akhir",
            "Keterlambatan (Menit)", "Kelayakan Top 3",
        ]
        rows = [[
            item["rank"], item["employee_number"], item["full_name"], item["position"],
            item["performance_score"], item["total_deduction"], item["final_score"],
            item["late_minutes"] if item["late_minutes"] is not None else "Belum diinput",
            ("Memenuhi syarat" if item["best_employee_eligible"] else
             "Belum diinput" if item["late_minutes"] is None else "Tidak memenuhi"),
        ] for item in context["ranking_rows"]]
        return _excel_response(
            "PERANGKINGAN KINERJA PEGAWAI",
            f"BPS Kabupaten Konawe | Periode: {period_name} | Hanya penilaian approved",
            headers, rows, f"Perangkingan_{period_name.replace(' ', '_')}.xlsx", "Perangkingan",
        )
    except Exception as error:
        app.logger.exception("Gagal mengekspor perangkingan Excel")
        flash(str(error) if isinstance(error, RuntimeError) else "Gagal membuat ekspor Excel. Periksa terminal Flask.", "error")
        return redirect(url_for("admin_ranking", period_id=request.args.get("period_id", "")))


@app.route("/admin/perangkingan/export/pdf")
@admin_required
def admin_ranking_export_pdf():
    try:
        context = _get_ranking_context(g.supabase, request.args.get("period_id", "").strip())
        period_name = context["selected_period_data"].get("period_name", "Semua Periode")
        headers = [
            "Peringkat Umum", "NIP", "Nama Pegawai", "Jabatan",
            "Nilai Kinerja", "Total Potongan", "Nilai Akhir",
            "Keterlambatan (Menit)", "Kelayakan Top 3",
        ]
        rows = [[
            item["rank"], item["employee_number"], item["full_name"], item["position"],
            f"{item['performance_score']:.2f}", f"{item['total_deduction']:.2f}", f"{item['final_score']:.2f}",
            item["late_minutes"] if item["late_minutes"] is not None else "Belum diinput",
            ("Memenuhi syarat" if item["best_employee_eligible"] else
             "Belum diinput" if item["late_minutes"] is None else "Tidak memenuhi"),
        ] for item in context["ranking_rows"]]
        return _pdf_response(
            "PERANGKINGAN KINERJA PEGAWAI",
            f"BPS Kabupaten Konawe | Periode: {period_name} | Dicetak: {datetime.now().strftime('%d-%m-%Y %H:%M')}",
            headers, rows, f"Perangkingan_{period_name.replace(' ', '_')}.pdf", wide=False,
            notes="Hanya penilaian berstatus approved yang masuk peringkat. Nilai yang sama memperoleh peringkat yang sama.",
        )
    except Exception as error:
        app.logger.exception("Gagal mengekspor perangkingan PDF")
        flash(str(error) if isinstance(error, RuntimeError) else "Gagal membuat ekspor PDF. Periksa terminal Flask.", "error")
        return redirect(url_for("admin_ranking", period_id=request.args.get("period_id", "")))


@app.route("/admin/rekapitulasi")
@admin_required
def admin_rekapitulasi():
    selected_period = request.args.get("period_id", "").strip()
    try:
        context = _get_rekap_context(g.supabase, selected_period)
        return render_template("rekapitulasi.html", **context)
    except ValueError as error:
        flash(str(error), "error")
        return redirect(url_for("admin_rekapitulasi"))
    except Exception:
        app.logger.exception("Gagal memuat rekapitulasi penilaian")
        flash("Gagal mengambil data rekapitulasi. Periksa terminal Flask.", "error")
        return redirect(url_for("admin_dashboard"))


@app.route("/admin/rekapitulasi/export/excel")
@admin_required
def admin_rekapitulasi_export_excel():
    try:
        context = _get_rekap_context(g.supabase, request.args.get("period_id", "").strip())
        headers, rows = _recap_export_rows(context["recap_data"])
        period_name = next((p["period_name"] for p in context["periods"] if str(p["id"]) == context["selected_period"]), "Semua_Periode")
        return _excel_response(
            "REKAPITULASI PENILAIAN KINERJA PEGAWAI",
            f"BPS Kabupaten Konawe | Periode: {period_name} | Dicetak: {datetime.now().strftime('%d-%m-%Y %H:%M')}",
            headers, rows, f"Rekapitulasi_{period_name.replace(' ', '_')}.xlsx", "Rekapitulasi",
        )
    except Exception as error:
        app.logger.exception("Gagal mengekspor rekapitulasi Excel")
        flash(str(error) if isinstance(error, RuntimeError) else "Gagal membuat ekspor Excel. Periksa terminal Flask.", "error")
        return redirect(url_for("admin_rekapitulasi", period_id=request.args.get("period_id", "")))


@app.route("/admin/rekapitulasi/export/pdf")
@admin_required
def admin_rekapitulasi_export_pdf():
    try:
        context = _get_rekap_context(g.supabase, request.args.get("period_id", "").strip())
        headers, rows = _recap_export_rows(context["recap_data"])
        period_name = next((p["period_name"] for p in context["periods"] if str(p["id"]) == context["selected_period"]), "Semua Periode")
        pdf_rows = [["-" if value is None else (f"{value:.2f}" if isinstance(value, float) else value) for value in row] for row in rows]
        return _pdf_response(
            "REKAPITULASI PENILAIAN KINERJA PEGAWAI",
            f"BPS Kabupaten Konawe | Periode: {period_name} | Dicetak: {datetime.now().strftime('%d-%m-%Y %H:%M')}",
            headers, pdf_rows, f"Rekapitulasi_{period_name.replace(' ', '_')}.pdf", wide=True,
            notes="Kolom indikator perilaku menunjukkan nilai potongan. Nilai akhir hanya tersedia setelah penilaian disetujui Admin.",
        )
    except Exception as error:
        app.logger.exception("Gagal mengekspor rekapitulasi PDF")
        flash(str(error) if isinstance(error, RuntimeError) else "Gagal membuat ekspor PDF. Periksa terminal Flask.", "error")
        return redirect(url_for("admin_rekapitulasi", period_id=request.args.get("period_id", "")))


@app.route("/admin/penilaian/<uuid:assessment_id>/laporan/excel")
@admin_required
def admin_individual_report_excel(assessment_id):
    try:
        report = _get_individual_report_context(g.supabase, str(assessment_id))
        headers, rows = report["headers"], report["rows"]
        summary = report["summary"]
        rows.extend([
            ["", "", "", "", "Nilai Kinerja", summary["performance_score"] if summary["performance_score"] is not None else "Belum final", ""],
            ["", "", "", "", "Total Potongan", summary["total_deduction"] if summary["total_deduction"] is not None else "Belum final", ""],
            ["", "", "", "", "Nilai Akhir", summary["final_score"] if summary["final_score"] is not None else "Belum final", ""],
        ])
        return _excel_response(
            "LAPORAN INDIVIDU PENILAIAN KINERJA",
            f"{report['employee'].get('full_name', '-')} | NIP: {report['employee'].get('employee_number', '-')} | Periode: {report['period'].get('period_name', '-')}",
            headers, rows,
            f"Laporan_Individu_{report['employee'].get('employee_number', 'pegawai')}_{report['period'].get('period_name', '').replace(' ', '_')}.xlsx",
            "Laporan Individu",
        )
    except Exception as error:
        app.logger.exception("Gagal mengekspor laporan individu Excel")
        flash(str(error) if isinstance(error, RuntimeError) else "Gagal mengekspor laporan individu. Periksa terminal Flask.", "error")
        return redirect(url_for("admin_assessment_detail", assessment_id=assessment_id))


@app.route("/admin/penilaian/<uuid:assessment_id>/laporan/pdf")
@admin_required
def admin_individual_report_pdf(assessment_id):
    try:
        report = _get_individual_report_context(g.supabase, str(assessment_id))
        summary = report["summary"]
        pdf_rows = [["-" if value is None else value for value in row] for row in report["rows"]]
        pdf_rows.extend([
            ["", "", "", "", "Nilai Kinerja", f"{summary['performance_score']:.2f}" if summary["performance_score"] is not None else "Belum final", ""],
            ["", "", "", "", "Total Potongan", f"{summary['total_deduction']:.2f}" if summary["total_deduction"] is not None else "Belum final", ""],
            ["", "", "", "", "Nilai Akhir", f"{summary['final_score']:.2f}" if summary["final_score"] is not None else "Belum final", ""],
        ])
        employee = report["employee"]
        period = report["period"]
        return _pdf_response(
            "LAPORAN INDIVIDU PENILAIAN KINERJA",
            f"Nama: {employee.get('full_name', '-')} | NIP: {employee.get('employee_number', '-')} | Periode: {period.get('period_name', '-')}",
            report["headers"], pdf_rows,
            f"Laporan_Individu_{employee.get('employee_number', 'pegawai')}.pdf", wide=False,
            notes=f"Status penilaian: {report['assessment'].get('status', '-')} | Laporan dicetak {datetime.now().strftime('%d-%m-%Y %H:%M')}.",
        )
    except Exception as error:
        app.logger.exception("Gagal mengekspor laporan individu PDF")
        flash(str(error) if isinstance(error, RuntimeError) else "Gagal mengekspor laporan individu. Periksa terminal Flask.", "error")
        return redirect(url_for("admin_assessment_detail", assessment_id=assessment_id))


def _get_individual_report_context(sb, assessment_id):
    assessment_result = sb.table("assessments").select("*").eq("id", assessment_id).limit(1).execute()
    if not assessment_result.data:
        raise ValueError("Data penilaian tidak ditemukan.")
    assessment = assessment_result.data[0]
    employee_result = sb.table("employees").select("*").eq("id", assessment["employee_id"]).limit(1).execute()
    period_result = sb.table("assessment_periods").select("*").eq("id", assessment["period_id"]).limit(1).execute()
    indicators = sb.table("indicators").select("id, indicator_name, category, scoring_method, responsible_role, is_active").eq("is_active", True).execute().data or []
    scores = sb.table("assessment_scores").select("*").eq("assessment_id", assessment_id).execute().data or []
    score_map = {item["indicator_id"]: item for item in scores}
    role_labels = {"ketua_tim": "Ketua Tim", "kepala": "Kepala BPS", "kasubbag": "Kasubbag"}
    headers = ["No.", "Indikator", "Aspek", "Penanggung Jawab", "Input", "Nilai/Potongan", "Catatan"]
    rows = []
    for index, indicator in enumerate(sorted(indicators, key=lambda x: (x.get("category", ""), x.get("indicator_name", ""))), start=1):
        score = score_map.get(indicator["id"], {})
        if indicator.get("scoring_method") == "quality_index" and score:
            input_value = f"{score.get('valid_count')} / {score.get('total_count')}"
        else:
            input_value = score.get("raw_value") if score else "Belum diisi"
        rows.append([
            index, indicator.get("indicator_name", "-"), indicator.get("category", "-"),
            role_labels.get(indicator.get("responsible_role"), indicator.get("responsible_role", "-")),
            input_value, score.get("score", "-") if score else "-", score.get("notes", "-") if score else "-",
        ])
    is_approved = assessment.get("status") == "approved"
    summary = {
        "performance_score": assessment.get("performance_score") if is_approved else None,
        "total_deduction": assessment.get("total_deduction") if is_approved else None,
        "final_score": assessment.get("final_score") if is_approved else None,
    }
    return {
        "assessment": assessment,
        "employee": employee_result.data[0] if employee_result.data else {},
        "period": period_result.data[0] if period_result.data else {},
        "headers": headers,
        "rows": rows,
        "summary": summary,
    }


# =========================================
# PORTAL HASIL PENILAIAN PEGAWAI (PENCARIAN NIP)
# =========================================

@app.route("/hasil", methods=["GET", "POST"])
def hasil_pegawai():
    """Portal publik untuk melihat hasil approved dan status Top 3 berdasarkan NIP.

    Catatan: akses hanya berdasarkan NIP tidak memverifikasi identitas pemilik NIP.
    Fungsi database membatasi hasil yang dikembalikan untuk NIP yang diminta.
    """
    if request.method == "GET":
        return render_template(
            "hasil_pegawai.html",
            searched=False,
            employee=None,
            results=[],
            top3_results=[],
        )

    employee_number = request.form.get("employee_number", "").strip()
    if not employee_number:
        flash("NIP wajib diisi.", "error")
        return render_template(
            "hasil_pegawai.html",
            searched=False,
            employee=None,
            results=[],
            top3_results=[],
        ), 400

    if len(employee_number) > 50:
        flash("NIP tidak valid.", "error")
        return render_template(
            "hasil_pegawai.html",
            searched=False,
            employee=None,
            results=[],
            top3_results=[],
        ), 400

    try:
        sb = get_supabase()
        response = sb.rpc(
            "get_public_employee_results",
            {"p_employee_number": employee_number},
        ).execute()

        payload = response.data
        if not isinstance(payload, dict) or not payload.get("employee"):
            flash("Data pegawai tidak ditemukan. Periksa kembali NIP.", "warning")
            return render_template(
                "hasil_pegawai.html",
                searched=True,
                employee=None,
                results=[],
                top3_results=[],
            )

        employee = payload.get("employee") or {}
        results = payload.get("results") or []
        top3_results = []
        try:
            top3_response = sb.rpc(
                "get_public_employee_top3",
                {"p_employee_number": employee_number},
            ).execute()
            top3_results = top3_response.data or []
        except Exception:
            # Jangan gagalkan tampilan nilai jika fungsi status Top 3 belum dibuat.
            app.logger.exception("Gagal mengambil status Top 3 pegawai")

        return render_template(
            "hasil_pegawai.html",
            searched=True,
            employee=employee,
            results=results,
            top3_results=top3_results,
        )

    except Exception:
        app.logger.exception("Gagal mengambil hasil penilaian melalui portal NIP")
        flash(
            "Hasil penilaian belum dapat ditampilkan. Periksa koneksi atau konfigurasi portal.",
            "error",
        )
        return render_template(
            "hasil_pegawai.html",
            searched=True,
            employee=None,
            results=[],
            top3_results=[],
        ), 503


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=8000,
        debug=True,
        use_reloader=False
    )
