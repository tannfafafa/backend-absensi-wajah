import os
import json
import math
import sqlite3
import secrets
from datetime import datetime, timezone, timedelta
from functools import wraps
from flask import Flask, request, jsonify
from flask_cors import CORS
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
CORS(app)

DB_PATH = os.environ.get("DB_PATH", "absensi.db")
WIB = timezone(timedelta(hours=7))
TOKENS = {}  # token -> {"role": ..., "nama": ..., "nis": ...}


def now_wib():
    return datetime.now(WIB)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            nama TEXT NOT NULL,
            nis TEXT,
            kelas TEXT
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS siswa (
            nis TEXT PRIMARY KEY,
            nama TEXT NOT NULL,
            kelas TEXT NOT NULL,
            embedding TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS absensi (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nis TEXT NOT NULL,
            nama TEXT NOT NULL,
            kelas TEXT NOT NULL,
            tanggal TEXT NOT NULL,
            waktu TEXT NOT NULL,
            status_kehadiran TEXT NOT NULL,
            skor_kemiripan REAL NOT NULL
        )
    """)

    # Akun admin bawaan
    cur.execute("SELECT id FROM users WHERE username = ?", ("admin",))
    if cur.fetchone() is None:
        cur.execute(
            "INSERT INTO users (username, password_hash, role, nama, nis, kelas) VALUES (?, ?, ?, ?, ?, ?)",
            ("admin", generate_password_hash("admin123"), "ADMIN", "Administrator", None, None),
        )
    conn.commit()
    conn.close()


init_db()


def require_auth(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return jsonify({"message": "Token tidak ditemukan"}), 401
        token = auth.split(" ", 1)[1].strip()
        user = TOKENS.get(token)
        if not user:
            return jsonify({"message": "Sesi habis, silakan login ulang"}), 401
        request.current_user = user
        return f(*args, **kwargs)
    return wrapper


def cosine_similarity(v1, v2):
    if not v1 or not v2 or len(v1) != len(v2):
        return 0.0
    dot = sum(a * b for a, b in zip(v1, v2))
    norm1 = math.sqrt(sum(a * a for a in v1))
    norm2 = math.sqrt(sum(b * b for b in v2))
    if norm1 == 0 or norm2 == 0:
        return 0.0
    return dot / (norm1 * norm2)


@app.route("/", methods=["GET"])
def health():
    return jsonify({
        "status": "online",
        "database": "SQLite Cloud Connected",
        "server_time": now_wib().isoformat()
    }), 200


@app.route("/api/v1/auth/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", "")).strip()

    if not username or not password:
        return jsonify({"message": "Username dan password wajib diisi."}), 400

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE username = ?", (username,))
    user = cur.fetchone()
    conn.close()

    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"message": "Username/NIS atau password salah."}), 401

    token = secrets.token_hex(24)
    user_info = {
        "role": user["role"],
        "nama": user["nama"],
        "nis": user["nis"],
        "kelas": user["kelas"],
    }
    TOKENS[token] = user_info

    return jsonify({
        "message": "Login berhasil",
        "token": token,
        "user": user_info
    }), 200


@app.route("/api/v1/siswa/register", methods=["POST"])
@require_auth
def register_siswa():
    if request.current_user.get("role") != "ADMIN":
        return jsonify({"message": "Hanya Admin yang dapat mendaftarkan siswa."}), 403

    data = request.get_json(silent=True) or {}
    nis = str(data.get("nis", "")).strip()
    nama = str(data.get("nama", "")).strip()
    kelas = str(data.get("kelas", "")).strip()
    password = str(data.get("password", "")).strip() or nis
    embedding = data.get("embedding")

    if not nis or not nama or not kelas or not isinstance(embedding, list) or len(embedding) == 0:
        return jsonify({"message": "Data siswa dan vektor wajah tidak lengkap."}), 400

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT nis FROM siswa WHERE nis = ?", (nis,))
    if cur.fetchone():
        conn.close()
        return jsonify({"message": f"NIS {nis} sudah terdaftar."}), 409

    cur.execute(
        "INSERT INTO siswa (nis, nama, kelas, embedding) VALUES (?, ?, ?, ?)",
        (nis, nama, kelas, json.dumps(embedding)),
    )
    cur.execute(
        "INSERT OR REPLACE INTO users (username, password_hash, role, nama, nis, kelas) VALUES (?, ?, ?, ?, ?, ?)",
        (nis, generate_password_hash(password), "SISWA", nama, nis, kelas),
    )
    conn.commit()
    conn.close()

    return jsonify({"message": f"Siswa {nama} ({nis}) berhasil didaftarkan."}), 201


@app.route("/api/v1/absensi/verify", methods=["POST"])
@require_auth
def verify_absensi():
    data = request.get_json(silent=True) or {}
    embedding = data.get("embedding")
    if not isinstance(embedding, list) or len(embedding) == 0:
        return jsonify({"message": "Vektor wajah tidak valid."}), 400

    conn = get_db()
    cur = conn.cursor()

    # Jika yang login adalah SISWA, cocokan langsung dengan wajah miliknya sendiri
    if request.current_user.get("role") == "SISWA" and request.current_user.get("nis"):
        cur.execute("SELECT * FROM siswa WHERE nis = ?", (request.current_user["nis"],))
    else:
        cur.execute("SELECT * FROM siswa")

    rows = cur.fetchall()
    if not rows:
        conn.close()
        return jsonify({"message": "Belum ada data wajah siswa yang terdaftar."}), 404

    best_match = None
    best_score = -1.0
    for row in rows:
        stored_vec = json.loads(row["embedding"])
        score = cosine_similarity(embedding, stored_vec)
        if score > best_score:
            best_score = score
            best_match = row

    # Ambang kemiripan 0.85 (85%)
    if best_match is None or best_score < 0.85:
        conn.close()
        return jsonify({"message": "Wajah tidak cocok dengan data terdaftar. Coba di tempat terang."}), 401

    sekarang = now_wib()
    tanggal_str = sekarang.strftime("%Y-%m-%d")
    waktu_str = sekarang.strftime("%Y-%m-%d %H:%M:%S")

    # Cek absen ganda di hari yang sama
    cur.execute(
        "SELECT id FROM absensi WHERE nis = ? AND tanggal = ?",
        (best_match["nis"], tanggal_str),
    )
    if cur.fetchone():
        conn.close()
        return jsonify({"message": f"{best_match['nama']} sudah tercatat hadir hari ini."}), 409

    # Batas jam masuk 07:30 WIB
    status_kehadiran = "Hadir" if (sekarang.hour, sekarang.minute) <= (7, 30) else "Terlambat"
    skor_persen = round(best_score * 100, 1)

    cur.execute(
        """
        INSERT INTO absensi (nis, nama, kelas, tanggal, waktu, status_kehadiran, skor_kemiripan)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            best_match["nis"],
            best_match["nama"],
            best_match["kelas"],
            tanggal_str,
            waktu_str,
            status_kehadiran,
            skor_persen,
        ),
    )
    conn.commit()
    conn.close()

    return jsonify({
        "message": "Absensi berhasil dicatat",
        "data": {
            "nis": best_match["nis"],
            "nama": best_match["nama"],
            "kelas": best_match["kelas"],
            "waktu": waktu_str,
            "status_kehadiran": status_kehadiran,
            "skor_kemiripan": skor_persen,
        },
    }), 200


@app.route("/api/v1/absensi/riwayat", methods=["GET"])
@require_auth
def riwayat_absensi():
    conn = get_db()
    cur = conn.cursor()

    if request.current_user.get("role") == "SISWA" and request.current_user.get("nis"):
        cur.execute(
            "SELECT * FROM absensi WHERE nis = ? ORDER BY id DESC LIMIT 100",
            (request.current_user["nis"],),
        )
    else:
        cur.execute("SELECT * FROM absensi ORDER BY id DESC LIMIT 200")

    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return jsonify({"data": rows}), 200


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)