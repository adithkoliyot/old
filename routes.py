
from flask import Blueprint
from datetime import timedelta
import pandas as pd
import requests
from config import  VIRUSTOTAL_API_KEY
from config import IPREPUTATION_API_KEY
from config import ABUSEIPDB_API_KEY
from config import ALIENVAULT_API_KEY
import time
from flask import redirect, url_for
from flask_login import login_user, logout_user

main = Blueprint('main', __name__)
import re
from flask import request, flash, render_template,abort
from app.models import User, IPLog
from flask import request, jsonify
from flask_login import login_required, current_user
from . import db
from .models import ExceptionRequest
from datetime import datetime
import uuid

@main.route('/')
@login_required
def home():
    return render_template('dashboard.html')


@main.route("/new")
@login_required
def ip_reputation():
    return render_template("new.html")

@main.route("/request")
@login_required
def request_view():
    return render_template("request.html", user=current_user)  # pass current_user

@main.route("/phishing")
@login_required
def phishing():
    return render_template("phishing.html")

@main.route('/signup', methods=['GET', 'POST'])
def signup():
    if current_user.is_authenticated:
        return redirect(url_for('main.home'))

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        # ---------------- PASSWORD CONSTRAINTS ----------------
        # At least 8 chars, 1 uppercase, 1 lowercase, 1 digit, 1 special char
        password_pattern = re.compile(
            r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$'
        )
        if not password_pattern.match(password):
            flash("Password must be at least 8 characters long, include one uppercase, one lowercase, one number, and one special character.", "warning")
            return redirect(url_for('main.signup'))

        # ---------------- CHECK EXISTING USER ----------------
        existing_user = User.query.filter_by(username=username).first()
        if existing_user:
            flash("Username already exists!", "danger")
            return redirect(url_for('main.signup'))

        # ---------------- CREATE NEW USER ----------------
        new_user = User(username=username)
        new_user.set_password(password)  # assumes hashed storage
        db.session.add(new_user)
        db.session.commit()

        flash("Signup successful! Please login.", "success")
        return redirect(url_for('main.login'))

    return render_template('signup.html')


# ---------------- LOGIN ----------------
@main.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('main.home'))   # skip login if already in

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()

        if user and user.check_password(password):
            login_user(user)
            flash("Login successful!", "success")
            return redirect(url_for('main.home'))
        else:
            flash("Invalid credentials", "danger")

    return render_template('login.html')


# ---------------- LOGOUT ----------------
@main.route('/logout')
@login_required
def logout():
    logout_user()
    flash("Logged out successfully.", "info")
    return redirect(url_for('main.login'))

@main.route('/upload', methods=['POST'])
@login_required
def upload_csv():
    if 'csv_file' not in request.files:
        return "No file part", 400

    file = request.files['csv_file']
    if file.filename == '':
        return "No selected file", 400

    if file:
        try:
            data = pd.read_csv(file)
            if 'ip' not in data.columns or 'date' not in data.columns:
                return "CSV file is missing required columns: 'ip' and 'date'", 400

            for _, row in data.iterrows():
                ip = str(row['ip']).strip()
                date = str(row['date']).strip()
                if ip and date:
                    exists = IPLog.query.filter_by(ip=ip, date=date).first()
                    if not exists:
                        db.session.add(IPLog(ip=ip, date=date))
            db.session.commit()
            total = IPLog.query.count()
            return render_template('new.html', total=total)

        except pd.errors.ParserError:
            return "Failed to parse CSV", 400
        except Exception as e:
            return f"Unexpected error: {str(e)}", 500

    return "Invalid file upload", 400
@main.route('/show')
@login_required
def show():
    logs = IPLog.query.all()
    return '<br>'.join([f"{log.ip} - {log.date}" for log in logs])

@main.route('/clear', methods=['POST', 'GET'])
@login_required
def clear_iplog():
    try:
        # Delete all rows from IPLog table efficiently
        IPLog.query.delete()
        db.session.commit()
        return "IPLog table cleared successfully", 200
    except Exception as e:
        db.session.rollback()
        return f"Error clearing IPLog table: {str(e)}", 500


# GET all exceptions for current user
@main.route("/api/exceptions", methods=["GET"])
@login_required
def get_exceptions():
    exceptions = ExceptionRequest.query.filter_by(user_id=current_user.id).all()
    result = []
    for e in exceptions:
        result.append({
            "id": e.id,
            "exception_id": e.exception_id,
            "type": e.type,
            "domain": e.domain,
            "description": e.description,
            "reason": e.reason,
            "start": e.start.isoformat(),
            "end": e.end.isoformat(),
            "status": e.status
        })
    return jsonify(result)

# POST new exception
@main.route("/api/exceptions", methods=["POST"])
@login_required
def create_exception():
    data = request.get_json()
    start_dt = datetime.fromisoformat(data["start"])
    end_dt = datetime.fromisoformat(data["end"])
    new_exception = ExceptionRequest(
        exception_id = str(uuid.uuid4())[:8],  # short UUID
        type = data["type"],
        domain = data["domain"],
        description = data["description"],
        reason = data["reason"],
        start = start_dt,
        end = end_dt,
        user_id = current_user.id
    )
    db.session.add(new_exception)
    db.session.commit()
    return jsonify({"message": "Exception created", "id": new_exception.id}), 201

# PUT update an exception
@main.route("/api/exceptions/<int:id>", methods=["PUT"])
@login_required
def update_exception(id):
    data = request.get_json()
    exc = ExceptionRequest.query.get_or_404(id)
    if exc.user_id != current_user.id:
        return jsonify({"error": "Unauthorized"}), 403
    exc.type = data["type"]
    exc.domain = data["domain"]
    exc.description = data["description"]
    exc.reason = data["reason"]
    exc.start = datetime.fromisoformat(data["start"])
    exc.end = datetime.fromisoformat(data["end"])
    db.session.commit()
    return jsonify({"message": "Exception updated"})

# DELETE an exception
@main.route("/api/exceptions/<int:id>", methods=["DELETE"])
@login_required
def delete_exception(id):
    exc = ExceptionRequest.query.get_or_404(id)
    if exc.user_id != current_user.id:
        return jsonify({"error": "Unauthorized"}), 403
    db.session.delete(exc)
    db.session.commit()
    return jsonify({"message": "Exception deleted"})




# Approver dashboard
'''@main.route("/approver")
@login_required
def approver_dashboard():
    return render_template("approver.html", user=current_user)'''


@main.route("/approver")
@login_required
def approver_dashboard():
    allowed_username = 'Admin'

    if current_user.username != allowed_username:
        # Either abort with 403 or redirect
        return abort(403)  # Or: return redirect(url_for('index'))

    return render_template("approver.html",user=current_user)

@main.route("/api/exceptions/all", methods=["GET"])
@login_required
def get_all_exceptions():
    exceptions = ExceptionRequest.query.all()
    print(f"Fetched {len(exceptions)} exceptions from DB")  # 👈 Debug
    result = []
    for e in exceptions:
        print(e.id, e.status, e.user_id)  # 👈 Check values
        result.append({
            "id": e.id,
            "exception_id": e.exception_id,
            "type": e.type,
            "domain": e.domain,
            "description": e.description,
            "reason": e.reason,
            "start": e.start.isoformat() if e.start else None,
            "end": e.end.isoformat() if e.end else None,
            "status": e.status,
            "user": e.user.username if e.user else "Unknown"
        })
    return jsonify(result)


# PUT Approve or Reject
@main.route("/api/exceptions/<int:id>/decision", methods=["PUT"])
@login_required
def decide_exception(id):
    data = request.get_json()
    exc = ExceptionRequest.query.get_or_404(id)
    decision = data.get("decision")
    if decision not in ["Approved", "Rejected"]:
        return jsonify({"error": "Invalid decision"}), 400
    exc.status = decision
    db.session.commit()
    return jsonify({"message": f"Exception {decision.lower()} successfully"})





# -------------------- IP CHECK --------------------
@main.route('/check', methods=['GET'])
@login_required
def check_all_view():
    headers_ipqs = {"User-Agent": "FlaskApp-IPChecker"}
    headers_abuseipdb = {"Accept": "application/json", "Key": ABUSEIPDB_API_KEY}
    headers_virustotal = {"x-apikey": VIRUSTOTAL_API_KEY}
    headers_alienate = {"X-OTX-API-KEY": ALIENVAULT_API_KEY}

    total = IPLog.query.count()
    sixty_days_ago = datetime.utcnow() - timedelta(days=60)
    ip_entries = IPLog.query.filter(IPLog.date <= sixty_days_ago).all()
    if not ip_entries:
        return jsonify({"error": "no ip found"}), 404

    results = []

    for ip_entry in ip_entries:
        ip = ip_entry.ip
        score_zero_count = 0
        individual_scores = {}

        # IPQualityScore
        try:
            url_ipqs = f"https://ipqualityscore.com/api/json/ip/{IPREPUTATION_API_KEY}/{ip}"
            res = requests.get(url_ipqs, headers=headers_ipqs, timeout=10)
            data_ipqs = res.json()
            fs = data_ipqs.get("fraud_score", 100)
            individual_scores["ipqualityscore"] = fs
            if fs == 0: score_zero_count += 1
        except Exception as e:
            individual_scores["ipqualityscore"] = f"error: {str(e)}"

        # AbuseIPDB
        try:
            url_abuse = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
            res = requests.get(url_abuse, headers=headers_abuseipdb, timeout=10)
            if res.status_code == 200:
                abuse_score = res.json().get("data", {}).get("abuseConfidenceScore", 100)
                individual_scores["abuseipdb"] = abuse_score
                if abuse_score == 0: score_zero_count += 1
            else:
                individual_scores["abuseipdb"] = f"HTTP {res.status_code}"
        except Exception as e:
            individual_scores["abuseipdb"] = f"error: {str(e)}"

        # VirusTotal
        try:
            url_vt = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
            res = requests.get(url_vt, headers=headers_virustotal, timeout=10)
            if res.status_code == 200:
                stats = res.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                total_flags = stats.get("malicious", 0) + stats.get("suspicious", 0)
                individual_scores["virustotal"] = total_flags
                if total_flags == 0: score_zero_count += 1
            else:
                individual_scores["virustotal"] = f"HTTP {res.status_code}"
        except Exception as e:
            individual_scores["virustotal"] = f"error: {str(e)}"

        # AlienVault
        try:
            url_av = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
            res = requests.get(url_av, headers=headers_alienate, timeout=10)
            if res.status_code == 200:
                pulses = res.json().get("pulse_info", {}).get("count", 0)
                individual_scores["alienvault"] = pulses
                if pulses == 0: score_zero_count += 1
            else:
                individual_scores["alienvault"] = f"HTTP {res.status_code}"
        except Exception as e:
            individual_scores["alienvault"] = f"error: {str(e)}"

        score_values = [v for v in individual_scores.values() if isinstance(v, (int, float))]
        max_score = max(score_values) if score_values else "N/A"

        removed = False
        if score_zero_count == 4:
            db.session.delete(ip_entry)
            removed = True

        results.append({
            "ip": ip,
            "scores": individual_scores,
            "max_reputation_score": max_score,
            "removed": removed
        })
        time.sleep(1.5)

    db.session.commit()
    remaining_count = IPLog.query.count()
    safe = total - remaining_count
    pending = sum(1 for r in results if not r["removed"] and isinstance(r["max_reputation_score"], (int, float)) and r["max_reputation_score"] < 50)
    load = round((safe / total) * 100, 2) if total else 0

    return render_template('new.html',
                           remaining_count=remaining_count,
                           total=total,
                           safe=safe,
                           pending=pending,
                           load=f"{load}%",
                           results=[{
                               "ip": r["ip"],
                               "max_reputation_score": r["max_reputation_score"],
                               "status": ("Safe to Unblock" if r["removed"]
                                          else "Pending Review" if isinstance(r["max_reputation_score"], (int, float)) and r["max_reputation_score"] < 50
                                          else "Keep Blocked")
                           } for r in results],
                           current_date=datetime.now().date()
                           )



from flask import send_file, render_template, request
from io import BytesIO
from fpdf import FPDF
import re
from socket import gethostbyname
import requests

def check_ip_reputation(ip):
    results = {}

    # IPQualityScore
    try:
        url = f"https://ipqualityscore.com/api/json/ip/{IPREPUTATION_API_KEY}/{ip}"
        res = requests.get(url, headers={"User-Agent": "FlaskApp-IPChecker"}, timeout=10)
        fs = res.json().get("fraud_score")
        results["IPQualityScore"] = fs if fs is not None else "N/A"
    except Exception as e:
        results["IPQualityScore"] = f"Error: {str(e)}"

    # AbuseIPDB
    try:
        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
        res = requests.get(url, headers={"Accept": "application/json", "Key": ABUSEIPDB_API_KEY}, timeout=10)
        abuse_score = res.json().get("data", {}).get("abuseConfidenceScore")
        results["AbuseIPDB"] = abuse_score if abuse_score is not None else "N/A"
    except Exception as e:
        results["AbuseIPDB"] = f"Error: {str(e)}"

    # VirusTotal
    try:
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
        res = requests.get(url, headers={"x-apikey": VIRUSTOTAL_API_KEY}, timeout=10)
        stats = res.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        total_flags = stats.get("malicious", 0) + stats.get("suspicious", 0)
        results["VirusTotal"] = total_flags
    except Exception as e:
        results["VirusTotal"] = f"Error: {str(e)}"

    # AlienVault
    try:
        url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
        res = requests.get(url, headers={"X-OTX-API-KEY": ALIENVAULT_API_KEY}, timeout=10)
        pulses = res.json().get("pulse_info", {}).get("count")
        results["AlienVault"] = pulses if pulses is not None else "N/A"
    except Exception as e:
        results["AlienVault"] = f"Error: {str(e)}"

    return results

def extract_ip_from_url(value):
    ip_match = re.search(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', value)
    if ip_match:
        return ip_match.group()
    try:
        host = value.split('://')[-1].split('/')[0]
        ip = gethostbyname(host)
        return ip
    except Exception:
        return None

@main.route("/ck", methods=["GET", "POST"])
def index():
    result = None
    error = None
    ip = None
    above_average_count = 0
    if request.method == "POST":
        value = request.form.get("input")
        ip = extract_ip_from_url(value)
        if ip:
            result = check_ip_reputation(ip)

            numeric_scores = [v for v in result.values() if isinstance(v, (int, float))]
            average_score = round(sum(numeric_scores) / len(numeric_scores), 2) if numeric_scores else None
            if average_score is not None:
                above_average_count = sum(1 for v in numeric_scores if v > average_score)
            else:
                above_average_count = 0
        else:
            error = "Could not extract a valid IP address from your input."
    return render_template("index.html", result=result, error=error, ip=ip, above_average_count=above_average_count)



@main.route('/download_report/<ip>')
def download_report(ip):
    reputation_scores = check_ip_reputation(ip)

    numeric_scores = [v for v in reputation_scores.values() if isinstance(v, (int, float))]
    combined_score = round(sum(numeric_scores) / len(numeric_scores), 2) if numeric_scores else 'N/A'

    # Count how many scores are above the combined (average) score
    above_average_count = sum(1 for score in numeric_scores if score > combined_score)

    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", 'B', 16)
    pdf.cell(0, 10, "IP Reputation Report", ln=True, align="C")
    pdf.set_font("Arial", '', 12)

    # Extended introduction with above average count and total sources
    pdf.multi_cell(0, 10,
                   f"The reputation of the IP address {ip} is {combined_score} based on the following sources.\n"
                   f"Out of {len(reputation_scores)} sources, {above_average_count} have scores above the average reputation score.\n"
                   "Details per source are as follows:\n")

    for source, score in reputation_scores.items():
        pdf.cell(0, 10, f"{source}: {score}", ln=True)

    pdf_bytes = pdf.output(dest='S')

    if isinstance(pdf_bytes, (bytes, bytearray)):
        pdf_data = pdf_bytes
    else:
        pdf_data = pdf_bytes.encode('latin1')

    pdf_buffer = BytesIO()
    pdf_buffer.write(pdf_data)
    pdf_buffer.seek(0)

    return send_file(pdf_buffer,
                     as_attachment=True,
                     download_name=f"{ip}_reputation_report.pdf",
                     mimetype='application/pdf')
