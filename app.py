from flask import Flask, render_template, request, redirect
from urllib.parse import urlparse
from detector.url_detector import check_url
from detector.email_detector import check_email
from database import (
    DatabaseUnavailable,
    save_scan,
    get_scan_history,
    get_dashboard_stats,
    delete_scan,
    get_scan_by_id,
    update_scan,
    configure_database,
    get_database_settings,
    save_database_settings,
    test_database_connection,
)

app = Flask(__name__)


def get_status(score):
    if score >= 70:
        return "High Risk"
    if score >= 40:
        return "Suspicious"
    return "Safe"


@app.route('/')
def home():
    return render_template('index.html')


@app.route('/website', methods=['GET', 'POST'])
def website():

    score = None
    reasons = []
    url = ""
    error = None
    database_error = False

    if request.method == 'POST':
        url = (request.form.get('url') or '').strip()

        if not url:
            error = "Enter a website URL."
        elif any(character.isspace() for character in url):
            error = "The URL must not contain spaces."
        else:
            normalized_url = url
            if not url.startswith(("http://", "https://")):
                normalized_url = "https://" + url

            parsed_url = urlparse(normalized_url)
            hostname = parsed_url.hostname

            if parsed_url.scheme not in ("http", "https") or not hostname:
                error = "Enter a valid URL, such as https://example.com."
            elif "." not in hostname and hostname.lower() != "localhost":
                error = "Enter a valid website domain."
            elif len(normalized_url) > 2048:
                error = "The URL is too long. Maximum length is 2048 characters."
            else:
                url = normalized_url
                score, reasons = check_url(url)

                reasons_text = "; ".join(reasons)
                try:
                    save_scan(
                        "Website",
                        url,
                        score,
                        get_status(score),
                        reasons_text
                    )
                except DatabaseUnavailable as exc:
                    error = str(exc)
                    database_error = True

    return render_template(
        'website.html',
        score=score,
        reasons=reasons,
        url=url,
        error=error,
        database_error=database_error
    )


@app.route('/email', methods=['GET', 'POST'])
def email():

    score = None
    reasons = []
    email_text = ""
    error = None
    database_error = False

    if request.method == 'POST':
        email_text = (request.form.get('email_text') or '').strip()

        if not email_text:
            error = "Paste email content before analyzing."
        elif len(email_text) < 10:
            error = "Email content is too short. Enter at least 10 characters."
        elif len(email_text) > 10000:
            error = "Email content is too long. Maximum length is 10000 characters."
        else:
            score, reasons = check_email(email_text)

            reasons_text = "; ".join(reasons)
            try:
                save_scan(
                    "Email",
                    email_text,
                    score,
                    get_status(score),
                    reasons_text
                )
            except DatabaseUnavailable as exc:
                error = str(exc)
                database_error = True

    return render_template(
        'email.html',
        score=score,
        reasons=reasons,
        email_text=email_text,
        error=error,
        database_error=database_error
    )

@app.route('/history')
def history():
    try:
        scans = get_scan_history()
        error = None
    except DatabaseUnavailable as exc:
        scans = []
        error = str(exc)
    return render_template(
        'history.html',
        scans=scans,
        error=error,
        database_error=error is not None
    )

@app.route('/dashboard')
def dashboard():
    try:
        stats = get_dashboard_stats()
        error = None
    except DatabaseUnavailable as exc:
        stats = (0, 0, 0, 0, 0, 0)
        error = str(exc)
    return render_template(
        'dashboard.html',
        total_scans=stats[0],
        safe_scans=stats[1],
        suspicious_scans=stats[2],
        high_risk_scans=stats[3],
        website_scans=stats[4],
        email_scans=stats[5],
        error=error,
        database_error=error is not None
    )


@app.route('/database-settings', methods=['GET', 'POST'])
def database_settings():
    settings = get_database_settings()
    success = None
    error = None

    if request.method == 'POST':
        submitted = {
            "host": (request.form.get("host") or "").strip(),
            "port": (request.form.get("port") or "").strip(),
            "user": (request.form.get("user") or "").strip(),
            "password": request.form.get("password") or "",
            "database": (request.form.get("database") or "").strip(),
        }

        if not submitted["password"]:
            submitted["password"] = settings["password"]

        try:
            test_database_connection(submitted)
            configure_database(submitted)
            save_database_settings(submitted)
            settings = get_database_settings()
            success = "Database settings saved and connection verified."
        except ValueError as exc:
            error = str(exc)
        except DatabaseUnavailable as exc:
            error = str(exc)

    return render_template(
        'database_settings.html',
        settings=settings,
        success=success,
        error=error
    )

@app.route('/delete/<int:scan_id>')
def delete(scan_id):
    try:
        delete_scan(scan_id)
    except DatabaseUnavailable:
        return "Could not delete the scan because the database is unavailable.", 503
    return redirect('/history')

@app.route('/edit/<int:scan_id>', methods=['GET', 'POST'])
def edit(scan_id):
    try:
        scan = get_scan_by_id(scan_id)
    except DatabaseUnavailable:
        return "Could not load the scan because the database is unavailable.", 503

    if not scan:
        return "Scan not found", 404

    if request.method == 'POST':

        status = (request.form.get('status') or '').strip()
        reasons = (request.form.get('reasons') or '').strip()

        allowed_statuses = {"Safe", "Suspicious", "High Risk"}
        if status not in allowed_statuses:
            return "Invalid scan status", 400
        if len(reasons) > 2000:
            return "Reasons are too long", 400

        try:
            update_scan(
                scan_id,
                status,
                reasons
            )
        except DatabaseUnavailable:
            return "Could not update the scan because the database is unavailable.", 503

        return redirect('/history')

    return render_template(
        'edit_scan.html',
        scan=scan
    )

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)