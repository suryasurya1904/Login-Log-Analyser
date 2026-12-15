"""
app.py - Flask web application for the Login Log Analyser.

Routes:
- GET  /              Upload form + threshold settings + Demo button
- POST /analyze       Processes an uploaded .log/.txt file in memory
- POST /demo          Loads the bundled sample.log in memory
- POST /download-csv  Exports the current alerts table as a CSV download
"""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from flask import Flask, Response, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge

from analyzer import analyze_log_text

BASE_DIR = Path(__file__).resolve().parent
SAMPLE_LOG_PATH = BASE_DIR / "sample.log"
ALLOWED_EXTENSIONS = {".log", ".txt"}
MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES


def _is_allowed_filename(filename: str) -> bool:
    """Return True if the filename has an allowed .log or .txt extension."""
    return Path(filename).suffix.lower() in ALLOWED_EXTENSIONS


def _parse_positive_int(raw_value: str | None, default: int, minimum: int = 1, maximum: int = 10000) -> tuple[int, str | None]:
    """Parse a positive integer form field, returning (value, error_message)."""
    if raw_value is None or raw_value.strip() == "":
        return default, None
    try:
        parsed = int(raw_value)
    except ValueError:
        return default, f"Threshold values must be whole numbers (got '{raw_value}')."
    if parsed < minimum or parsed > maximum:
        return default, f"Threshold values must be between {minimum} and {maximum}."
    return parsed, None


@app.errorhandler(RequestEntityTooLarge)
def handle_file_too_large(_error: RequestEntityTooLarge):
    """Show a friendly error when an uploaded file exceeds 10 MB."""
    return (
        render_template(
            "index.html",
            error="The uploaded file exceeds the 10 MB size limit. Please upload a smaller log file.",
            threshold_n=5,
            window_minutes=5,
        ),
        413,
    )


@app.get("/")
def index():
    """Render the upload and configuration page."""
    return render_template("index.html", error=None, threshold_n=5, window_minutes=5)


@app.post("/analyze")
def analyze_upload():
    """Validate and analyze an uploaded log file in memory (never saved to disk)."""
    threshold_n, err_n = _parse_positive_int(request.form.get("threshold_n"), default=5)
    window_minutes, err_m = _parse_positive_int(request.form.get("window_minutes"), default=5)
    if err_n or err_m:
        return (
            render_template(
                "index.html",
                error=err_n or err_m,
                threshold_n=threshold_n,
                window_minutes=window_minutes,
            ),
            400,
        )

    uploaded_file = request.files.get("log_file")
    if uploaded_file is None or not uploaded_file.filename:
        return (
            render_template(
                "index.html",
                error="Please select a .log or .txt file to analyze.",
                threshold_n=threshold_n,
                window_minutes=window_minutes,
            ),
            400,
        )

    if not _is_allowed_filename(uploaded_file.filename):
        return (
            render_template(
                "index.html",
                error="Unsupported file type. Only .log and .txt files are allowed.",
                threshold_n=threshold_n,
                window_minutes=window_minutes,
            ),
            400,
        )

    raw_bytes = uploaded_file.read()
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        return (
            render_template(
                "index.html",
                error="The uploaded file exceeds the 10 MB size limit.",
                threshold_n=threshold_n,
                window_minutes=window_minutes,
            ),
            413,
        )

    if not raw_bytes.strip():
        return (
            render_template(
                "index.html",
                error="The uploaded file is empty.",
                threshold_n=threshold_n,
                window_minutes=window_minutes,
            ),
            400,
        )

    log_text = raw_bytes.decode("utf-8", errors="replace")
    results = analyze_log_text(
        log_text,
        threshold_n=threshold_n,
        window_minutes=window_minutes,
    )
    return render_template(
        "results.html",
        results=results,
        source_name=uploaded_file.filename,
        alerts_json=json.dumps(results["alerts"]),
    )


@app.post("/demo")
def analyze_demo():
    """Analyze the bundled sample.log file with the user's chosen thresholds."""
    threshold_n, err_n = _parse_positive_int(request.form.get("threshold_n"), default=5)
    window_minutes, err_m = _parse_positive_int(request.form.get("window_minutes"), default=5)
    if err_n or err_m:
        return (
            render_template(
                "index.html",
                error=err_n or err_m,
                threshold_n=threshold_n,
                window_minutes=window_minutes,
            ),
            400,
        )

    if not SAMPLE_LOG_PATH.exists():
        return (
            render_template(
                "index.html",
                error="Demo sample.log file could not be found.",
                threshold_n=threshold_n,
                window_minutes=window_minutes,
            ),
            404,
        )

    log_text = SAMPLE_LOG_PATH.read_text(encoding="utf-8")
    results = analyze_log_text(
        log_text,
        threshold_n=threshold_n,
        window_minutes=window_minutes,
    )
    return render_template(
        "results.html",
        results=results,
        source_name="sample.log (Demo)",
        alerts_json=json.dumps(results["alerts"]),
    )


@app.post("/download-csv")
def download_csv():
    """Generate a CSV file in memory from the posted alerts JSON."""
    raw_alerts = request.form.get("alerts_json", "[]")
    try:
        alerts = json.loads(raw_alerts)
        if not isinstance(alerts, list):
            alerts = []
    except json.JSONDecodeError:
        alerts = []

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["IP", "Type", "Count", "Usernames", "Time Range"])
    for alert in alerts:
        writer.writerow(
            [
                alert.get("ip", ""),
                alert.get("type", ""),
                alert.get("count", ""),
                alert.get("usernames", ""),
                alert.get("time_range", ""),
            ]
        )

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=login_alerts.csv"},
    )


if __name__ == "__main__":
    app.run(debug=True)
