import os
import json

from flask import Flask, render_template, request, send_from_directory
from werkzeug.utils import secure_filename

from analyzer import analyze_pcap

from detector import detect_all

app = Flask(__name__)

UPLOAD_FOLDER = "uploads"

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

ALLOWED_EXTENSIONS = {"pcap", "pcapng"}



def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )

def build_report(filename, result, alerts):
    return {
        "filename": filename,
        "summary": {
            "total_packets": result["total_packets"],
            "protocol_count": dict(result["protocol_count"]),
            "ip_count": dict(result["ip_count"]),
            "port_count": dict(result["port_count"])
        },
        "alerts": alerts
    }


@app.route("/", methods=["GET", "POST"])
def index():

    if request.method == "POST":

        file = request.files.get("pcap_file")

        if not file or file.filename == "":
            return render_template(
                "index.html",
                error="请选择一个 PCAP 文件"
            )

        if not allowed_file(file.filename):
            return render_template(
                "index.html",
                error="仅支持 .pcap 和 .pcapng 文件"
            )

        filename = secure_filename(file.filename)

        file_path = os.path.join(
            app.config["UPLOAD_FOLDER"],
            filename
        )

        try:
            file.save(file_path)

            result = analyze_pcap(file_path)

        except Exception as e:

            if os.path.exists(file_path):
                os.remove(file_path)

            return render_template(
                "index.html",
                error=f"PCAP 文件处理失败：{e}"
            )

        alerts = detect_all(result)


        high_count = sum(
            1 for alert in alerts
            if alert["level"] == "HIGH"
        )

        medium_count = sum(
            1 for alert in alerts
            if alert["level"] == "MEDIUM"
        )

        report = build_report(
            filename,
            result,
            alerts
        )
        report_filename = f"{filename}.json"

        report_path = os.path.join(
            app.config["UPLOAD_FOLDER"],
            report_filename
        )

        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(
                report,
                f,
                ensure_ascii=False,
                indent=4
            )

        return render_template(
            "result.html",
            filename=filename,
            result=result,
            alerts=alerts,
            high_count=high_count,
            medium_count=medium_count,
            report_filename=report_filename
        )

    return render_template("index.html")

@app.errorhandler(413)
def file_too_large(error):
    return render_template(
        "index.html",
        error="文件过大，请上传 20MB 以内的 PCAP 文件"
    ), 413

@app.route("/download/<filename>")
def download_report(filename):
    return send_from_directory(
        app.config["UPLOAD_FOLDER"],
        filename,
        as_attachment=True
    )

if __name__ == "__main__":
    app.run(debug=True)