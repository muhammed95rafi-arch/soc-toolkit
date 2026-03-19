"""
SOC Toolkit Web Dashboard - Flask Backend
"""

from flask import Flask, render_template, request, jsonify
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def create_app():
    app = Flask(__name__, 
                template_folder="templates",
                static_folder="static")

    @app.route("/")
    def index():
        return render_template("dashboard.html")

    @app.route("/api/status", methods=["GET"])
    def api_status():
        from core.threat_intel import ThreatIntel
        ti = ThreatIntel()
        return jsonify(ti.get_api_status())

    @app.route("/api/analyze/pcap", methods=["POST"])
    def analyze_pcap():
        from core.pcap_analyzer import PcapAnalyzer
        import tempfile, os

        # Handle file upload
        if "file" in request.files:
            f = request.files["file"]
            if not (f.filename.endswith(".pcap") or f.filename.endswith(".pcapng")):
                return jsonify({"error": "Only .pcap and .pcapng files supported"}), 400
            suffix = ".pcapng" if f.filename.endswith(".pcapng") else ".pcap"
            tmp = tempfile.NamedTemporaryFile(suffix=suffix, delete=False)
            f.save(tmp.name)
            tmp.close()
            try:
                pa = PcapAnalyzer()
                result = pa.get_summary(tmp.name)
            finally:
                os.unlink(tmp.name)
        else:
            # Demo mode
            pa = PcapAnalyzer()
            result = pa.get_summary()
        return jsonify(result)

    @app.route("/api/analyze/logs", methods=["POST"])
    def analyze_logs():
        from core.log_analyzer import LogAnalyzer
        data = request.json or {}
        log_content = data.get("content", "")
        log_type = data.get("type", "apache")

        analyzer = LogAnalyzer()
        
        if not log_content:
            from core.log_analyzer import DEMO_LOGS
            log_content = DEMO_LOGS.get(log_type, DEMO_LOGS["apache"])

        analyzer._analyze(log_content, log_type)
        return jsonify(analyzer.get_summary())

    @app.route("/api/analyze/threat", methods=["POST"])
    def analyze_threat():
        from core.threat_intel import ThreatIntel
        data = request.json or {}
        ti = ThreatIntel()
        results = {}

        if data.get("ip"):
            r = ti.check_ip(data["ip"])
            results["ip"] = r

        if data.get("url"):
            r = ti.check_url(data["url"])
            results["url"] = r

        if data.get("hash"):
            r = ti.check_hash(data["hash"])
            results["hash"] = r

        if not results:
            # Demo
            results["ip"] = ti.check_ip("45.33.32.156")
            results["url"] = ti.check_url("http://malware-download.xyz/payload.exe")

        return jsonify(results)

    @app.route("/api/analyze/email", methods=["POST"])
    def analyze_email():
        from core.email_analyzer import EmailAnalyzer
        data = request.json or {}
        ea = EmailAnalyzer()
        headers = data.get("headers", "")
        body = data.get("body", "")
        summary = ea.get_summary(headers or None, body or None)
        return jsonify(summary)

    @app.route("/api/incident/playbooks", methods=["GET"])
    def get_playbooks():
        from core.incident_response import IncidentResponse
        ir = IncidentResponse()
        playbooks = ir.get_playbooks()
        result = {}
        for key, pb in playbooks.items():
            result[key] = {
                "name": pb["name"],
                "severity": pb["severity"],
                "phase_count": len(pb["phases"]),
                "ioc_count": len(pb["ioc_checklist"])
            }
        return jsonify(result)

    @app.route("/api/incident/playbook/<incident_type>", methods=["GET"])
    def get_playbook(incident_type):
        from core.incident_response import IncidentResponse
        ir = IncidentResponse()
        pb = ir.get_playbook(incident_type)
        if not pb:
            return jsonify({"error": "Playbook not found"}), 404
        return jsonify(pb)

    @app.route("/api/keys/status", methods=["GET"])
    def keys_status():
        """Check which API keys are configured."""
        from core.config import get_vt_key, get_abuseipdb_key
        return jsonify({
            "virustotal": bool(get_vt_key()),
            "abuseipdb": bool(get_abuseipdb_key()),
        })

    @app.route("/api/keys/save", methods=["POST"])
    def keys_save():
        """Save API keys to .env file in project root."""
        data = request.json or {}
        vt_key = data.get("vt_key", "").strip()
        abuse_key = data.get("abuse_key", "").strip()

        env_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env"
        )

        # Read existing .env lines (keep any other keys)
        existing = {}
        if os.path.exists(env_path):
            with open(env_path) as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        k, _, v = line.partition("=")
                        existing[k.strip()] = v.strip()

        if vt_key:
            existing["VT_API_KEY"] = vt_key
        if abuse_key:
            existing["ABUSEIPDB_KEY"] = abuse_key

        with open(env_path, "w") as f:
            f.write("# SOC Toolkit — API Keys\n")
            f.write("# Add your free API keys below.\n")
            f.write("# VirusTotal  : https://www.virustotal.com\n")
            f.write("# AbuseIPDB   : https://www.abuseipdb.com/register\n\n")
            for k, v in existing.items():
                f.write(f"{k}={v}\n")

        # Reload into environment
        import importlib, core.config as cfg
        importlib.reload(cfg)

        return jsonify({"saved": True,
                        "virustotal": bool(existing.get("VT_API_KEY")),
                        "abuseipdb": bool(existing.get("ABUSEIPDB_KEY"))})

    @app.route("/api/stats", methods=["GET"])
    def get_stats():
        """Dashboard stats overview."""
        from core.config import get_vt_key, get_abuseipdb_key
        return jsonify({
            "modules": 5,
            "playbooks": 4,
            "threat_feeds": 2,
            "log_patterns": 6,
            "version": "1.0.0",
            "api_vt": bool(get_vt_key()),
            "api_abuse": bool(get_abuseipdb_key()),
        })

    return app


if __name__ == "__main__":
    app = create_app()
    app.run(debug=True, port=5000)
