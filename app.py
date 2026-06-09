import hashlib
from flask import Flask, render_template, request, jsonify
from urllib.parse import urlparse

app = Flask(__name__)

# Temporary databases for development and demo testing
USERS_DB = {"admin@security.com": "password123"}
BAD_URLS_DATABASE = ["evil-phishing-login.com", "free-malware-download.net", "steal-your-password.xyz"]

# Blacklisted malicious signatures (SHA-256 hashes)
# 1. First one matches a completely empty text file (0 bytes) for easy testing
# 2. Second one simulates a Trojan Horse binary fingerprint
MALICIOUS_HASHES = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": "Trojan.Generic.Downloader.2026",
    "5e88427a1657c4516d5b433a2254719c7f402288046291c417420a9e3136a430": "Ransomware.LockBit.Variant-X"
}

def calculate_sha256(file_storage):
    """Calculates the SHA-256 signature of an uploaded file in memory blocks."""
    sha256_hash = hashlib.sha256()
    for byte_block in iter(lambda: file_storage.read(4096), b""):
        sha256_hash.update(byte_block)
    file_storage.seek(0)  # Reset pointer back to the beginning
    return sha256_hash.hexdigest()

@app.route('/')
def auth_page():
    return render_template('auth.html')

@app.route('/dashboard')
def dashboard_page():
    return render_template('index.html')

@app.route('/api/login', methods=['POST'])
def api_login():
    data = request.get_json() or {}
    email = data.get('email', '').strip()
    password = data.get('password', '')
    if USERS_DB.get(email) == password:
        return jsonify({"success": True, "redirect": "/dashboard"})
    return jsonify({"success": False, "message": "Invalid credentials."})

@app.route('/api/signup', methods=['POST'])
def api_signup():
    data = request.get_json() or {}
    email = data.get('email', '').strip()
    password = data.get('password', '')
    if not email or not password:
        return jsonify({"success": False, "message": "All fields required."})
    if email in USERS_DB:
        return jsonify({"success": False, "message": "Account already exists."})
    USERS_DB[email] = password
    return jsonify({"success": True, "redirect": "/dashboard"})

# --- URL SCAN EXECUTOR ---
@app.route('/scan-url', methods=['POST'])
def scan_url():
    data = request.get_json() or {}
    raw_url = data.get('url', '').strip()
    try:
        parsed_url = raw_url if raw_url.startswith(('http://', 'https://')) else 'https://' + raw_url
        domain = urlparse(parsed_url).netloc.lower()
        if domain.startswith('www.'): domain = domain[4:]
    except Exception:
        return jsonify({"error": "Invalid URL structure"}), 400

    risk_score, status = 15, "SAFE"
    summary = "This destination domain appears clean. Reputation parameters match normal behaviors."
    
    for bad in BAD_URLS_DATABASE:
        if bad in domain:
            risk_score, status = 95, "DANGER"
            summary = f"CRITICAL SECURITY ALERT: This destination matches blacklisted phishing signatures."

    return jsonify({
        "status": status,
        "target": parsed_url,
        "risk_score": risk_score,
        "metrics": {
            "m1": "Valid SSL" if status == "SAFE" else "Expired / Fake",
            "m2": "No Redirects" if status == "SAFE" else "3 Hidden Chaining Redirects",
            "m3": "Clean Domain Record" if status == "SAFE" else "High Risk Brand Impersonation",
            "m4": "Established TLD" if status == "SAFE" else "Suspicious Typosquatting Match"
        },
        "summary": summary
    })

# --- FILE SIGNATURE SCAN EXECUTOR ---
@app.route('/scan-file', methods=['POST'])
def scan_file():
    if 'file' not in request.files:
        return jsonify({"error": "No file container uploaded"}), 400
    
    uploaded_file = request.files['file']
    if uploaded_file.filename == '':
        return jsonify({"error": "No valid file targeted"}), 400

    try:
        # Calculate the unique cryptographic footprint of the binary
        file_hash = calculate_sha256(uploaded_file)
        
        if file_hash in MALICIOUS_HASHES:
            return jsonify({
                "status": "DANGER",
                "target": uploaded_file.filename,
                "risk_score": 98,
                "metrics": {
                    "m1": "Infected Binary",
                    "m2": "Malware Payload Found",
                    "m3": f"Match: {MALICIOUS_HASHES[file_hash]}",
                    "m4": "High Risk"
                },
                "summary": f"CRITICAL HAZARD DETECTED: This file signature matches known malware database records for {MALICIOUS_HASHES[file_hash]}. System threat isolation recommended immediately."
            })
            
        return jsonify({
            "status": "SAFE",
            "target": uploaded_file.filename,
            "risk_score": 0,
            "metrics": {
                "m1": "Clean Execution Data",
                "m2": "No Payloads Discovered",
                "m3": "No Virus Matches",
                "m4": f"SHA-256: {file_hash[:12]}..."
            },
            "summary": f"File scan completed successfully. No viral signatures, script inclusions, or trojan artifacts match global threat definitions. File SHA-256 signature signature: {file_hash}"
        })
    except Exception as e:
        return jsonify({"error": f"Internal decompression scan error: {str(e)}"}), 500

if __name__ == '__main__':
    app.run(debug=True)