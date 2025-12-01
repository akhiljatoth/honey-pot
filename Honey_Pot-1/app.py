from flask import Flask, render_template, request, jsonify, send_file, Response
from flask_socketio import SocketIO, emit
import datetime
import os
import json
import csv
import io
import requests
from user_agents import parse
from collections import defaultdict, Counter
import time
import re
from geopy.geocoders import Nominatim

app = Flask(__name__)
app.config['SECRET_KEY'] = 'honeypot-secret-key-2024'
socketio = SocketIO(app, cors_allowed_origins="*")

LOG_FILE = "logs/honeypot.log"
ATTACKS_FILE = "logs/attacks.json"
STATS_FILE = "logs/stats.json"

# Ensure logs folder exists
os.makedirs("logs", exist_ok=True)

# Rate limiting
attempts = defaultdict(list)
BLOCK_TIME = 300  # 5 minutes
MAX_ATTEMPTS = 5

# Geolocation cache
geo_cache = {}

def get_geolocation(ip):
    if ip in geo_cache:
        return geo_cache[ip]

    try:
        geolocator = Nominatim(user_agent="honeypot")
        location = geolocator.geocode(ip, timeout=5)
        if location:
            geo_data = {
                'country': location.address.split(',')[-1].strip() if location.address else 'Unknown',
                'city': location.address.split(',')[-2].strip() if len(location.address.split(',')) > 1 else 'Unknown',
                'lat': location.latitude,
                'lon': location.longitude
            }
        else:
            geo_data = {'country': 'Unknown', 'city': 'Unknown', 'lat': 0, 'lon': 0}
    except:
        geo_data = {'country': 'Unknown', 'city': 'Unknown', 'lat': 0, 'lon': 0}

    geo_cache[ip] = geo_data
    return geo_data

def analyze_password(password):
    analysis = {
        'length': len(password),
        'has_upper': bool(re.search(r'[A-Z]', password)),
        'has_lower': bool(re.search(r'[a-z]', password)),
        'has_digit': bool(re.search(r'\d', password)),
        'has_special': bool(re.search(r'[^A-Za-z0-9]', password)),
        'common_patterns': []
    }

    # Check for common patterns
    common_patterns = ['123456', 'password', 'admin', 'qwerty', 'letmein']
    for pattern in common_patterns:
        if pattern.lower() in password.lower():
            analysis['common_patterns'].append(pattern)

    # Calculate strength score
    score = 0
    if analysis['length'] >= 8: score += 1
    if analysis['has_upper']: score += 1
    if analysis['has_lower']: score += 1
    if analysis['has_digit']: score += 1
    if analysis['has_special']: score += 1
    if analysis['common_patterns']: score -= 1

    analysis['strength'] = 'Weak' if score <= 2 else 'Medium' if score <= 4 else 'Strong'
    return analysis

def detect_attack_pattern(username, password, user_agent):
    patterns = []

    # Dictionary attack detection
    if len(password) <= 6 and not any(char.isdigit() for char in password):
        patterns.append('Dictionary Attack')

    # Brute force detection
    if username in ['admin', 'administrator', 'root', 'user']:
        patterns.append('Common Username')

    # SQL injection detection
    sql_patterns = ["'", '"', 'or 1=1', 'union select', '--', '/*', '*/']
    if any(pattern in password.lower() for pattern in sql_patterns):
        patterns.append('SQL Injection Attempt')

    # XSS detection
    xss_patterns = ['<script>', 'javascript:', 'onload=', 'onerror=']
    if any(pattern in password.lower() for pattern in xss_patterns):
        patterns.append('XSS Attempt')

    # Bot detection
    bot_indicators = ['bot', 'crawler', 'spider', 'scanner']
    if any(indicator in user_agent.lower() for indicator in bot_indicators):
        patterns.append('Automated Bot')

    return patterns if patterns else ['Generic Attack']

def load_attacks():
    if os.path.exists(ATTACKS_FILE):
        with open(ATTACKS_FILE, 'r') as f:
            return json.load(f)
    return []

def save_attack(attack_data):
    attacks = load_attacks()
    attacks.append(attack_data)

    # Keep only last 1000 attacks
    if len(attacks) > 1000:
        attacks = attacks[-1000:]

    with open(ATTACKS_FILE, 'w') as f:
        json.dump(attacks, f, indent=2)

def update_stats():
    attacks = load_attacks()
    stats = {
        'total_attacks': len(attacks),
        'today_attacks': len([a for a in attacks if a['timestamp'].startswith(datetime.date.today().isoformat())]),
        'unique_ips': len(set(a['ip'] for a in attacks)),
        'top_countries': dict(Counter(a['geo']['country'] for a in attacks).most_common(5)),
        'attack_types': dict(Counter(sum([a['patterns'] for a in attacks], [])).most_common(5)),
        'last_attack': attacks[-1] if attacks else None
    }

    with open(STATS_FILE, 'w') as f:
        json.dump(stats, f, indent=2)

    return stats

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/dashboard")
def dashboard():
    stats = update_stats()
    return render_template("dashboard.html", stats=stats)

@app.route("/api/stats")
def api_stats():
    return jsonify(update_stats())

@app.route("/api/attacks")
def api_attacks():
    page = int(request.args.get('page', 1))
    per_page = int(request.args.get('per_page', 50))
    search = request.args.get('search', '')

    attacks = load_attacks()

    # Filter by search
    if search:
        attacks = [a for a in attacks if search.lower() in str(a).lower()]

    # Paginate
    start = (page - 1) * per_page
    end = start + per_page
    paginated_attacks = attacks[start:end]

    return jsonify({
        'attacks': paginated_attacks,
        'total': len(attacks),
        'page': page,
        'per_page': per_page,
        'pages': (len(attacks) + per_page - 1) // per_page
    })

@app.route("/export/<format>")
def export_logs(format):
    attacks = load_attacks()

    if format == 'csv':
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=['timestamp', 'ip', 'username', 'password', 'user_agent', 'country', 'patterns'])
        writer.writeheader()
        for attack in attacks:
            writer.writerow({
                'timestamp': attack['timestamp'],
                'ip': attack['ip'],
                'username': attack['username'],
                'password': attack['password'],
                'user_agent': attack['user_agent'],
                'country': attack['geo']['country'],
                'patterns': ', '.join(attack['patterns'])
            })
        output.seek(0)
        return Response(output.getvalue(), mimetype='text/csv', headers={'Content-Disposition': 'attachment; filename=honeypot_attacks.csv'})

    elif format == 'json':
        return jsonify(attacks), 200, {'Content-Disposition': 'attachment; filename=honeypot_attacks.json'}

@app.route("/analytics")
def analytics():
    attacks = load_attacks()
    if not attacks:
        return render_template("analytics.html", charts={}, stats={})

    # Create simple statistics
    stats = {
        'total_attacks': len(attacks),
        'unique_ips': len(set(a['ip'] for a in attacks)),
        'top_countries': dict(Counter(a['geo']['country'] for a in attacks).most_common(5)),
        'attack_types': dict(Counter(sum([a['patterns'] for a in attacks], [])).most_common(5)),
        'password_strengths': dict(Counter(a['password_analysis']['strength'] for a in attacks)),
        'browsers': dict(Counter(a['browser'] for a in attacks).most_common(5)),
        'os_types': dict(Counter(a['os'] for a in attacks).most_common(5))
    }

    # Simple chart data (JSON for JavaScript rendering)
    charts = {
        'attack_trends': json.dumps([{'date': str(a['timestamp'])[:10], 'count': 1} for a in attacks]),
        'country_data': json.dumps(stats['top_countries']),
        'pattern_data': json.dumps(stats['attack_types'])
    }

    return render_template("analytics.html", charts=charts, stats=stats)

@app.route("/fake-login", methods=["POST"])
def fake_login():
    username = request.form.get("username")
    password = request.form.get("password")
    ip = request.remote_addr
    user_agent_str = request.headers.get("User-Agent")

    # Rate limiting check
    current_time = time.time()
    attempts[ip] = [t for t in attempts[ip] if current_time - t < BLOCK_TIME]

    if len(attempts[ip]) >= MAX_ATTEMPTS:
        return render_template("blocked.html", block_time=BLOCK_TIME//60)

    attempts[ip].append(current_time)

    # Parse user agent
    user_agent = parse(user_agent_str)

    # Get geolocation
    geo = get_geolocation(ip)

    # Analyze password
    password_analysis = analyze_password(password)

    # Detect attack patterns
    patterns = detect_attack_pattern(username, password, user_agent_str)

    # Create attack record
    attack_data = {
        'timestamp': datetime.datetime.now().isoformat(),
        'ip': ip,
        'username': username,
        'password': password,
        'user_agent': user_agent_str,
        'browser': user_agent.browser.family,
        'os': user_agent.os.family,
        'device': user_agent.device.family,
        'geo': geo,
        'password_analysis': password_analysis,
        'patterns': patterns
    }

    # Save attack
    save_attack(attack_data)

    # Log to file (legacy)
    with open(LOG_FILE, "a") as log:
        log.write(f"[{attack_data['timestamp']}] IP: {ip}, Username: {username}, Password: {password}, Agent: {user_agent_str}\n")

    # Emit real-time notification
    socketio.emit('new_attack', attack_data, namespace='/')

    return render_template("denied.html")

@app.route("/logs")
def view_logs():
    attacks = load_attacks()
    return render_template("logs.html", attacks=attacks)

@app.route("/settings")
def settings():
    return render_template("settings.html")

@app.route("/system-status")
def system_status():
    return render_template("system_status.html")

@app.route("/network-map")
def network_map():
    return render_template("network_map.html")

@app.route("/api-docs")
def api_docs():
    return render_template("api_docs.html")

@app.route("/about")
def about():
    return render_template("about.html")

@socketio.on('connect', namespace='/')
def handle_connect():
    print('Client connected')

@app.route("/api/system-info")
def api_system_info():
    import platform
    import sys
    return jsonify({
        'python_version': f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        'os': platform.system() + " " + platform.release(),
        'platform': platform.platform()
    })

@app.route("/api/file-status")
def api_file_status():
    filepath = request.args.get('file', '')
    if not filepath:
        return jsonify({'exists': False, 'error': 'No file specified'})

    # Security check - only allow checking files in logs directory
    if not filepath.startswith('logs/'):
        return jsonify({'exists': False, 'error': 'Access denied'})

    exists = os.path.exists(filepath)
    size = os.path.getsize(filepath) if exists else 0

    return jsonify({
        'exists': exists,
        'size': size,
        'size_human': f"{size / 1024:.1f} KB" if size < 1024*1024 else f"{size / (1024*1024):.1f} MB"
    })

@app.route("/api/clear-cache", methods=["POST"])
def api_clear_cache():
    try:
        # Clear geolocation cache
        global geo_cache
        geo_cache.clear()

        # Clear any other cached data if needed
        return jsonify({"success": True, "message": "Cache cleared successfully"})
    except Exception as e:
        return jsonify({"success": False, "message": f"Error clearing cache: {str(e)}"}), 500

@app.route("/api/clear-logs", methods=["POST"])
def api_clear_logs():
    try:
        # Clear JSON attacks file
        with open(ATTACKS_FILE, 'w') as f:
            json.dump([], f)

        # Clear text log file
        with open(LOG_FILE, 'w') as f:
            f.write("")

        # Clear stats
        with open(STATS_FILE, 'w') as f:
            json.dump({}, f)

        return jsonify({"success": True, "message": "All logs cleared successfully"})
    except Exception as e:
        return jsonify({"success": False, "message": f"Error clearing logs: {str(e)}"}), 500

if __name__ == "__main__":
    socketio.run(app, debug=True, host='0.0.0.0', port=5000)
