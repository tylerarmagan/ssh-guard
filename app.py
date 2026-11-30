from flask import Flask, jsonify, render_template
from datetime import datetime, timedelta
from contextlib import closing
from database import get_connection
from config import FAILURE_THRESHOLD, TIME_WINDOW, AUTO_BLOCK
from health import get_health

app = Flask(__name__)

@app.route("/")
def dashboard():
    return render_template("index.html")

@app.route("/api/stats")
def stats():
    with closing(get_connection()) as conn:
        counts = dict(conn.execute("SELECT event_type, COUNT(*) FROM events GROUP BY event_type").fetchall())
        blocked = conn.execute("SELECT COUNT(*) FROM blocked_ips WHERE active=1").fetchone()[0]
        latest = conn.execute("SELECT MAX(timestamp) FROM events").fetchone()[0]
    return jsonify({**get_health(), "failed_attempts": counts.get("FAILED",0),
        "successful_logins": counts.get("SUCCESS",0), "total_alerts": counts.get("ALERT",0),
        "blocked_ips": blocked, "threshold": FAILURE_THRESHOLD, "time_window": TIME_WINDOW,
        "auto_block": AUTO_BLOCK, "server_ip": "192.168.56.104", "last_event": latest,
        "last_updated": datetime.now().isoformat(timespec="seconds")})

def query(sql, params=()):
    with closing(get_connection()) as conn:
        return [dict(row) for row in conn.execute(sql, params)]

@app.route("/api/events")
def events():
    return jsonify(query("SELECT * FROM events ORDER BY id DESC LIMIT 50"))

@app.route("/api/blocked")
def blocked_ips():
    return jsonify(query("SELECT * FROM blocked_ips ORDER BY blocked_at DESC"))

@app.route("/api/alerts")
def alerts():
    return jsonify(query("SELECT * FROM events WHERE event_type='ALERT' ORDER BY id DESC LIMIT 50"))

@app.route("/api/top-ips")
def top_ips():
    return jsonify(query("SELECT source_ip, COUNT(*) AS attempts FROM events WHERE event_type='FAILED' GROUP BY source_ip ORDER BY attempts DESC LIMIT 5"))

@app.route("/api/automation")
def automation():
    return jsonify(query("SELECT * FROM events WHERE event_type IN ('BLOCK','UNBLOCK','ERROR') ORDER BY id DESC LIMIT 30"))

@app.route("/api/timeline")
def timeline():
    start = datetime.now().replace(second=0,microsecond=0) - timedelta(minutes=59)
    rows = query("""SELECT strftime('%Y-%m-%dT%H:%M',timestamp) AS minute, COUNT(*) AS attempts
        FROM events WHERE event_type='FAILED' AND timestamp>=? GROUP BY minute""",
        (start.isoformat(timespec="seconds"),))
    counts = {row["minute"]:row["attempts"] for row in rows}
    minutes = [start+timedelta(minutes=i) for i in range(60)]
    return jsonify([{"time":m.strftime("%H:%M"),"attempts":counts.get(m.strftime("%Y-%m-%dT%H:%M"),0)} for m in minutes])

if __name__ == "__main__":
    app.run(host="192.168.56.104",port=5000,debug=False)
