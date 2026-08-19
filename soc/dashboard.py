import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse


def _json_bytes(payload):
    return json.dumps(payload, indent=2).encode("utf-8")


class DashboardHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlparse(self.path).path
        routes = {
            "/api/alerts": lambda: _json_bytes([a.to_dict() for a in self.server.soc.correlation.alerts]),
            "/api/cases": lambda: _json_bytes(self.server.soc.cases.list_cases()),
            "/api/events": lambda: _json_bytes([e.to_dict() for e in self.server.soc.pipeline.events]),
            "/api/audit": lambda: _json_bytes(self.server.soc.audit.entries[-200:]),
        }
        if path == "/" or path == "/index.html":
            self._send_html(self._render_index())
        elif path in routes:
            self._send_json(routes[path]())
        else:
            self.send_error(404)

    def _send_json(self, payload):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _send_html(self, payload):
        data = payload.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _render_index(self):
        cases = self.server.soc.cases.list_cases()
        alerts = [a.to_dict() for a in self.server.soc.correlation.alerts]
        rows = "".join(
            f"<tr><td>{c['id']}</td><td>{c['rule']}</td><td>{c['artifact']}</td>"
            f"<td>{c['severity']}</td><td>{c['status']}</td><td>{c['owner'] or '-'}</td></tr>"
            for c in cases
        )
        alert_rows = "".join(
            f"<tr><td>{a['rule']}</td><td>{a['artifact']}</td><td>{a['severity']}</td>"
            f"<td>{a['event_count']}</td></tr>"
            for a in alerts
        )
        return f"""
<html><head><title>Autonomous SOC Dashboard</title>
<style>body{{font-family:system-ui}}table{{border-collapse:collapse}}td,th{{border:1px solid #ccc;padding:6px 10px}}</style>
</head><body>
<h1>Autonomous SOC Dashboard</h1>
<h2>Incidents ({len(cases)})</h2>
<table><tr><th>ID</th><th>Rule</th><th>Artifact</th><th>Severity</th><th>Status</th><th>Owner</th></tr>{rows}</table>
<h2>Alerts ({len(alerts)})</h2>
<table><tr><th>Rule</th><th>Artifact</th><th>Severity</th><th>Events</th></tr>{alert_rows}</table>
</body></html>"""

    def log_message(self, format, *args):
        pass


class SOCDashboard:
    def __init__(self, soc, host="127.0.0.1", port=0):
        self.soc = soc
        self._httpd = ThreadingHTTPServer((host, port), DashboardHandler)
        self._httpd.soc = soc
        self._thread = None

    @property
    def host(self):
        return self._httpd.server_address[0]

    @property
    def port(self):
        return self._httpd.server_address[1]

    def start(self):
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._httpd.shutdown()
        self._httpd.server_close()

    def url(self):
        return f"http://{self.host}:{self.port}"


def main():
    import argparse

    from .soc import SOC

    parser = argparse.ArgumentParser(description="Autonomous SOC dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--db", default="soc.db")
    args = parser.parse_args()

    soc = SOC(case_store=args.db)
    dashboard = SOCDashboard(soc, host=args.host, port=args.port)
    print(f"SOC dashboard running at {dashboard.url()}")
    try:
        dashboard.start()
        threading.Event().wait()
    except KeyboardInterrupt:
        dashboard.stop()
        soc.close()


if __name__ == "__main__":
    main()
