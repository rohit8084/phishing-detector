"""
serve_website.py — Launch the PhishGuard AI website locally.

Run: python serve_website.py
Then open: http://localhost:8080
"""

import http.server
import socketserver
import threading
import webbrowser
import time
import os
from pathlib import Path

PORT = 8080
WEBSITE_DIR = Path(__file__).parent / "website"


class SilentHTTPHandler(http.server.SimpleHTTPRequestHandler):
    """HTTP handler that serves files quietly (no request logs)."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(WEBSITE_DIR), **kwargs)

    def log_message(self, format, *args):
        pass  # suppress request logs


def open_browser():
    time.sleep(1.0)
    webbrowser.open(f"http://localhost:{PORT}")


if __name__ == "__main__":
    os.chdir(WEBSITE_DIR)

    with socketserver.TCPServer(("", PORT), SilentHTTPHandler) as httpd:
        print(f"""
╔══════════════════════════════════════════════════════╗
║  🛡️  PhishGuard AI Website                          ║
╠══════════════════════════════════════════════════════╣
║  Website :  http://localhost:{PORT}                    ║
║  Dashboard: http://localhost:8501  (Streamlit)       ║
║  API Docs:  http://localhost:8000/docs  (FastAPI)    ║
╠══════════════════════════════════════════════════════╣
║  Press Ctrl+C to stop                                ║
╚══════════════════════════════════════════════════════╝
        """)

        # Open browser automatically
        threading.Thread(target=open_browser, daemon=True).start()

        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n✅ Server stopped.")
