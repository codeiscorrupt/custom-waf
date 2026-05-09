from http.server import HTTPServer, BaseHTTPRequestHandler
import requests
import urllib.parse
from rules import inspect
from logger import log_blocked


BACKEND = "http://localhost:8081"

HOP_BY_HOP = [
    "transfer-encoding",
    "connection",
    "keep-alive",
    "content-encoding",
    "content-length"
]

session = requests.Session()

WHITELIST_PATHS = ["/login.php", "/dvwa/css/", "/dvwa/images/", "/favicon.ico"]

def check_request(path, headers, body=None):
    
    # Whitelist safe paths
    for safe in WHITELIST_PATHS:
        if path.startswith(safe):
            return None, None
    
    # Inspect URI
    decoded_path = urllib.parse.unquote_plus(path)
    rule = inspect(decoded_path)
    if rule:
        return rule, decoded_path

    # Inspect headers
    for key, value in headers.items():
        rule = inspect(value)
        if rule:
            return rule, value

    # Inspect body
    if body:
        decoded_body = urllib.parse.unquote_plus(body.decode("utf-8", errors="ignore"))
        rule = inspect(decoded_body)
        if rule:
            return rule, decoded_body

    return None, None

class WAFHandler(BaseHTTPRequestHandler):
    def block_request(self, rule, payload):
        attacker_ip = self.client_address[0]
        log_blocked(attacker_ip, rule, payload)
        
        block_page = b"""
        <html>
        <head><title>403 Forbidden</title></head>
        <body style="font-family:Arial; text-align:center; margin-top:100px; background-color: #BBE0EF; display: flex; justify-content: center;">
            <div style="height: 25vh; width: 60vw; padding: 20px; border-radius:30px; background-color: #061E29;">
                <h1 style="color:red;">Access Denied</h1>
                <p style="color:white;">Your request has been blocked by the WAF.</p>
                <p style="color:white;"><b>Reason:</b> Malicious payload detected.</p>
            </div>
        </body>
        </html>
        """
        self.send_response(403)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(block_page)))
        self.end_headers()
        self.wfile.write(block_page)

    def forward_request(self, method):
        url = BACKEND + self.path

        headers = {}
        for key, value in self.headers.items():
            if key.lower() != "host":
                headers[key] = value

        body = None
        if method == "POST":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length)

        # ---- WAF INSPECTION ----
        rule, payload = check_request(self.path, self.headers, body)
        if rule:
            self.block_request(rule, payload)
            return
        # ------------------------

        response = session.request(method, url, headers=headers, data=body, allow_redirects=False)
        content = response.content

        self.send_response(response.status_code)
        for key, value in response.headers.items():
            if key.lower() not in HOP_BY_HOP:
                self.send_header(key, value)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):
        print(f"[+] GET: {self.path}")
        self.forward_request("GET")

    def do_POST(self):
        print(f"[+] POST: {self.path}")
        self.forward_request("POST")

    def log_message(self, format, *args):
        pass

if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", 8090), WAFHandler)
    print("[*] Custom WAF listening on port 8090...")
    server.serve_forever()