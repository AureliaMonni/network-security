from http.server import BaseHTTPRequestHandler, HTTPServer


class OnionRequestHandler(BaseHTTPRequestHandler):
    """Handle HTTP requests for the onion service."""
    last_token: bytes = b""

    def do_GET(self) -> None:
        """Return the home page or the most recently received token."""
        if self.path == "/":
            body = b"Onion service is running\n"
        elif self.path == "/claim":
            body = OnionRequestHandler.last_token
        else:
            self.send_error(404)
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        """Store the token received in the request body."""
        if self.path != "/claim":
            self.send_error(404)
            return

        length_header = self.headers.get("Content-Length")
        if length_header is None:
            self.send_error(411, "Content-Length required")
            return

        if not length_header.isascii() or not length_header.isdecimal():
            self.send_error(400, "Invalid Content-Length")
            return

        length = int(length_header)
        token = self.rfile.read(length)
        if len(token) != length:
            self.send_error(400, "Incomplete request body")
            return

        OnionRequestHandler.last_token = token
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

if __name__ == "__main__":
    with HTTPServer(("0.0.0.0", 8090), OnionRequestHandler) as server:
        print("Server in ascolto sulla porta 8090")
        server.serve_forever()