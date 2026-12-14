from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
import asyncio
import hashlib
import ssl
import threading

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated
HOST = "0.0.0.0"
PORT = 4433

BASE_DIR = Path(__file__).resolve().parent

SERVER_CERT = BASE_DIR / "server.crt"
SERVER_KEY = BASE_DIR / "server.key"

class HTTPSRequestHandler(BaseHTTPRequestHandler):

    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path == "/":

            body = b""

            self.send_response(200)
            self.send_header("Alt-Svc", 'h3=":4433"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()

            return

        if self.path == "/proto":

            body = b"HTTP/1.1"

            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()

            self.wfile.write(body)

            return

        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        if self.path != "/hash":

            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

            return

        content_length = int(
            self.headers.get("Content-Length", 0)
        )

        body = self.rfile.read(content_length)

        digest = hashlib.sha256(body).hexdigest().encode()

        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header(
            "Content-Length",
            str(len(digest))
        )
        self.end_headers()

        self.wfile.write(digest)


def start_https_server():

    server = HTTPServer(
        (HOST, PORT),
        HTTPSRequestHandler
    )

    context = ssl.SSLContext(
        ssl.PROTOCOL_TLS_SERVER
    )

    context.load_cert_chain(
        certfile=SERVER_CERT,
        keyfile=SERVER_KEY
    )

    server.socket = context.wrap_socket(
        server.socket,
        server_side=True
    )

    print("HTTPS HTTP/1.1 server listening on TCP 4433")

    server.serve_forever()


class HTTP3Protocol(QuicConnectionProtocol):

    def __init__(self, *args, **kwargs):

        super().__init__(*args, **kwargs)

        self.http = None

        self.requests = {}

    def quic_event_received(self, event):

        if isinstance(event, ProtocolNegotiated):

            if event.alpn_protocol in H3_ALPN:
                self.http = H3Connection(self._quic)

        if self.http is not None:

            for http_event in self.http.handle_event(event):
                self.handle_http_event(http_event)

    def handle_http_event(self, event):
        if isinstance(event, HeadersReceived):

            headers = dict(event.headers)

            method = headers.get(
                b":method",
                b""
            ).decode()

            path = headers.get(
                b":path",
                b""
            ).decode()

            self.requests[event.stream_id] = {
                "method": method,
                "path": path,
                "body": bytearray(),
            }

            if event.stream_ended:
                self.process_request(event.stream_id)

        elif isinstance(event, DataReceived):

            request = self.requests.get(
                event.stream_id
            )

            if request is None:
                return

            request["body"].extend(event.data)

            if event.stream_ended:
                self.process_request(event.stream_id)

    def process_request(self, stream_id):

        request = self.requests.pop(stream_id)

        method = request["method"]
        path = request["path"]
        body = bytes(request["body"])

        if method == "GET" and path == "/":

            self.send_response(
                stream_id,
                200,
                b""
            )

        elif method == "GET" and path == "/proto":

            self.send_response(
                stream_id,
                200,
                b"HTTP/3"
            )

        elif method == "POST" and path == "/hash":

            digest = hashlib.sha256(
                body
            ).hexdigest().encode()

            self.send_response(
                stream_id,
                200,
                digest
            )

        else:

            self.send_response(
                stream_id,
                404,
                b""
            )

    def send_response(
        self,
        stream_id,
        status,
        body
    ):

        headers = [
            (
                b":status",
                str(status).encode()
            ),
            (
                b"content-length",
                str(len(body)).encode()
            ),
        ]

        if body:
            headers.append(
                (
                    b"content-type",
                    b"text/plain"
                )
            )

        self.http.send_headers(
            stream_id=stream_id,
            headers=headers
        )

        self.http.send_data(
            stream_id=stream_id,
            data=body,
            end_stream=True
        )

        self.transmit()


async def start_http3_server():

    configuration = QuicConfiguration(
        is_client=False,
        alpn_protocols=H3_ALPN
    )

    configuration.load_cert_chain(
        SERVER_CERT,
        SERVER_KEY
    )

    await serve(
        HOST,
        PORT,
        configuration=configuration,
        create_protocol=HTTP3Protocol
    )

    print("HTTP/3 QUIC server listening on UDP 4433")

    await asyncio.Future()


if __name__ == "__main__":

    https_thread = threading.Thread(
        target=start_https_server,
        daemon=True
    )

    https_thread.start()

    asyncio.run(start_http3_server())