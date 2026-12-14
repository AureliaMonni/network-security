import socket
import sys
import threading
import zlib

KEYSTREAM = bytes.fromhex("8433dc89c21679e9d9b532")
COMMAND_HANDLE = 0x0025

LAST_SEEN_COUNTER = 372
RESPONSE_TIMEOUT = 3.0

# stato condiviso e thread-safe
_state_lock = threading.Lock()
_counter = LAST_SEEN_COUNTER
_opcode = 0x01


def next_counter() -> int:
    global _counter
    with _state_lock:
        _counter += 1
        return _counter


def current_opcode() -> int:
    with _state_lock:
        return _opcode


def flip_opcode():
    global _opcode
    with _state_lock:
        _opcode = 0x02 if _opcode == 0x01 else 0x01
        print(f"    [!] nessuna risposta: provo con opcode {_opcode:#04x} alla prossima connessione")


def build_frame(opcode: int, counter: int, challenge: bytes) -> bytes:
    assert len(challenge) == 4
    plain7 = bytes([opcode]) + counter.to_bytes(2, "little") + challenge
    crc = zlib.crc32(plain7) & 0xFFFFFFFF
    plain11 = plain7 + crc.to_bytes(4, "little")
    return bytes(p ^ k for p, k in zip(plain11, KEYSTREAM))


def decode_frame(cipher: bytes) -> dict:
    plain = bytes(c ^ k for c, k in zip(cipher, KEYSTREAM))
    opcode, counter_b, challenge, crc_b = plain[0], plain[1:3], plain[3:7], plain[7:11]
    counter_val = int.from_bytes(counter_b, "little")
    crc_ok = (zlib.crc32(plain[:7]) & 0xFFFFFFFF) == int.from_bytes(crc_b, "little")
    return {"opcode": opcode, "counter": counter_val, "challenge": challenge.hex(), "crc_ok": crc_ok}


def parse_line(line: str):
    parts = line.strip().split()
    cmd = parts[0]
    handle = int(parts[1], 16)
    data = bytes.fromhex(parts[2]) if len(parts) > 2 else b""
    return cmd, handle, data


def handle_connection(conn: socket.socket, addr):
    print(f"[+] connessione da {addr}")
    conn.settimeout(RESPONSE_TIMEOUT)
    f = conn.makefile("rw", encoding="ascii", newline="\n")
    try:
        line = f.readline()
        if not line:
            print("    connessione chiusa subito (nessun dato)")
            return
        print("<-", line.strip())
        cmd, handle, challenge = parse_line(line)
        if cmd != "NOTIFY" or len(challenge) != 4:
            print("    riga inattesa, chiudo")
            return

        counter = next_counter()
        opcode = current_opcode()
        frame = build_frame(opcode, counter, challenge)
        out = f"WRITE 0x{COMMAND_HANDLE:04x} {frame.hex()}\n"
        print("->", out.strip(), f"(counter={counter}, opcode={opcode:#04x})")
        f.write(out)
        f.flush()

        try:
            resp = f.readline()
        except socket.timeout:
            resp = ""

        if resp:
            print("<-", resp.strip())
            try:
                rcmd, rhandle, rdata = parse_line(resp)
                info = decode_frame(rdata)
                tag = "SUCCESS" if info["opcode"] == 0 and info["crc_ok"] else "FAIL"
                print(f"    status decodificato: {info}  -> {tag}")
                if tag != "SUCCESS":
                    flip_opcode()
            except Exception as e:
                print("    (impossibile decodificare la risposta:", e, ")")
        else:
            print("    nessuna risposta, connessione chiusa")
            flip_opcode()
    finally:
        f.close()
        conn.close()


def run(bind_host: str = "0.0.0.0", port: int = 9101):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind_host, port))
    srv.listen(5)
    print(f"[*] in ascolto su {bind_host}:{port} (opcode iniziale={current_opcode():#04x}) ...")
    try:
        while True:
            conn, addr = srv.accept()
            t = threading.Thread(target=handle_connection, args=(conn, addr), daemon=True)
            t.start()
    except KeyboardInterrupt:
        pass
    finally:
        srv.close()


if __name__ == "__main__":
    bind_host = sys.argv[1] if len(sys.argv) > 1 else "0.0.0.0"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 9101
    run(bind_host, port)