#!/usr/bin/env python3
"""Client probe script executed inside the bastion container for R-L and -R tests."""
import argparse
import hashlib
import ipaddress
import json
import socket
import struct
import sys
import time


def make_payload(size: int) -> bytes:
    pattern = bytes((i * 31 + 17) & 0xFF for i in range(4096))
    reps, rem = divmod(size, len(pattern))
    return pattern * reps + pattern[:rem]


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(65536, n - len(buf)))
        if not chunk:
            raise EOFError(f"short read: expected {n} bytes, got {len(buf)}")
        buf.extend(chunk)
    return bytes(buf)


def run_echo_transfer(sock: socket.socket, size: int) -> dict:
    payload = make_payload(size)
    expected_sha = hashlib.sha256(payload).hexdigest()
    start = time.monotonic()

    # Send in background thread to avoid TCP window deadlock on large transfers.
    import threading

    send_err = []

    def sender():
        try:
            sock.sendall(payload)
        except Exception as exc:
            send_err.append(exc)

    t = threading.Thread(target=sender, daemon=True)
    t.start()
    received = recv_exact(sock, size)
    t.join(timeout=30)

    if send_err:
        raise send_err[0]
    elapsed_ms = (time.monotonic() - start) * 1000.0
    actual_sha = hashlib.sha256(received).hexdigest()
    if actual_sha != expected_sha:
        raise ValueError(f"SHA-256 mismatch: expected {expected_sha}, got {actual_sha}")

    return {
        "ok": True,
        "bytes": size,
        "elapsed_ms": round(elapsed_ms, 2),
        "sha256": actual_sha,
    }


def cmd_tcp_echo(args: argparse.Namespace) -> None:
    sock = socket.create_connection((args.host, args.port), timeout=15)
    sock.settimeout(30)
    try:
        res = run_echo_transfer(sock, args.size)
        print(json.dumps(res))
    finally:
        sock.close()


def cmd_socks5(args: argparse.Namespace) -> None:
    sock = socket.create_connection((args.proxy_host, args.proxy_port), timeout=15)
    sock.settimeout(30)
    try:
        use_auth = args.user is not None and args.password is not None
        if use_auth:
            sock.sendall(b"\x05\x01\x02")
            ver, method = recv_exact(sock, 2)
            if ver != 5 or method != 2:
                print(json.dumps({"ok": False, "reply_code": -1, "error": f"method rejected: {ver},{method}"}))
                return
            u_b = args.user.encode("utf-8")
            p_b = args.password.encode("utf-8")
            sock.sendall(bytes([1, len(u_b)]) + u_b + bytes([len(p_b)]) + p_b)
            aver, astatus = recv_exact(sock, 2)
            if aver != 1 or astatus != 0:
                print(json.dumps({"ok": False, "reply_code": -2, "error": f"auth failed: {aver},{astatus}"}))
                return
        else:
            sock.sendall(b"\x05\x01\x00")
            ver, method = recv_exact(sock, 2)
            if ver != 5 or method != 0:
                print(json.dumps({"ok": False, "reply_code": -1, "error": f"no-auth rejected: {ver},{method}"}))
                return

        # Build CONNECT request
        req = bytearray([5, 1, 0])
        try:
            ip = ipaddress.ip_address(args.dst_host)
            if isinstance(ip, ipaddress.IPv4Address):
                req.append(1)
                req.extend(ip.packed)
            else:
                req.append(4)
                req.extend(ip.packed)
        except ValueError:
            d_b = args.dst_host.encode("utf-8")
            req.append(3)
            req.append(len(d_b))
            req.extend(d_b)
        req.extend(struct.pack("!H", args.dst_port))
        sock.sendall(bytes(req))

        hdr = recv_exact(sock, 4)
        rep_code = hdr[1]
        atyp = hdr[3]
        if atyp == 1:
            recv_exact(sock, 6)
        elif atyp == 3:
            dlen = recv_exact(sock, 1)[0]
            recv_exact(sock, dlen + 2)
        elif atyp == 4:
            recv_exact(sock, 18)

        if rep_code != 0:
            print(json.dumps({"ok": False, "reply_code": rep_code, "error": f"socks5 reply {rep_code}"}))
            return

        res = run_echo_transfer(sock, args.size)
        res["reply_code"] = 0
        print(json.dumps(res))
    finally:
        sock.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_tcp = sub.add_parser("tcp-echo")
    p_tcp.add_argument("host")
    p_tcp.add_argument("port", type=int)
    p_tcp.add_argument("size", type=int)

    p_s5 = sub.add_parser("socks5-connect")
    p_s5.add_argument("proxy_host")
    p_s5.add_argument("proxy_port", type=int)
    p_s5.add_argument("dst_host")
    p_s5.add_argument("dst_port", type=int)
    p_s5.add_argument("size", type=int)
    p_s5.add_argument("--user", default=None)
    p_s5.add_argument("--password", default=None)

    args = parser.parse_args()
    try:
        if args.cmd == "tcp-echo":
            cmd_tcp_echo(args)
        elif args.cmd == "socks5-connect":
            cmd_socks5(args)
    except Exception as exc:
        print(json.dumps({"ok": False, "reply_code": -99, "error": str(exc)}))
        sys.exit(1)


if __name__ == "__main__":
    main()
