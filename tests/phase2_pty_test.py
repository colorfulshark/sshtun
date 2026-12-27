#!/usr/bin/env python3
"""
Phase 2 PTY Verification Harness:
1. Launches `sshtun daemon` in a temporary directory.
2. Uses a real Linux PTY to drive the interactive `inquire` wizards:
   - `sshtun host add`
   - `sshtun tunnel add` for ALL 4 modes: L-R, R-L, -D, -R
3. Verifies all 4 tunnels exist via `sshtun status --json`.
4. Launches `sshtun tui` in a real PTY, verifies raw mode is entered and dashboard renders,
   then terminates it via SIGTERM (abnormal exit) and verifies:
   - termios ICANON & ECHO flags are restored cleanly
   - leave-alternate-screen & show-cursor ANSI sequences were emitted
   - background daemon stays alive and unaffected!
"""
import fcntl
import json
import os
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time


def set_winsize(fd: int, rows: int, cols: int) -> None:
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def normalize_tui_text(text: str) -> str:
    """Replace ANSI cursor-move/SGR escapes with spaces and collapse whitespace.
    Ratatui's buffer diff skips unchanged space cells by emitting CSI H moves."""
    cleaned = ANSI_RE.sub(" ", text)
    return " ".join(cleaned.split())


def read_until_tui(master_fd: int, needle: str, timeout: float = 10.0) -> str:
    buf = bytearray()
    replied_dsr = False
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r, _, _ = select.select([master_fd], [], [], 0.1)
        if master_fd in r:
            try:
                chunk = os.read(master_fd, 4096)
                if not chunk:
                    break
                buf.extend(chunk)
                if not replied_dsr and b"\x1b[6n" in buf:
                    os.write(master_fd, b"\x1b[1;1R")
                    replied_dsr = True
                text = buf.decode("utf-8", errors="replace")
                if needle in normalize_tui_text(text):
                    return text
            except OSError:
                break
    norm = normalize_tui_text(buf.decode("utf-8", errors="replace"))
    raise TimeoutError(
        f"Timed out waiting for TUI text {needle!r}; normalized tail={norm[-400:]!r}"
    )


def read_until(master_fd: int, needle: str, timeout: float = 10.0) -> str:
    buf = bytearray()
    replied_dsr = False
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r, _, _ = select.select([master_fd], [], [], 0.1)
        if master_fd in r:
            try:
                chunk = os.read(master_fd, 4096)
                if not chunk:
                    break
                buf.extend(chunk)
                # Reply to DSR cursor position query (\x1b[6n) like a real terminal emulator
                if not replied_dsr and b"\x1b[6n" in buf:
                    os.write(master_fd, b"\x1b[1;1R")
                    replied_dsr = True
                text = buf.decode("utf-8", errors="replace")
                if needle in text:
                    return text
            except OSError:
                break
    raise TimeoutError(
        f"Timed out waiting for {needle!r}; captured len={len(buf)}, sample={repr(buf[:300])}"
    )


def drain_all(master_fd: int, proc: subprocess.Popen, timeout: float = 10.0) -> str:
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r, _, _ = select.select([master_fd], [], [], 0.1)
        if master_fd in r:
            try:
                chunk = os.read(master_fd, 4096)
                if not chunk:
                    break
                buf.extend(chunk)
            except OSError:
                break
        elif proc.poll() is not None:
            break
    proc.wait(timeout=5)
    return buf.decode("utf-8", errors="replace")


def run_wizard(bin_path: str, sock: str, args: list[str], steps: list[tuple[str, bytes]]) -> str:
    master_fd, slave_fd = pty.openpty()
    set_winsize(slave_fd, 35, 120)
    env = os.environ.copy()
    env["TERM"] = "xterm-256color"
    env["SSHTUN_SOCKET"] = sock

    proc = subprocess.Popen(
        [bin_path, *args],
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        env=env,
        close_fds=True,
    )
    os.close(slave_fd)
    captured = ""
    try:
        for expect, send_bytes in steps:
            captured += read_until(master_fd, expect, timeout=10.0)
            time.sleep(0.05)
            os.write(master_fd, send_bytes)
        captured += drain_all(master_fd, proc, timeout=10.0)
        if proc.returncode != 0:
            raise AssertionError(
                f"Wizard {args} exited with {proc.returncode}; output:\n{captured[-1200:]}"
            )
        return captured
    finally:
        if proc.poll() is None:
            proc.kill()
        os.close(master_fd)


def test_tui_sigterm_terminal_recovery(bin_path: str, sock: str) -> None:
    master_fd, slave_fd = pty.openpty()
    set_winsize(slave_fd, 32, 120)
    # Record baseline termios flags (ICANON & ECHO should be set by default on a fresh PTY)
    before_lflag = termios.tcgetattr(slave_fd)[3]
    assert before_lflag & termios.ICANON, "fresh PTY missing ICANON"
    assert before_lflag & termios.ECHO, "fresh PTY missing ECHO"

    env = os.environ.copy()
    env["TERM"] = "xterm-256color"
    env["SSHTUN_SOCKET"] = sock

    def setup_ctty():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    proc = subprocess.Popen(
        [bin_path, "tui"],
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        env=env,
        preexec_fn=setup_ctty,
        close_fds=True,
    )

    try:
        # Wait until dashboard renders the wizard-created tunnels
        output = read_until(master_fd, "wiz-rsocks", timeout=10.0)

        # Verify TUI actually entered raw mode (ICANON cleared)
        during_lflag = termios.tcgetattr(slave_fd)[3]
        assert not (during_lflag & termios.ICANON), "TUI did not enter raw mode"

        # Press 'a' -> verify AddChoice modal opens with Host & Tunnel choices
        os.write(master_fd, b"a")
        add_choice_out = read_until_tui(master_fd, "What would you like to add?", timeout=5.0)
        output += add_choice_out
        norm_choice = normalize_tui_text(add_choice_out)
        assert "Add SSH Host" in norm_choice and "Add Tunnel" in norm_choice, (
            f"AddChoice options missing: {norm_choice[-300:]}"
        )

        # Press 'h' -> open Add SSH Host modal, fill ID + Hostname, save via Ctrl+S
        os.write(master_fd, b"h")
        output += read_until_tui(master_fd, "Hostname / IP", timeout=5.0)
        time.sleep(0.05)
        os.write(master_fd, b"tui-host")
        os.write(master_fd, b"\t")  # move to Hostname
        os.write(master_fd, b"198.51.100.22")
        os.write(master_fd, b"\x13")  # Ctrl+S to save
        output += read_until_tui(master_fd, "Saved host 'tui-host'", timeout=5.0)

        # Press 'a' then 't' -> verify Tunnel modal also opens cleanly, then Esc to close
        os.write(master_fd, b"a")
        output += read_until_tui(master_fd, "Add Tunnel", timeout=5.0)
        os.write(master_fd, b"t")
        output += read_until_tui(master_fd, "Tunnel ID", timeout=5.0)
        os.write(master_fd, b"\x1b")  # Esc
        time.sleep(0.1)

        # Send SIGTERM to simulate abnormal termination
        proc.send_signal(signal.SIGTERM)
        output += drain_all(master_fd, proc, timeout=10.0)

        # Verify terminal raw mode WAS RESTORED on slave PTY!
        after_lflag = termios.tcgetattr(slave_fd)[3]
        assert after_lflag & termios.ICANON, "ICANON not restored after TUI SIGTERM!"
        assert after_lflag & termios.ECHO, "ECHO not restored after TUI SIGTERM!"
        assert "\x1b[?1049l" in output, "LeaveAlternateScreen sequence missing!"
        assert "\x1b[?25h" in output, "ShowCursor sequence missing!"
        print("[PTY] TUI AddChoice ('a' -> Host/Tunnel) + HostForm save + SIGTERM recovery PASSED")
    finally:
        if proc.poll() is None:
            proc.kill()
        os.close(slave_fd)
        os.close(master_fd)


def main() -> None:
    bin_path = sys.argv[1] if len(sys.argv) > 1 else "./target/debug/sshtun"
    assert os.path.isfile(bin_path), f"binary not found: {bin_path}"

    with tempfile.TemporaryDirectory(prefix="sshtun-pty-") as tmpdir:
        sock = os.path.join(tmpdir, "sshtun.sock")
        cfg = os.path.join(tmpdir, "config.toml")
        audit = os.path.join(tmpdir, "audit.jsonl")

        daemon = subprocess.Popen(
            [bin_path, "daemon", "--socket", sock, "--config", cfg, "--audit-log", audit],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            # Wait for IPC socket
            for _ in range(50):
                if os.path.exists(sock):
                    break
                time.sleep(0.1)
            assert os.path.exists(sock), "daemon socket did not appear"

            # 1. Interactive Host Wizard
            run_wizard(
                bin_path,
                sock,
                ["host", "add"],
                [
                    ("Host ID", b"wiz-host\r"),
                    ("Hostname", b"203.0.113.10\r"),
                    ("SSH Port", b"\r"),
                    ("SSH Username", b"ops\r"),
                    ("Authentication method", b"\r"),  # Private Key
                    ("Private key path", b"\r"),
                    ("passphrase", b"n\r"),
                    ("ProxyJump", b"\r"),  # (none)
                    ("Host key verification", b"\r"),  # accept-new
                    ("Test SSH connectivity", b"n\r"),
                ],
            )
            print("[PTY] Host wizard PASSED")

            # 2. Interactive Tunnel Wizard: L-R
            run_wizard(
                bin_path,
                sock,
                ["tunnel", "add"],
                [
                    ("Tunnel ID", b"wiz-lr\r"),
                    ("SSH Host", b"\r"),
                    ("Tunnel mode", b"\r"),  # L-R (index 0)
                    ("Local bind", b"\r"),
                    ("Local listen port", b"19501\r"),
                    ("Remote target host", b"10.0.1.20\r"),
                    ("Remote target port", b"5432\r"),
                    ("Auto-start", b"n\r"),
                    ("Save this tunnel", b"y\r"),
                    ("Start this tunnel", b"n\r"),
                ],
            )
            print("[PTY] Tunnel wizard (L-R) PASSED")

            # 3. Interactive Tunnel Wizard: R-L
            run_wizard(
                bin_path,
                sock,
                ["tunnel", "add"],
                [
                    ("Tunnel ID", b"wiz-rl\r"),
                    ("SSH Host", b"\r"),
                    ("Tunnel mode", b"\x1b[B\r"),  # Down x1 -> R-L
                    ("Remote bind", b"\r"),
                    ("Remote listen port", b"19502\r"),
                    ("Local target host", b"\r"),
                    ("Local target port", b"8080\r"),
                    ("Auto-start", b"n\r"),
                    ("Save this tunnel", b"y\r"),
                    ("Start this tunnel", b"n\r"),
                ],
            )
            print("[PTY] Tunnel wizard (R-L) PASSED")

            # 4. Interactive Tunnel Wizard: -D
            run_wizard(
                bin_path,
                sock,
                ["tunnel", "add"],
                [
                    ("Tunnel ID", b"wiz-d\r"),
                    ("SSH Host", b"\r"),
                    ("Tunnel mode", b"\x1b[B\x1b[B\r"),  # Down x2 -> -D
                    ("Local SOCKS5 bind", b"\r"),
                    ("Local SOCKS5 port", b"19503\r"),
                    ("SOCKS5 username/password", b"n\r"),
                    ("Auto-start", b"n\r"),
                    ("Save this tunnel", b"y\r"),
                    ("Start this tunnel", b"n\r"),
                ],
            )
            print("[PTY] Tunnel wizard (-D) PASSED")

            # 5. Interactive Tunnel Wizard: -R (with CIDR ACL)
            run_wizard(
                bin_path,
                sock,
                ["tunnel", "add"],
                [
                    ("Tunnel ID", b"wiz-rsocks\r"),
                    ("SSH Host", b"\r"),
                    ("Tunnel mode", b"\x1b[B\x1b[B\x1b[B\r"),  # Down x3 -> -R
                    ("Remote SOCKS5 bind", b"\r"),
                    ("Remote SOCKS5 port", b"19504\r"),
                    ("SOCKS5 username/password", b"n\r"),
                    ("CIDR allowlist", b"\r"),  # default 192.168.50.0/24
                    ("Auto-start", b"n\r"),
                    ("Save this tunnel", b"y\r"),
                    ("Start this tunnel", b"n\r"),
                ],
            )
            print("[PTY] Tunnel wizard (-R) PASSED")

            # 6. Verify all 4 tunnels via `sshtun status --json`
            st = subprocess.check_output(
                [bin_path, "--socket", sock, "status", "--json"],
                stdin=subprocess.DEVNULL,
            )
            tunnels = json.loads(st)
            by_id = {t["config"]["id"]: t["config"]["mode"] for t in tunnels}
            assert by_id == {
                "wiz-lr": "l-r",
                "wiz-rl": "r-l",
                "wiz-d": "d",
                "wiz-rsocks": "r-socks",
            }, f"unexpected tunnels: {by_id}"
            print("[PTY] Verified all 4 wizard-created tunnel modes via `sshtun status --json`")

            # 7. Verify TUI AddChoice ('a' -> Host/Tunnel), HostForm save & abnormal SIGTERM terminal recovery
            test_tui_sigterm_terminal_recovery(bin_path, sock)

            # 7b. Verify host added inside TUI was persisted in daemon
            hl = subprocess.check_output(
                [bin_path, "--socket", sock, "--json", "host", "list"],
                stdin=subprocess.DEVNULL,
            )
            host_ids = {h["id"] for h in json.loads(hl)}
            assert {"wiz-host", "tui-host"}.issubset(host_ids), f"missing tui-host: {host_ids}"
            print("[PTY] Verified TUI-created host 'tui-host' persisted via `sshtun host list --json`")

            # 8. Confirm daemon remained alive after TUI exited
            ping = subprocess.check_output(
                [bin_path, "--socket", sock, "--json", "ping"],
                stdin=subprocess.DEVNULL,
            )
            assert json.loads(ping)["ping"]["ok"] is True
            print("[PTY] Verified background daemon stayed alive after TUI exit")
        finally:
            daemon.terminate()
            daemon.wait(timeout=5)


if __name__ == "__main__":
    main()
