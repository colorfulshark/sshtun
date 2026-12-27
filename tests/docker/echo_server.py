#!/usr/bin/env python3
"""Async high-throughput TCP echo server for SSHTun integration tests."""
import asyncio
import os
import signal
import sys

HOST = os.environ.get("ECHO_HOST", "0.0.0.0")
PORT = int(os.environ.get("ECHO_PORT", "9000"))


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionResetError, BrokenPipeError):
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def main() -> None:
    server = await asyncio.start_server(handle_client, HOST, PORT, backlog=128)
    addrs = ", ".join(str(sock.getsockname()) for sock in server.sockets)
    print(f"echo_server listening on {addrs}", flush=True)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    async with server:
        await stop.wait()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
