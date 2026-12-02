"""Bridge testing: TCP prefilter + full bootstrap test on a throwaway tor instance."""
import asyncio
import logging
import os
import shutil
import socket
import tempfile

from bridges import split_host_port

log = logging.getLogger("tester")

TOR_BIN = os.environ.get("TOR_BIN", "tor")
OBFS4_BIN = os.environ.get("OBFS4_BIN", "/usr/bin/obfs4proxy")
WEBTUNNEL_BIN = os.environ.get("WEBTUNNEL_BIN", "/usr/bin/webtunnel-client")

# Probe target for end-to-end checks (host, port)
PROBE_HOST = os.environ.get("PROBE_HOST", "check.torproject.org")
PROBE_PORT = int(os.environ.get("PROBE_PORT", "443"))


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def tcp_check(addr: str, timeout: float = 5.0) -> bool:
    """Cheap reachability prefilter."""
    try:
        host, port = split_host_port(addr)
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout
        )
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
        return True
    except (OSError, asyncio.TimeoutError, ValueError):
        return False


async def socks5_connect(socks_port: int, host: str, port: int, timeout: float = 20.0) -> bool:
    """SOCKS5 CONNECT through a tor socks port; True if remote connect succeeded."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", socks_port), timeout
        )

        async def _do():
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            resp = await reader.readexactly(2)
            if resp != b"\x05\x00":
                return False
            hb = host.encode("idna") if isinstance(host, str) else host
            req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + port.to_bytes(2, "big")
            writer.write(req)
            await writer.drain()
            head = await reader.readexactly(4)
            if head[1] != 0:
                return False
            atyp = head[3]
            skip = {1: 4, 3: None, 4: 16}[atyp]
            if skip is None:
                ln = (await reader.readexactly(1))[0]
                await reader.readexactly(ln)
            else:
                await reader.readexactly(skip)
            await reader.readexactly(2)
            return True

        ok = await asyncio.wait_for(_do(), timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
        return ok
    except (OSError, asyncio.TimeoutError, ValueError, IndexError):
        return False


def _write_test_torrc(path: str, data_dir: str, socks_port: int, control_port: int,
                      bridge_line: str, cookie_path: str):
    btype = bridge_line.split()[0]
    lines = [
        f"DataDirectory {data_dir}",
        f"SocksPort 127.0.0.1:{socks_port}",
        f"ControlPort 127.0.0.1:{control_port}",
        f"CookieAuthentication 1",
        f"CookieAuthFile {cookie_path}",
        "UseBridges 1",
        "SafeLogging 1",
        "Log notice stderr",
    ]
    if btype == "obfs4":
        lines.append(f"ClientTransportPlugin obfs4 exec {OBFS4_BIN}")
    elif btype == "webtunnel":
        lines.append(f"ClientTransportPlugin webtunnel exec {WEBTUNNEL_BIN}")
    lines.append(f"Bridge {bridge_line}")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


async def bootstrap_test(bridge_line: str, timeout: float = 60.0) -> bool:
    """Run a throwaway tor with a single bridge; True if bootstrap reaches 100
    and a probe connection through its SOCKS succeeds."""
    tmpdir = tempfile.mkdtemp(prefix="tortest-")
    proc = None
    try:
        data_dir = os.path.join(tmpdir, "data")
        os.makedirs(data_dir, mode=0o700)
        socks_port, control_port = _free_port(), _free_port()
        cookie_path = os.path.join(tmpdir, "control_auth_cookie")
        torrc = os.path.join(tmpdir, "torrc")
        _write_test_torrc(torrc, data_dir, socks_port, control_port, bridge_line, cookie_path)

        proc = await asyncio.create_subprocess_exec(
            TOR_BIN, "-f", torrc,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )

        async def _wait_bootstrap():
            # Poll bootstrap via cookie-authed control protocol (minimal, no stem in hot path)
            deadline = asyncio.get_event_loop().time() + timeout
            while asyncio.get_event_loop().time() < deadline:
                if proc.returncode is not None:
                    return False
                try:
                    ok = await _control_bootstrap_done(control_port, cookie_path)
                    if ok:
                        return True
                except OSError:
                    pass
                await asyncio.sleep(1.5)
            return False

        if not await _wait_bootstrap():
            return False
        return await socks5_connect(socks_port, PROBE_HOST, PROBE_PORT, timeout=20)
    except (OSError, asyncio.TimeoutError):
        return False
    finally:
        if proc and proc.returncode is None:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), 5)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
        shutil.rmtree(tmpdir, ignore_errors=True)


async def _control_bootstrap_done(control_port: int, cookie_path: str) -> bool:
    """Minimal control-protocol check: GETINFO status/bootstrap-phase."""
    with open(cookie_path, "rb") as f:
        cookie = f.read().hex()
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection("127.0.0.1", control_port), 5
    )
    try:
        async def cmd(c: str) -> str:
            writer.write(c.encode() + b"\r\n")
            await writer.drain()
            lines = []
            while True:
                line = await asyncio.wait_for(reader.readline(), 5)
                if not line:
                    break
                lines.append(line)
                # final line of a reply: "250 OK" / "250 <keyword>=..." / error code
                if not line.startswith((b"250-", b"650")):
                    break
            return b"".join(lines).decode(errors="replace")

        await cmd(f"AUTHENTICATE {cookie}")
        resp = await cmd("GETINFO status/bootstrap-phase")
        return "PROGRESS=100" in resp
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
