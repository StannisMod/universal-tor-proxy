"""Management of the main (long-lived) tor process."""
import asyncio
import logging
import os

from tester import TOR_BIN, OBFS4_BIN, WEBTUNNEL_BIN, socks5_connect, PROBE_HOST, PROBE_PORT

log = logging.getLogger("torctl")


class MainTor:
    def __init__(self, data_dir: str, run_dir: str, socks_port: int, control_port: int):
        self.data_dir = data_dir
        self.run_dir = run_dir
        self.socks_port = socks_port
        self.control_port = control_port
        self.torrc = os.path.join(run_dir, "torrc")
        self.cookie_path = os.path.join(run_dir, "control_auth_cookie")
        self.proc = None
        self.active_lines = []  # bridge lines currently in torrc

    def write_torrc(self, bridge_lines):
        self.active_lines = list(bridge_lines)
        types = {l.split()[0] if l.split()[0] in ("obfs4", "webtunnel") else "vanilla"
                 for l in bridge_lines}
        lines = [
            f"DataDirectory {self.data_dir}",
            f"SocksPort 0.0.0.0:{self.socks_port}",
            f"ControlPort 127.0.0.1:{self.control_port}",
            "CookieAuthentication 1",
            f"CookieAuthFile {self.cookie_path}",
            "UseBridges 1",
            "SafeLogging 1",
            "Log notice stderr",
            # keep resource usage low
            "MaxMemInQueues 64 MB",
            "DisableDebuggerAttachment 0",
        ]
        if "obfs4" in types:
            lines.append(f"ClientTransportPlugin obfs4 exec {OBFS4_BIN}")
        if "webtunnel" in types:
            lines.append(f"ClientTransportPlugin webtunnel exec {WEBTUNNEL_BIN}")
        for l in bridge_lines:
            lines.append(f"Bridge {l}")
        tmp = self.torrc + ".tmp"
        with open(tmp, "w") as f:
            f.write("\n".join(lines) + "\n")
        os.replace(tmp, self.torrc)

    async def start(self):
        if self.proc and self.proc.returncode is None:
            return
        log.info("starting main tor")
        self.proc = await asyncio.create_subprocess_exec(
            TOR_BIN, "-f", self.torrc,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )

    async def stop(self):
        if self.proc and self.proc.returncode is None:
            self.proc.terminate()
            try:
                await asyncio.wait_for(self.proc.wait(), 10)
            except asyncio.TimeoutError:
                self.proc.kill()
                await self.proc.wait()
        self.proc = None

    async def running(self) -> bool:
        return self.proc is not None and self.proc.returncode is None

    async def _cmd(self, c: str) -> str:
        with open(self.cookie_path, "rb") as f:
            cookie = f.read().hex()
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", self.control_port), 5
        )
        try:
            async def cmd(x: str) -> str:
                writer.write(x.encode() + b"\r\n")
                await writer.drain()
                lines = []
                while True:
                    line = await asyncio.wait_for(reader.readline(), 5)
                    if not line:
                        break
                    lines.append(line)
                    if not line.startswith((b"250-", b"650")):
                        break
                return b"".join(lines).decode(errors="replace")

            await cmd(f"AUTHENTICATE {cookie}")
            return await cmd(c)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def reload(self):
        """Re-read torrc (applies new Bridge lines) without dropping the process."""
        await self._cmd("SIGNAL RELOAD")

    async def bootstrap_phase(self) -> str:
        try:
            return await self._cmd("GETINFO status/bootstrap-phase")
        except OSError:
            return ""

    async def bootstrapped(self) -> bool:
        return "PROGRESS=100" in await self.bootstrap_phase()

    async def session_alive(self, timeout: float = 25.0) -> bool:
        """End-to-end: SOCKS CONNECT through the main tor to the probe host."""
        if not await self.running():
            return False
        return await socks5_connect(self.socks_port, PROBE_HOST, PROBE_PORT, timeout)
