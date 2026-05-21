#!/usr/bin/env python3
"""
modbus_tcp_proxy.py

Modbus TCP single-flight proxy for zickige Geräte (GoodWe):
- Lokaler TCP-Server (z. B. 127.0.0.1:1502)
- Upstream wählbar:
  - Modbus TCP zum Gerät
  - Modbus RTU über serielle Schnittstelle zum Gerät
- Requests werden strikt serialisiert (request → response → next)
- Optional:
  - MinGapMs: Mindestabstand zwischen upstream Requests
  - CacheMs: Read-Cache für FC03/FC04 (Bursts abfedern)
  - MaxPending: Backpressure (Queue-Limit) -> Modbus Exception "Slave Device Busy" (0x06)

Konfiguration über config.ini im Script-Verzeichnis
Logging-Stil wie eure dbus-Scripte (current.log im Script-Verzeichnis)

RTU benötigt:
    pip3 install pyserial
"""

import asyncio
import configparser
import logging
import os
import struct
import sys
import time
from dataclasses import dataclass
from logging.handlers import RotatingFileHandler
from typing import Dict, Optional, Protocol, Tuple

MBAP_LEN = 7  # Transaction(2) + Protocol(2) + Length(2) + UnitId(1)
PID_MODBUS_TCP = 0

log = None


# -------------------------------------------------
# Config
# -------------------------------------------------
def read_config() -> configparser.ConfigParser:
    cfg = configparser.ConfigParser(inline_comment_prefixes=(";", "#"))
    script_dir = os.path.dirname(os.path.realpath(__file__))
    cfg.read(os.path.join(script_dir, "config.ini"))
    return cfg


# -------------------------------------------------
# Logging (wie dbus-Scripte)
# -------------------------------------------------
def setup_logging(cfg: configparser.ConfigParser) -> logging.Logger:
    logger = logging.getLogger("ModbusTcpProxy")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False

    if logger.handlers:
        return logger

    loglevel = cfg.get("DEFAULT", "LogLevel", fallback="INFO").upper()
    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")

    # STDERR
    sh = logging.StreamHandler(sys.stderr)
    sh.setLevel(getattr(logging, loglevel, logging.INFO))
    sh.setFormatter(formatter)
    logger.addHandler(sh)

    # File logging (script dir)
    script_dir = os.path.dirname(os.path.realpath(__file__))
    logfile = os.path.join(script_dir, "current.log")

    MAX_BYTES = 1 * 1024 * 1024  # 1 MB
    BACKUP_COUNT = 5

    try:
        fh = RotatingFileHandler(logfile, maxBytes=MAX_BYTES, backupCount=BACKUP_COUNT)
        fh.setLevel(getattr(logging, loglevel, logging.INFO))
        fh.setFormatter(formatter)
        logger.addHandler(fh)
        logger.info("File logging enabled: %s (max=%d bytes, backups=%d)", logfile, MAX_BYTES, BACKUP_COUNT)
    except Exception as e:
        logger.warning("File logging disabled: %s", e)

    logger.info("Logging initialized (level=%s)", loglevel)
    return logger


# -------------------------------------------------
# Helpers
# -------------------------------------------------
class BusyError(Exception):
    pass


class ModbusProtocolError(Exception):
    pass


def _now_ms() -> int:
    return int(time.time() * 1000)


def _is_read_fc(fc: int) -> bool:
    return fc in (3, 4)  # FC03 holding, FC04 input


def _build_exception_response(req_mbap: bytes, fc: int, exc_code: int) -> bytes:
    """
    Build Modbus TCP exception response for given request MBAP.
    Response:
      MBAP: tid(same), pid=0, len=3 (unit + 2 bytes exception)
      PDU: (fc|0x80), exc_code
    """
    tid = req_mbap[0:2]
    uid = req_mbap[6:7]
    pid = struct.pack(">H", 0)
    length = struct.pack(">H", 3)  # unit(1) + 2 bytes
    mbap = tid + pid + length + uid
    pdu = bytes([fc | 0x80, exc_code])
    return mbap + pdu


def _parse_tcp_adu(adu: bytes) -> Tuple[int, int, int, int, bytes, bytes]:
    """
    Return tid, pid, length, uid, mbap, pdu.
    """
    if len(adu) < MBAP_LEN + 1:
        raise ModbusProtocolError(f"ADU too short: {len(adu)} bytes")

    mbap = adu[:MBAP_LEN]
    tid, pid, length = struct.unpack(">HHH", mbap[:6])
    uid = mbap[6]

    if pid != PID_MODBUS_TCP:
        raise ModbusProtocolError(f"Invalid protocol id: {pid}")

    remaining = length - 1
    if remaining < 1:
        raise ModbusProtocolError(f"Invalid MBAP length: {length}")

    expected_len = MBAP_LEN + remaining
    if len(adu) != expected_len:
        raise ModbusProtocolError(f"ADU length mismatch: got={len(adu)} expected={expected_len}")

    pdu = adu[MBAP_LEN:]
    return tid, pid, length, uid, mbap, pdu


def _build_tcp_adu(tid: int, uid: int, pdu: bytes) -> bytes:
    length = 1 + len(pdu)  # unit id + pdu
    return struct.pack(">HHHB", tid, PID_MODBUS_TCP, length, uid) + pdu


# -------------------------------------------------
# Modbus RTU helpers
# -------------------------------------------------
def modbus_crc16(data: bytes) -> int:
    """
    Modbus RTU CRC16.
    Return integer CRC value. Wire order is low byte first.
    """
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 0x0001:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return crc & 0xFFFF


def append_crc(frame_without_crc: bytes) -> bytes:
    crc = modbus_crc16(frame_without_crc)
    return frame_without_crc + struct.pack("<H", crc)


def check_crc(frame: bytes) -> bool:
    if len(frame) < 4:
        return False
    data = frame[:-2]
    got = struct.unpack("<H", frame[-2:])[0]
    return modbus_crc16(data) == got


def expected_rtu_response_len(req_pdu: bytes, resp_header: bytes) -> Optional[int]:
    """
    Determine full RTU response length including uid and crc, once at least 2-3 bytes are available.

    RTU response forms handled:
    - Exception: uid + (fc|0x80) + exc + crc = 5
    - FC03/FC04: uid + fc + byte_count + data + crc = 5 + byte_count
    - FC01/FC02: same byte_count form
    - FC05/FC06/FC15/FC16: echo uid + fc + address(2) + value/count(2) + crc = 8

    For unknown functions we return None; caller will read until timeout/idle limit.
    """
    if len(resp_header) < 2:
        return None

    fc = resp_header[1]

    if fc & 0x80:
        return 5

    if fc in (1, 2, 3, 4):
        if len(resp_header) < 3:
            return None
        byte_count = resp_header[2]
        return 1 + 1 + 1 + byte_count + 2

    if fc in (5, 6, 15, 16):
        return 8

    # Some less common fixed-length responses.
    if fc in (7,):
        return 5  # uid + fc + status + crc

    return None


@dataclass
class CacheEntry:
    created_ms: int
    resp_tail: bytes  # response bytes from index 2 onward (pid+len+uid+pdu)


class AbstractUpstream(Protocol):
    max_pending: int

    async def request(self, adu: bytes) -> bytes:
        ...

    async def pending(self) -> int:
        ...

    async def close(self) -> None:
        ...


# -------------------------------------------------
# Shared pending / queue behavior
# -------------------------------------------------
class PendingMixin:
    def _init_pending(self, max_pending: int):
        self.max_pending = int(max_pending)
        self._pending_lock = asyncio.Lock()
        self._pending = 0

    async def _inc_pending_or_busy(self):
        async with self._pending_lock:
            self._pending += 1
            if self.max_pending > 0 and self._pending > self.max_pending:
                self._pending -= 1
                raise BusyError(f"Queue full (pending>{self.max_pending})")

    async def _dec_pending(self):
        async with self._pending_lock:
            if self._pending > 0:
                self._pending -= 1

    async def pending(self) -> int:
        async with self._pending_lock:
            return self._pending


# -------------------------------------------------
# Upstream TCP
# -------------------------------------------------
class UpstreamTcp(PendingMixin):
    def __init__(
        self,
        host: str,
        port: int,
        connect_timeout: float,
        io_timeout: float,
        reconnect_delay: float,
        min_gap_ms: int,
        max_pending: int,
    ):
        self.host = host
        self.port = port
        self.connect_timeout = connect_timeout
        self.io_timeout = io_timeout
        self.reconnect_delay = reconnect_delay
        self.min_gap_ms = max(0, int(min_gap_ms))

        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None

        # Ensures exactly one request in-flight to the inverter
        self._lock = asyncio.Lock()

        # throttle reconnects
        self._last_connect_attempt = 0.0

        # rate limiting
        self._last_upstream_send_ms = 0

        self._init_pending(max_pending)

    async def _connect(self) -> None:
        now = time.time()
        if now - self._last_connect_attempt < self.reconnect_delay:
            await asyncio.sleep(self.reconnect_delay - (now - self._last_connect_attempt))
        self._last_connect_attempt = time.time()

        log.info("Connecting upstream TCP %s:%s ...", self.host, self.port)
        try:
            self._reader, self._writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=self.connect_timeout,
            )
            log.info("Upstream TCP connected.")
        except Exception as e:
            self._reader, self._writer = None, None
            log.warning("Upstream TCP connect failed: %s", e)
            raise

    def is_connected(self) -> bool:
        return self._writer is not None and not self._writer.is_closing()

    async def ensure_connected(self) -> None:
        if self.is_connected():
            return
        await self._connect()

    async def close(self) -> None:
        if self._writer is not None:
            try:
                self._writer.close()
                await self._writer.wait_closed()
            except Exception:
                pass
        self._reader, self._writer = None, None

    async def _apply_min_gap(self):
        if self.min_gap_ms <= 0:
            return
        now = _now_ms()
        due = self._last_upstream_send_ms + self.min_gap_ms
        if now < due:
            sleep_ms = due - now
            log.debug("MinGapMs active: sleeping %dms before upstream TCP send", sleep_ms)
            await asyncio.sleep(sleep_ms / 1000.0)
        self._last_upstream_send_ms = _now_ms()

    async def request(self, adu: bytes) -> bytes:
        """
        Send one Modbus TCP ADU upstream and return response ADU.
        Queue depth is tracked; request is serialized by lock.
        """
        await self._inc_pending_or_busy()
        queued_at = time.time()

        try:
            async with self._lock:
                waited = time.time() - queued_at
                if waited > 0.2:
                    log.info("Queue wait %.3fs (pending=%d), forwarding to upstream TCP", waited, await self.pending())

                await self.ensure_connected()
                assert self._reader is not None
                assert self._writer is not None

                try:
                    await self._apply_min_gap()

                    self._writer.write(adu)
                    await asyncio.wait_for(self._writer.drain(), timeout=self.io_timeout)

                    mbap = await asyncio.wait_for(self._reader.readexactly(MBAP_LEN), timeout=self.io_timeout)
                    resp_tid, resp_pid, length = struct.unpack(">HHH", mbap[:6])
                    remaining = length - 1
                    if resp_pid != PID_MODBUS_TCP:
                        raise IOError(f"Invalid response protocol id: {resp_pid}")
                    if remaining < 1:
                        raise IOError(f"Invalid response MBAP length: {length}")

                    pdu = await asyncio.wait_for(self._reader.readexactly(remaining), timeout=self.io_timeout)

                    # Because we are single-flight, this should normally match.
                    # If it does not, treat it as protocol trouble and reconnect.
                    req_tid = struct.unpack(">H", adu[:2])[0]
                    if resp_tid != req_tid:
                        raise IOError(f"TransactionId mismatch: req={req_tid} resp={resp_tid}")

                    return mbap + pdu

                except Exception as e:
                    log.warning("Upstream TCP IO failed, closing upstream: %s", e)
                    await self.close()
                    raise
        finally:
            await self._dec_pending()


# -------------------------------------------------
# Upstream RTU
# -------------------------------------------------
class UpstreamRtu(PendingMixin):
    def __init__(
        self,
        serial_port: str,
        baudrate: int,
        parity: str,
        stopbits: float,
        bytesize: int,
        io_timeout: float,
        reconnect_delay: float,
        min_gap_ms: int,
        max_pending: int,
    ):
        self.serial_port = serial_port
        self.baudrate = int(baudrate)
        self.parity = parity.upper()
        self.stopbits = stopbits
        self.bytesize = int(bytesize)
        self.io_timeout = float(io_timeout)
        self.reconnect_delay = float(reconnect_delay)
        self.min_gap_ms = max(0, int(min_gap_ms))

        self._serial = None
        self._lock = asyncio.Lock()
        self._last_connect_attempt = 0.0
        self._last_upstream_send_ms = 0

        self._init_pending(max_pending)

    def is_connected(self) -> bool:
        return self._serial is not None and getattr(self._serial, "is_open", False)

    def _open_serial_sync(self):
        try:
            import serial
        except ImportError as e:
            raise RuntimeError("pyserial fehlt. Bitte installieren: pip3 install pyserial") from e

        ser = serial.Serial(
            port=self.serial_port,
            baudrate=self.baudrate,
            bytesize=self.bytesize,
            parity=self.parity,
            stopbits=self.stopbits,
            timeout=self.io_timeout,
            write_timeout=self.io_timeout,
        )
        ser.reset_input_buffer()
        ser.reset_output_buffer()
        return ser

    async def _connect(self) -> None:
        now = time.time()
        if now - self._last_connect_attempt < self.reconnect_delay:
            await asyncio.sleep(self.reconnect_delay - (now - self._last_connect_attempt))
        self._last_connect_attempt = time.time()

        log.info(
            "Opening upstream RTU %s baud=%s parity=%s stopbits=%s bytesize=%s ...",
            self.serial_port,
            self.baudrate,
            self.parity,
            self.stopbits,
            self.bytesize,
        )
        try:
            self._serial = await asyncio.to_thread(self._open_serial_sync)
            log.info("Upstream RTU opened.")
        except Exception as e:
            self._serial = None
            log.warning("Upstream RTU open failed: %s", e)
            raise

    async def ensure_connected(self) -> None:
        if self.is_connected():
            return
        await self._connect()

    def _close_sync(self):
        if self._serial is not None:
            try:
                self._serial.close()
            except Exception:
                pass
        self._serial = None

    async def close(self) -> None:
        await asyncio.to_thread(self._close_sync)

    async def _apply_min_gap(self):
        if self.min_gap_ms <= 0:
            return
        now = _now_ms()
        due = self._last_upstream_send_ms + self.min_gap_ms
        if now < due:
            sleep_ms = due - now
            log.debug("MinGapMs active: sleeping %dms before upstream RTU send", sleep_ms)
            await asyncio.sleep(sleep_ms / 1000.0)
        self._last_upstream_send_ms = _now_ms()

    def _rtu_exchange_sync(self, frame: bytes, req_pdu: bytes) -> bytes:
        if self._serial is None:
            raise IOError("RTU serial is not open")

        ser = self._serial
        ser.reset_input_buffer()
        ser.write(frame)
        ser.flush()

        # Read first 2 bytes: uid + fc
        resp = ser.read(2)
        if len(resp) < 2:
            raise TimeoutError("RTU response timeout while reading header")

        # Read until expected length is known and reached.
        deadline = time.monotonic() + self.io_timeout
        while True:
            expected = expected_rtu_response_len(req_pdu, resp)
            if expected is not None and len(resp) >= expected:
                resp = resp[:expected]
                break

            if time.monotonic() >= deadline:
                raise TimeoutError(f"RTU response timeout: got {len(resp)} bytes")

            # Read at least one more byte. pyserial timeout also protects this.
            chunk = ser.read(1)
            if not chunk:
                # If the function is unknown and bytes stopped arriving, accept only if CRC is valid.
                if expected is None and len(resp) >= 5 and check_crc(resp):
                    break
                raise TimeoutError(f"RTU response timeout/incomplete frame: got {len(resp)} bytes")
            resp += chunk

        if not check_crc(resp):
            raise IOError(f"RTU CRC mismatch: {resp.hex()}")

        return resp

    async def request(self, adu: bytes) -> bytes:
        """
        Accept a Modbus TCP ADU, convert to RTU, exchange over serial,
        then convert RTU response back to Modbus TCP ADU with original TransactionId.
        """
        await self._inc_pending_or_busy()
        queued_at = time.time()

        try:
            async with self._lock:
                waited = time.time() - queued_at
                if waited > 0.2:
                    log.info("Queue wait %.3fs (pending=%d), forwarding to upstream RTU", waited, await self.pending())

                tid, _pid, _length, uid, _mbap, req_pdu = _parse_tcp_adu(adu)
                req_frame = append_crc(bytes([uid]) + req_pdu)

                await self.ensure_connected()

                try:
                    await self._apply_min_gap()
                    resp_frame = await asyncio.to_thread(self._rtu_exchange_sync, req_frame, req_pdu)

                    resp_uid = resp_frame[0]
                    resp_pdu = resp_frame[1:-2]

                    if resp_uid != uid:
                        raise IOError(f"RTU UnitId mismatch: req={uid} resp={resp_uid}")

                    # Also sanity-check function code relation.
                    req_fc = req_pdu[0]
                    resp_fc = resp_pdu[0]
                    if resp_fc != req_fc and resp_fc != (req_fc | 0x80):
                        raise IOError(f"RTU FunctionCode mismatch: req={req_fc} resp={resp_fc}")

                    return _build_tcp_adu(tid, resp_uid, resp_pdu)

                except Exception as e:
                    log.warning("Upstream RTU IO failed, closing upstream: %s", e)
                    await self.close()
                    raise
        finally:
            await self._dec_pending()


# Backwards-compatible alias if old references exist.
Upstream = UpstreamTcp


# -------------------------------------------------
# Proxy (Cache + client handling)
# -------------------------------------------------
class Proxy:
    def __init__(self, upstream: AbstractUpstream, cache_ms: int):
        self.upstream = upstream
        self.cache_ms = max(0, int(cache_ms))
        self.cache: Dict[bytes, CacheEntry] = {}

        # basic cache cleanup throttling
        self._last_cache_cleanup_ms = 0

    def _cache_cleanup(self):
        if self.cache_ms <= 0:
            return
        now = _now_ms()
        # cleanup at most every 5 seconds
        if now - self._last_cache_cleanup_ms < 5000:
            return
        self._last_cache_cleanup_ms = now

        expired = []
        for k, v in self.cache.items():
            if now - v.created_ms > self.cache_ms:
                expired.append(k)
        for k in expired:
            self.cache.pop(k, None)

        if expired:
            log.debug("Cache cleanup removed %d entries (cache size=%d)", len(expired), len(self.cache))

    def _cache_key(self, req_mbap: bytes, req_pdu: bytes) -> bytes:
        """
        Key must NOT include TransactionId (changes per client).
        mbap[6] is UnitId; req_pdu starts with FunctionCode.
        """
        uid = req_mbap[6:7]
        return uid + req_pdu  # stable across clients

    def _cache_get(self, key: bytes) -> Optional[CacheEntry]:
        if self.cache_ms <= 0:
            return None
        self._cache_cleanup()
        entry = self.cache.get(key)
        if not entry:
            return None
        age = _now_ms() - entry.created_ms
        if age > self.cache_ms:
            self.cache.pop(key, None)
            return None
        return entry

    def _cache_put(self, key: bytes, resp: bytes):
        if self.cache_ms <= 0:
            return
        # Do not cache Modbus exception responses.
        if len(resp) >= MBAP_LEN + 1 and (resp[MBAP_LEN] & 0x80):
            log.debug("Cache skip exception response")
            return
        # store response tail from index 2 onward (pid+len+uid+pdu)
        self.cache[key] = CacheEntry(created_ms=_now_ms(), resp_tail=resp[2:])
        log.debug("Cache store (size=%d)", len(self.cache))

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer = writer.get_extra_info("peername")
        log.info("Client connected: %s", peer)

        try:
            while True:
                # read request MBAP
                mbap = await reader.readexactly(MBAP_LEN)
                _, pid, length = struct.unpack(">HHH", mbap[:6])

                if pid != PID_MODBUS_TCP:
                    log.warning("Client %s sent non-modbus protocol, closing", peer)
                    break

                remaining = length - 1
                if remaining < 1:
                    log.warning("Client %s sent invalid length=%d, closing", peer, length)
                    break

                # PDU = function+data (unit is in MBAP)
                pdu = await reader.readexactly(remaining)

                # function code is first byte of pdu
                fc = pdu[0]
                key = None

                # CACHE (only for read functions)
                if _is_read_fc(fc) and self.cache_ms > 0:
                    key = self._cache_key(mbap, pdu)
                    entry = self._cache_get(key)
                    if entry:
                        # Rebuild response with current TransactionId
                        resp = mbap[0:2] + entry.resp_tail
                        writer.write(resp)
                        await writer.drain()
                        log.debug("Cache HIT client=%s fc=%d (cache_ms=%d)", peer, fc, self.cache_ms)
                        continue

                # forward upstream (serialized + rate limit + queue limit)
                try:
                    adu = mbap + pdu
                    resp = await self.upstream.request(adu)
                except BusyError as e:
                    pending = await self.upstream.pending()
                    log.warning("BUSY: %s pending=%d -> responding with Modbus exception 0x06", e, pending)
                    exc = _build_exception_response(mbap, fc, 0x06)  # Slave Device Busy
                    writer.write(exc)
                    await writer.drain()
                    continue
                except Exception:
                    log.warning("Upstream failed for client %s, closing client", peer)
                    break

                # cache store if eligible
                if _is_read_fc(fc) and self.cache_ms > 0:
                    if key is None:
                        key = self._cache_key(mbap, pdu)
                    self._cache_put(key, resp)

                writer.write(resp)
                await writer.drain()

        except asyncio.IncompleteReadError:
            pass
        except Exception as e:
            log.warning("Client error %s: %s", peer, e)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            log.info("Client disconnected: %s", peer)


# -------------------------------------------------
# Main
# -------------------------------------------------
async def main():
    global log

    cfg = read_config()
    log = setup_logging(cfg)

    listen_host = cfg.get("Proxy", "ListenHost", fallback="127.0.0.1")
    listen_port = cfg.getint("Proxy", "ListenPort", fallback=1502)

    min_gap_ms = cfg.getint("Proxy", "MinGapMs", fallback=0)
    cache_ms = cfg.getint("Proxy", "CacheMs", fallback=0)
    max_pending = cfg.getint("Proxy", "MaxPending", fallback=0)

    mode = cfg.get("Upstream", "Mode", fallback="tcp").strip().lower()

    io_timeout = cfg.getfloat("Upstream", "IoTimeout", fallback=3.0)
    reconnect_delay = cfg.getfloat("Upstream", "ReconnectDelay", fallback=1.0)

    if mode == "tcp":
        upstream_host = cfg.get("Upstream", "Host")
        upstream_port = cfg.getint("Upstream", "Port", fallback=502)
        connect_timeout = cfg.getfloat("Upstream", "ConnectTimeout", fallback=3.0)

        upstream: AbstractUpstream = UpstreamTcp(
            host=upstream_host,
            port=upstream_port,
            connect_timeout=connect_timeout,
            io_timeout=io_timeout,
            reconnect_delay=reconnect_delay,
            min_gap_ms=min_gap_ms,
            max_pending=max_pending,
        )
        upstream_desc = f"tcp://{upstream_host}:{upstream_port}"

    elif mode == "rtu":
        serial_port = cfg.get("Upstream", "SerialPort")
        baudrate = cfg.getint("Upstream", "Baudrate", fallback=9600)
        parity = cfg.get("Upstream", "Parity", fallback="N")
        stopbits = cfg.getfloat("Upstream", "StopBits", fallback=1)
        bytesize = cfg.getint("Upstream", "ByteSize", fallback=8)

        upstream = UpstreamRtu(
            serial_port=serial_port,
            baudrate=baudrate,
            parity=parity,
            stopbits=stopbits,
            bytesize=bytesize,
            io_timeout=io_timeout,
            reconnect_delay=reconnect_delay,
            min_gap_ms=min_gap_ms,
            max_pending=max_pending,
        )
        upstream_desc = f"rtu://{serial_port} baud={baudrate} parity={parity} stopbits={stopbits} bytesize={bytesize}"

    else:
        raise ValueError("[Upstream] Mode must be 'tcp' or 'rtu'")

    proxy = Proxy(upstream=upstream, cache_ms=cache_ms)

    server = await asyncio.start_server(
        proxy.handle_client,
        host=listen_host,
        port=listen_port,
    )

    addrs = ", ".join(str(s.getsockname()) for s in (server.sockets or []))
    log.info("Proxy listening on %s", addrs)
    log.info("Upstream mode=%s target=%s", mode, upstream_desc)
    log.info("Settings: MinGapMs=%d CacheMs=%d MaxPending=%d IoTimeout=%.1fs", min_gap_ms, cache_ms, max_pending, io_timeout)

    try:
        async with server:
            await server.serve_forever()
    finally:
        await upstream.close()


if __name__ == "__main__":
    asyncio.run(main())
