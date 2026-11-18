"""Durable, transactional lease state for one fixed DHCPv4 pool.

All allocation decisions happen inside a single SQLite `BEGIN IMMEDIATE`
transaction, so a concurrent handler can never observe the same free address
twice. A lease row is committed (with `synchronous=FULL`) before the caller is
allowed to emit an OFFER or ACK. Offers and bound leases are both persisted,
which is what makes offer validity and confirmed leases survive a restart.

The same database also owns HTTP boot-file metadata. Each boot version is an
immutable, content-addressed blob on disk plus a `boot_versions` row. A lease
pins (`leases.boot_version_id`) the version that was current when the
reservation was created, so switching the active version never changes what an
outstanding reservation downloads. Version deletion is two-phase: a tombstone
in `boot_gc` is only followed by an unlink once no unexpired lease references
the version.
"""

from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import json
import logging
import os
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator

from ..config import Settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS leases (
    ip TEXT PRIMARY KEY,
    client_key TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('offered', 'bound', 'declined')),
    hostname TEXT,
    client_mac TEXT,
    xid INTEGER,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS leases_one_per_client
    ON leases(client_key) WHERE status IN ('offered', 'bound');
CREATE INDEX IF NOT EXISTS leases_expires ON leases(expires_at);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at REAL NOT NULL,
    category TEXT NOT NULL,
    message_type TEXT,
    xid INTEGER,
    client_key TEXT,
    ip TEXT,
    detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_at ON events(at);
CREATE TABLE IF NOT EXISTS boot_versions (
    version_id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS boot_gc (
    version_id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    enqueued_at REAL NOT NULL
);
"""
META_CURRENT_BOOT = "current_boot_version"


@dataclass(frozen=True)
class Lease:
    ip: str
    client_key: str
    status: str
    hostname: str | None
    client_mac: str | None
    xid: int | None
    created_at: float
    updated_at: float
    expires_at: float
    boot_version_id: str | None = None

    def as_dict(self, now: float) -> dict:
        return {
            "ip": self.ip,
            "client_key": self.client_key,
            "status": self.status,
            "hostname": self.hostname,
            "client_mac": self.client_mac,
            "xid": f"0x{self.xid:08x}" if self.xid is not None else None,
            "created_at": iso(self.created_at),
            "updated_at": iso(self.updated_at),
            "expires_at": iso(self.expires_at),
            "remaining_seconds": max(0, int(self.expires_at - now + 0.999)),
            "boot_version_id": self.boot_version_id,
        }


def iso(timestamp: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(timestamp))


class ReferencedBootVersion(Exception):
    """Raised when a boot version still backs an unexpired reservation/lease."""

    def __init__(self, version_id: str, references: int) -> None:
        super().__init__(
            f"boot version {version_id} is still referenced by {references} "
            "active lease(s); release them or wait for expiry"
        )
        self.version_id = version_id
        self.references = references


@dataclass(frozen=True)
class OfferResult:
    kind: str  # "offer" | "exhausted"
    ip: str | None = None
    reused: bool = False
    reason: str | None = None
    boot_version_id: str | None = None


@dataclass(frozen=True)
class RequestResult:
    kind: str  # "ack" | "nak" | "ignore"
    ip: str | None = None
    reason: str | None = None
    boot_version_id: str | None = None


@dataclass(frozen=True)
class SimpleResult:
    kind: str
    ip: str | None = None
    reason: str | None = None


def _fingerprint(settings: Settings) -> str:
    return json.dumps(
        {
            "pool_start": str(settings.pool_start),
            "pool_end": str(settings.pool_end),
            "subnet_mask": str(settings.subnet_mask),
            "server_id": str(settings.server_identifier),
        },
        sort_keys=True,
    )


class LeaseStore:
    """SQLite-backed lease store. Safe to call from multiple threads."""

    def __init__(
        self,
        settings: Settings,
        *,
        clock: Callable[[], float] = time.time,
        acquire_process_lock: bool = True,
    ) -> None:
        self.settings = settings
        self._clock = clock
        self._lock = threading.RLock()
        self._event_writes = 0
        self._closed = False
        self._lock_file = None
        # Callbacks run after a write transaction has durably committed
        # (used to unlink boot-file blobs outside the SQLite transaction).
        self._post_commit_hooks: list[Callable[[], None]] = []
        # Marks the transaction on this thread as a boot-version operation.
        self._boot_tx_local = threading.local()
        # Drill-only switches; see inject_next_commit_failure().
        self._commit_failures_left = 0
        self._boot_commit_failures_left = 0

        path = Path(settings.db_path)
        if path.parent and str(path.parent) not in ("", "."):
            path.parent.mkdir(parents=True, exist_ok=True)
        self.db_path = str(path)
        self.boot_dir = settings.boot_directory
        self.boot_dir.mkdir(parents=True, exist_ok=True)

        if acquire_process_lock:
            self._acquire_process_lock()
        try:
            self._initialize_schema()
            self._reconcile_boot_blobs()
        except BaseException:
            self.close()
            raise

    # -- lifecycle ---------------------------------------------------------

    def _acquire_process_lock(self) -> None:
        lock_path = self.db_path + ".lock"
        handle = open(lock_path, "a+", encoding="utf-8")
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            handle.close()
            raise RuntimeError(
                f"another DHCP server process already owns {self.db_path}"
            ) from exc
        handle.seek(0)
        handle.truncate()
        handle.write(f"{os.getpid()}\n")
        handle.flush()
        self._lock_file = handle

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._lock_file is not None:
            try:
                fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_UN)
            finally:
                self._lock_file.close()
                self._lock_file = None

    def __enter__(self) -> "LeaseStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- sqlite plumbing ---------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _initialize_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode = WAL")
                conn.executescript(SCHEMA)
                # Migration for databases created before HTTP boot support.
                columns = {
                    row["name"]
                    for row in conn.execute("PRAGMA table_info(leases)").fetchall()
                }
                if "boot_version_id" not in columns:
                    conn.execute(
                        "ALTER TABLE leases ADD COLUMN boot_version_id TEXT"
                    )
                fingerprint = _fingerprint(self.settings)
                row = conn.execute(
                    "SELECT value FROM meta WHERE key = 'pool_fingerprint'"
                ).fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO meta(key, value) VALUES ('pool_fingerprint', ?)",
                        (fingerprint,),
                    )
                elif row["value"] != fingerprint:
                    raise RuntimeError(
                        "database belongs to a different pool/server configuration; "
                        f"expected {row['value']}, got {fingerprint}. "
                        "Use a fresh DHCP_DB_PATH for a different pool."
                    )
                pool = {str(ip) for ip in self.settings.pool_ips()}
                outside = [
                    row["ip"]
                    for row in conn.execute("SELECT ip FROM leases").fetchall()
                    if row["ip"] not in pool
                ]
                if outside:
                    raise RuntimeError(
                        "database contains leases outside the configured pool: "
                        + ", ".join(sorted(outside))
                    )
            finally:
                conn.close()

    def inject_next_commit_failure(self, count: int = 1) -> None:
        """Drill hook: make the next `count` lease commits fail after SQL runs.

        The failure is raised before COMMIT, exactly like a full/failing disk:
        the transaction rolls back and the caller must not reply ACK/OFFER.
        """
        with self._lock:
            self._commit_failures_left = max(0, int(count))

    def inject_next_boot_commit_failure(self, count: int = 1) -> None:
        """Drill hook: make the next `count` boot-version commits fail.

        A failed publish must leave the previously active version untouched
        and must never expose a half-written file.
        """
        with self._lock:
            self._boot_commit_failures_left = max(0, int(count))

    def add_post_commit_hook(self, hook: Callable[[], None]) -> None:
        """Register a callable invoked after each durable write commit."""
        self._post_commit_hooks.append(hook)

    def _commit(self, conn: sqlite3.Connection) -> None:
        with self._lock:
            if self._commit_failures_left > 0:
                self._commit_failures_left -= 1
                raise OSError("injected commit failure (drill)")
            is_boot_tx = getattr(self._boot_tx_local, "active", False)
            if is_boot_tx and self._boot_commit_failures_left > 0:
                self._boot_commit_failures_left -= 1
                raise OSError("injected boot publish failure (drill)")
        conn.execute("COMMIT")

    @contextmanager
    def _boot_transaction(self) -> Iterator[sqlite3.Connection]:
        """Write transaction tagged as a boot-version operation.

        Only tagged transactions consume the boot-publish failure injection,
        so an unrelated DHCP packet racing a drill cannot spend the injection.
        """
        previous = getattr(self._boot_tx_local, "active", False)
        self._boot_tx_local.active = True
        try:
            with self._transaction() as conn:
                yield conn
        finally:
            self._boot_tx_local.active = previous

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        """One serialized write transaction. Commit happens before returning.

        Post-commit hooks run after the durable COMMIT and after the store lock
        is released; a hook failure is swallowed (and logged by the hook) so it
        can never make a successfully committed lease appear failed.
        """
        with self._lock:
            if self._closed:
                raise RuntimeError("lease store is closed")
            conn = self._connect()
            committed = False
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    yield conn
                    self._commit(conn)
                    committed = True
                except BaseException:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise
            finally:
                conn.close()
            if committed:
                for hook in list(self._post_commit_hooks):
                    try:
                        hook()
                    except Exception:  # pragma: no cover - defensive logging
                        logging.getLogger("dhcp.store").exception(
                            "post-commit hook failed"
                        )

    def _purge_expired(self, conn: sqlite3.Connection, now: float) -> None:
        expired = conn.execute(
            "SELECT ip, client_key, status, expires_at FROM leases WHERE expires_at <= ?",
            (now,),
        ).fetchall()
        if not expired:
            return
        for row in expired:
            label = {
                "bound": "LEASE_EXPIRED",
                "offered": "OFFER_EXPIRED",
                "declined": "DECLINE_QUARANTINE_ENDED",
            }.get(row["status"], "LEASE_EXPIRED")
            conn.execute(
                "INSERT INTO events(at, category, message_type, client_key, ip, detail) "
                "VALUES (?, 'expire', ?, ?, ?, ?)",
                (
                    now,
                    label,
                    row["client_key"],
                    row["ip"],
                    json.dumps(
                        {
                            "status": row["status"],
                            "expired_at": iso(row["expires_at"]),
                        }
                    ),
                ),
            )
        conn.execute("DELETE FROM leases WHERE expires_at <= ?", (now,))

    @staticmethod
    def _row_to_lease(row: sqlite3.Row) -> Lease:
        return Lease(
            ip=row["ip"],
            client_key=row["client_key"],
            status=row["status"],
            hostname=row["hostname"],
            client_mac=row["client_mac"],
            xid=row["xid"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            expires_at=row["expires_at"],
            boot_version_id=row["boot_version_id"],
        )

    def _active_for_client(
        self, conn: sqlite3.Connection, client_key: str, now: float
    ) -> sqlite3.Row | None:
        return conn.execute(
            "SELECT * FROM leases WHERE client_key = ? "
            "AND status IN ('offered', 'bound') AND expires_at > ?",
            (client_key, now),
        ).fetchone()

    def _log_event(
        self,
        conn: sqlite3.Connection,
        *,
        now: float,
        category: str,
        message_type: str | None,
        xid: int | None,
        client_key: str | None,
        ip: str | None,
        detail: dict,
    ) -> None:
        conn.execute(
            "INSERT INTO events(at, category, message_type, xid, client_key, ip, detail) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                now,
                category,
                message_type,
                xid,
                client_key,
                ip,
                json.dumps(detail, separators=(",", ":")),
            ),
        )
        self._event_writes += 1
        if self._event_writes % 500 == 0:
            # Keep the audit trail bounded without a separate maintenance job.
            conn.execute(
                "DELETE FROM events WHERE id <= "
                "(SELECT COALESCE(MAX(id), 0) - 5000 FROM events)"
            )

    # -- DHCP operations ---------------------------------------------------

    def offer(
        self,
        *,
        client_key: str,
        client_mac: str | None,
        hostname: str | None,
        xid: int,
        wants_boot: bool = False,
    ) -> OfferResult:
        """Reserve an address for a DISCOVER, idempotently for retransmissions."""
        with self._transaction() as conn:
            now = self._clock()
            self._purge_expired(conn, now)
            existing = self._active_for_client(conn, client_key, now)
            if existing is not None:
                if existing["status"] == "offered":
                    conn.execute(
                        "UPDATE leases SET expires_at = ?, updated_at = ?, "
                        "hostname = COALESCE(?, hostname), client_mac = COALESCE(?, client_mac), "
                        "xid = ? WHERE ip = ?",
                        (
                            now + self.settings.offer_ttl,
                            now,
                            hostname,
                            client_mac,
                            xid,
                            existing["ip"],
                        ),
                    )
                else:
                    conn.execute(
                        "UPDATE leases SET updated_at = ?, "
                        "hostname = COALESCE(?, hostname), client_mac = COALESCE(?, client_mac), "
                        "xid = ? WHERE ip = ?",
                        (now, hostname, client_mac, xid, existing["ip"]),
                    )
                self._log_event(
                    conn,
                    now=now,
                    category="lease",
                    message_type="DHCPOFFER",
                    xid=xid,
                    client_key=client_key,
                    ip=existing["ip"],
                    detail={
                        "action": "reuse-reservation",
                        "status": existing["status"],
                        "boot_version_id": existing["boot_version_id"],
                    },
                )
                return OfferResult(
                    kind="offer",
                    ip=existing["ip"],
                    reused=True,
                    boot_version_id=existing["boot_version_id"],
                )

            used = {
                row["ip"] for row in conn.execute("SELECT ip FROM leases").fetchall()
            }
            selected: str | None = None
            for candidate in self.settings.pool_ips():
                if str(candidate) not in used:
                    selected = str(candidate)
                    break
            if selected is None:
                self._log_event(
                    conn,
                    now=now,
                    category="lease",
                    message_type="DHCPOFFER",
                    xid=xid,
                    client_key=client_key,
                    ip=None,
                    detail={"action": "pool-exhausted"},
                )
                return OfferResult(kind="exhausted", reason="address pool exhausted")

            # Pin the boot version that is active *now*; later publish/switch
            # operations must not change what this reservation downloads.
            boot_version_id = (
                self._current_boot_version(conn) if wants_boot else None
            )
            conn.execute(
                "INSERT INTO leases(ip, client_key, status, hostname, client_mac, xid, "
                "created_at, updated_at, expires_at, boot_version_id) "
                "VALUES (?, ?, 'offered', ?, ?, ?, ?, ?, ?, ?)",
                (
                    selected,
                    client_key,
                    hostname,
                    client_mac,
                    xid,
                    now,
                    now,
                    now + self.settings.offer_ttl,
                    boot_version_id,
                ),
            )
            self._log_event(
                conn,
                now=now,
                category="lease",
                message_type="DHCPOFFER",
                xid=xid,
                client_key=client_key,
                ip=selected,
                detail={
                    "action": "reserve",
                    "status": "offered",
                    "boot_version_id": boot_version_id,
                },
            )
            return OfferResult(
                kind="offer", ip=selected, boot_version_id=boot_version_id
            )

    def request(
        self,
        *,
        client_key: str,
        client_mac: str | None,
        hostname: str | None,
        xid: int,
        requested_ip: ipaddress.IPv4Address | None,
        ciaddr: ipaddress.IPv4Address,
        server_id: ipaddress.IPv4Address | None,
        wants_boot: bool = False,
    ) -> RequestResult:
        """Bind/renew only a still-valid reservation owned by this client."""
        with self._transaction() as conn:
            now = self._clock()
            self._purge_expired(conn, now)

            target: ipaddress.IPv4Address | None = requested_ip
            if target is None and ciaddr != ipaddress.IPv4Address("0.0.0.0"):
                target = ciaddr

            if server_id is not None and server_id != self.settings.server_identifier:
                # The client selected another server. Withdraw only our still
                # offered reservation; never touch a bound lease here.
                if target is not None:
                    conn.execute(
                        "DELETE FROM leases WHERE ip = ? AND client_key = ? "
                        "AND status = 'offered'",
                        (str(target), client_key),
                    )
                    self._log_event(
                        conn,
                        now=now,
                        category="lease",
                        message_type="DHCPREQUEST",
                        xid=xid,
                        client_key=client_key,
                        ip=str(target),
                        detail={"action": "withdraw-offer", "other_server": str(server_id)},
                    )
                return RequestResult(
                    kind="ignore", ip=str(target) if target else None,
                    reason=f"client selected server {server_id}",
                )

            if target is None:
                self._log_event(
                    conn,
                    now=now,
                    category="lease",
                    message_type="DHCPREQUEST",
                    xid=xid,
                    client_key=client_key,
                    ip=None,
                    detail={"action": "nak", "reason": "no requested address"},
                )
                return RequestResult(kind="nak", reason="no requested address")

            row = conn.execute(
                "SELECT * FROM leases WHERE ip = ?", (str(target),)
            ).fetchone()
            if row is None:
                reason = "no valid reservation for this address"
            elif row["client_key"] != client_key:
                reason = "address is reserved for a different client"
            elif row["status"] not in ("offered", "bound"):
                reason = "address is not available for this client"
            elif row["expires_at"] <= now:
                # Normally purged above; this is defence in depth.
                reason = "reservation has expired"
            else:
                # The version pinned at DISCOVER time wins. A device that only
                # identifies at REQUEST time gets the version active now; once
                # pinned it never changes for the life of this lease.
                boot_version_id = row["boot_version_id"]
                if boot_version_id is None and wants_boot:
                    boot_version_id = self._current_boot_version(conn)
                conn.execute(
                    "UPDATE leases SET status = 'bound', client_key = ?, "
                    "client_mac = COALESCE(?, client_mac), "
                    "hostname = COALESCE(?, hostname), "
                    "updated_at = ?, expires_at = ?, xid = ?, "
                    "boot_version_id = COALESCE(boot_version_id, ?) WHERE ip = ?",
                    (
                        client_key,
                        client_mac,
                        hostname,
                        now,
                        now + self.settings.lease_time,
                        xid,
                        boot_version_id,
                        str(target),
                    ),
                )
                self._log_event(
                    conn,
                    now=now,
                    category="lease",
                    message_type="DHCPACK",
                    xid=xid,
                    client_key=client_key,
                    ip=str(target),
                    detail={
                        "action": "renew" if row["status"] == "bound" else "bind",
                        "lease_time": self.settings.lease_time,
                        "boot_version_id": boot_version_id,
                    },
                )
                return RequestResult(
                    kind="ack", ip=str(target), boot_version_id=boot_version_id
                )

            self._log_event(
                conn,
                now=now,
                category="lease",
                message_type="DHCPNAK",
                xid=xid,
                client_key=client_key,
                ip=str(target),
                detail={"action": "nak", "reason": reason},
            )
            return RequestResult(kind="nak", ip=str(target), reason=reason)

    def release(
        self,
        *,
        client_key: str,
        xid: int,
        ciaddr: ipaddress.IPv4Address,
        server_id: ipaddress.IPv4Address | None,
    ) -> SimpleResult:
        with self._transaction() as conn:
            now = self._clock()
            self._purge_expired(conn, now)
            target = str(ciaddr)
            row = conn.execute(
                "SELECT * FROM leases WHERE ip = ?", (target,)
            ).fetchone()
            if server_id is not None and server_id != self.settings.server_identifier:
                reason = "release is for a different server"
                kind = "ignored"
            elif row is None:
                reason = "no active lease for this address"
                kind = "ignored"
            elif row["client_key"] != client_key:
                reason = "lease belongs to a different client"
                kind = "ignored"
            elif row["status"] not in ("offered", "bound"):
                reason = "address is not leased to a client"
                kind = "ignored"
            else:
                conn.execute("DELETE FROM leases WHERE ip = ?", (target,))
                self._log_event(
                    conn,
                    now=now,
                    category="lease",
                    message_type="DHCPRELEASE",
                    xid=xid,
                    client_key=client_key,
                    ip=target,
                    detail={"action": "release", "previous_status": row["status"]},
                )
                return SimpleResult(kind="released", ip=target)
            self._log_event(
                conn,
                now=now,
                category="lease",
                message_type="DHCPRELEASE",
                xid=xid,
                client_key=client_key,
                ip=target,
                detail={"action": "ignore-release", "reason": reason},
            )
            return SimpleResult(kind=kind, ip=target, reason=reason)

    def decline(
        self,
        *,
        client_key: str,
        xid: int,
        requested_ip: ipaddress.IPv4Address | None,
        server_id: ipaddress.IPv4Address | None,
    ) -> SimpleResult:
        """Quarantine an address this client had reserved (defensive support)."""
        with self._transaction() as conn:
            now = self._clock()
            self._purge_expired(conn, now)
            if requested_ip is None:
                return SimpleResult(kind="ignored", reason="no declined address")
            if server_id is not None and server_id != self.settings.server_identifier:
                return SimpleResult(
                    kind="ignored", ip=str(requested_ip),
                    reason="decline is for a different server",
                )
            row = conn.execute(
                "SELECT * FROM leases WHERE ip = ?", (str(requested_ip),)
            ).fetchone()
            if (
                row is None
                or row["client_key"] != client_key
                or row["status"] not in ("offered", "bound")
            ):
                self._log_event(
                    conn,
                    now=now,
                    category="lease",
                    message_type="DHCPDECLINE",
                    xid=xid,
                    client_key=client_key,
                    ip=str(requested_ip),
                    detail={"action": "ignore-decline", "reason": "not owned by client"},
                )
                return SimpleResult(
                    kind="ignored", ip=str(requested_ip),
                    reason="not owned by client",
                )
            # Keep the row occupied until the quarantine ends; client_key is
            # retained for the audit trail but the unique active index no
            # longer applies to declined rows.
            conn.execute(
                "UPDATE leases SET status = 'declined', updated_at = ?, expires_at = ? "
                "WHERE ip = ?",
                (now, now + self.settings.decline_quarantine, str(requested_ip)),
            )
            self._log_event(
                conn,
                now=now,
                category="lease",
                message_type="DHCPDECLINE",
                xid=xid,
                client_key=client_key,
                ip=str(requested_ip),
                detail={"action": "quarantine", "seconds": self.settings.decline_quarantine},
            )
            return SimpleResult(kind="quarantined", ip=str(requested_ip))

    # -- HTTP boot versions ------------------------------------------------

    def _blob_path(self, version_id: str) -> Path:
        # version_id is a server-generated uuid4 hex; keep the join strict so
        # no caller-supplied string can ever escape the boot directory.
        if not version_id or any(c in version_id for c in "/\\\0"):
            raise ValueError("invalid boot version id")
        return self.boot_dir / f"{version_id}.bin"

    @staticmethod
    def _current_boot_version(conn: sqlite3.Connection) -> str | None:
        row = conn.execute(
            "SELECT value FROM meta WHERE key = ?", (META_CURRENT_BOOT,)
        ).fetchone()
        return row["value"] if row else None

    def _boot_ref_count(self, conn: sqlite3.Connection, version_id: str) -> int:
        # Only unexpired leases count: expired rows are purged in the next
        # write transaction and must not block garbage collection.
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM leases "
            "WHERE boot_version_id = ? AND expires_at > ?",
            (version_id, self._clock()),
        ).fetchone()
        return int(row["n"])

    def publish_boot_version(self, filename: str, payload: bytes) -> dict:
        """Durably store a new boot-file version.

        The blob is fully written and fsynced (via an atomic rename) *before*
        the metadata transaction opens, and the metadata commit precedes any
        use of the version. On any failure the partial file is removed and the
        previously active version stays current — a publish never replaces the
        active version with something half-written.
        """
        if not filename:
            raise ValueError("filename is required")
        if len(payload) < 1:
            raise ValueError("boot file must not be empty")
        if len(payload) > self.settings.boot_max_bytes:
            raise ValueError(
                f"boot file is {len(payload)} bytes, "
                f"limit is {self.settings.boot_max_bytes}"
            )
        safe_name = Path(filename).name or "bootfile"
        version_id = uuid.uuid4().hex
        final_path = self._blob_path(version_id)
        tmp_path = final_path.with_suffix(".part")
        try:
            with open(tmp_path, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, final_path)
        except BaseException:
            self._silent_unlink(tmp_path)
            self._silent_unlink(final_path)
            raise

        digest = hashlib.sha256(payload).hexdigest()
        now = self._clock()
        try:
            with self._boot_transaction() as conn:
                conn.execute(
                    "INSERT INTO boot_versions"
                    "(version_id, filename, size, sha256, created_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (version_id, safe_name, len(payload), digest, now),
                )
                self._log_event(
                    conn,
                    now=now,
                    category="boot",
                    message_type=None,
                    xid=None,
                    client_key=None,
                    ip=None,
                    detail={
                        "action": "publish",
                        "version_id": version_id,
                        "filename": safe_name,
                        "size": len(payload),
                        "sha256": digest,
                    },
                )
        except BaseException:
            # Metadata never became visible: drop the orphaned blob.
            self._silent_unlink(final_path)
            raise
        return self.get_boot_version(version_id)  # type: ignore[return-value]

    def activate_boot_version(self, version_id: str) -> dict:
        """Switch the current version. Only brand-new reservations are affected."""
        now = self._clock()
        with self._boot_transaction() as conn:
            row = conn.execute(
                "SELECT * FROM boot_versions WHERE version_id = ?", (version_id,)
            ).fetchone()
            if row is None:
                raise KeyError(version_id)
            previous = self._current_boot_version(conn)
            conn.execute(
                "INSERT INTO meta(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (META_CURRENT_BOOT, version_id),
            )
            self._log_event(
                conn,
                now=now,
                category="boot",
                message_type=None,
                xid=None,
                client_key=None,
                ip=None,
                detail={
                    "action": "activate",
                    "version_id": version_id,
                    "previous_version_id": previous,
                },
            )
        return self.get_boot_version(version_id)  # type: ignore[return-value]

    def delete_boot_version(self, version_id: str) -> dict:
        """Two-phase delete: refuse while referenced; unlink only post-commit."""
        now = self._clock()
        with self._boot_transaction() as conn:
            row = conn.execute(
                "SELECT * FROM boot_versions WHERE version_id = ?", (version_id,)
            ).fetchone()
            if row is None:
                raise KeyError(version_id)
            if self._current_boot_version(conn) == version_id:
                raise ValueError("cannot delete the currently active boot version")
            refs = self._boot_ref_count(conn, version_id)
            if refs:
                raise ReferencedBootVersion(version_id, refs)
            conn.execute(
                "DELETE FROM boot_versions WHERE version_id = ?", (version_id,)
            )
            conn.execute(
                "INSERT OR IGNORE INTO boot_gc(version_id, filename, enqueued_at) "
                "VALUES (?, ?, ?)",
                (version_id, row["filename"], now),
            )
            self._log_event(
                conn,
                now=now,
                category="boot",
                message_type=None,
                xid=None,
                client_key=None,
                ip=None,
                detail={"action": "delete-request", "version_id": version_id},
            )
        return {"version_id": version_id, "deleted": True}

    def get_boot_version(self, version_id: str) -> dict | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM boot_versions WHERE version_id = ?", (version_id,)
                ).fetchone()
                current = self._current_boot_version(conn)
            finally:
                conn.close()
        if row is None:
            return None
        return self._boot_row_dict(row, current)

    def list_boot_versions(self) -> dict:
        now = self._clock()
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM boot_versions ORDER BY created_at DESC"
                ).fetchall()
                current = self._current_boot_version(conn)
                ref_rows = conn.execute(
                    "SELECT boot_version_id, COUNT(*) AS n FROM leases "
                    "WHERE boot_version_id IS NOT NULL AND expires_at > ? "
                    "GROUP BY boot_version_id",
                    (now,),
                ).fetchall()
                gc_rows = conn.execute(
                    "SELECT version_id FROM boot_gc"
                ).fetchall()
            finally:
                conn.close()
        refs = {row["boot_version_id"]: row["n"] for row in ref_rows}
        pending_gc = {row["version_id"] for row in gc_rows}
        versions = []
        for row in rows:
            item = self._boot_row_dict(row, current)
            item["active_leases"] = refs.get(row["version_id"], 0)
            item["pending_gc"] = row["version_id"] in pending_gc
            versions.append(item)
        return {"current_version_id": current, "versions": versions}

    def _boot_row_dict(
        self, row: sqlite3.Row, current_version_id: str | None
    ) -> dict:
        return {
            "version_id": row["version_id"],
            "filename": row["filename"],
            "size": row["size"],
            "sha256": row["sha256"],
            "created_at": iso(row["created_at"]),
            "is_current": row["version_id"] == current_version_id,
            "url": self.settings.boot_url(row["version_id"]),
        }

    def sweep_boot_gc(self) -> int:
        """Unlink blobs whose tombstones are committed and whose refs are gone.

        Runs outside any lease transaction (registered as a post-commit hook):
        a failed unlink leaves both the tombstone and the file in place for the
        next sweep instead of unlinking a blob a rolled-back lease might still
        reference.
        """
        removed = 0
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT * FROM boot_gc").fetchall()
                for row in rows:
                    version_id = row["version_id"]
                    if self._boot_ref_count(conn, version_id) > 0:
                        continue
                    path = self._blob_path(version_id)
                    try:
                        path.unlink(missing_ok=True)
                    except OSError:
                        logging.getLogger("dhcp.store").exception(
                            "could not remove boot blob %s", path
                        )
                        continue
                    conn.execute(
                        "DELETE FROM boot_gc WHERE version_id = ?", (version_id,)
                    )
                    removed += 1
            finally:
                conn.close()
        return removed

    def _reconcile_boot_blobs(self) -> None:
        """Startup repair for crashes between file write and metadata commit."""
        with self._lock:
            # Staging files can never be referenced: always safe to remove.
            for stale in self.boot_dir.glob("*.part"):
                self._silent_unlink(stale)
            conn = self._connect()
            try:
                known = {
                    row["version_id"]
                    for row in conn.execute(
                        "SELECT version_id FROM boot_versions"
                    ).fetchall()
                }
                known.update(
                    row["version_id"]
                    for row in conn.execute("SELECT version_id FROM boot_gc").fetchall()
                )
                for path in self.boot_dir.glob("*.bin"):
                    version_id = path.name[: -len(".bin")]
                    if version_id in known:
                        continue
                    # Orphan from a failed publish before metadata commit.
                    self._silent_unlink(path)
                # A tombstone whose blob already vanished just clears itself.
                for row in conn.execute("SELECT version_id FROM boot_gc").fetchall():
                    if not self._blob_path(row["version_id"]).exists():
                        conn.execute(
                            "DELETE FROM boot_gc WHERE version_id = ?",
                            (row["version_id"],),
                        )
            finally:
                conn.close()
        # A crash between the delete-commit and the post-commit unlink leaves a
        # tombstone plus an unreferenced blob; finish that sweep on startup.
        self.sweep_boot_gc()

    @staticmethod
    def _silent_unlink(path: Path) -> None:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass

    # -- observation -------------------------------------------------------

    def list_leases(self) -> list[dict]:
        now = self._clock()
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM leases WHERE expires_at > ?", (now,)
                ).fetchall()
            finally:
                conn.close()
        leases = [self._row_to_lease(row) for row in rows]
        leases.sort(key=lambda lease: int(ipaddress.IPv4Address(lease.ip)))
        return [lease.as_dict(now) for lease in leases]

    def stats(self) -> dict:
        now = self._clock()
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT status, COUNT(*) AS n FROM leases "
                    "WHERE expires_at > ? GROUP BY status",
                    (now,),
                ).fetchall()
            finally:
                conn.close()
        counts = {"offered": 0, "bound": 0, "declined": 0}
        for row in rows:
            counts[row["status"]] = row["n"]
        active = sum(counts.values())
        return {
            "pool_start": str(self.settings.pool_start),
            "pool_end": str(self.settings.pool_end),
            "pool_size": self.settings.pool_size,
            "offered": counts["offered"],
            "bound": counts["bound"],
            "declined": counts["declined"],
            "used": active,
            "free": self.settings.pool_size - active,
            "lease_time": self.settings.lease_time,
            "offer_ttl": self.settings.offer_ttl,
        }

    def list_events(self, limit: int = 100) -> list[dict]:
        limit = max(1, min(int(limit), 500))
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            finally:
                conn.close()
        events = []
        for row in rows:
            try:
                detail = json.loads(row["detail"])
            except (TypeError, ValueError):
                detail = {"raw": row["detail"]}
            events.append(
                {
                    "id": row["id"],
                    "at": iso(row["at"]),
                    "category": row["category"],
                    "message_type": row["message_type"],
                    "xid": f"0x{row['xid']:08x}" if row["xid"] is not None else None,
                    "client_key": row["client_key"],
                    "ip": row["ip"],
                    "detail": detail,
                }
            )
        return events

    def new_xid(self) -> int:
        return uuid.uuid4().int & 0xFFFFFFFF
