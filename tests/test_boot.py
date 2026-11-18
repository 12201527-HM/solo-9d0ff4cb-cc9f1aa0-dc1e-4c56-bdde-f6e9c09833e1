"""HTTP boot-file publishing tests: option 67, pinning, GC and durability."""

from __future__ import annotations

import hashlib
import io
import ipaddress
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.dhcp.packet import (
    DHCPACK,
    DHCPDISCOVER,
    DHCPOFFER,
    DHCPREQUEST,
    OPTION_BOOTFILE,
    OPTION_CLIENT_ID,
    OPTION_REQUESTED_IP,
    OPTION_SERVER_ID,
    OPTION_USER_CLASS,
    OPTION_VENDOR_CLASS,
    build_packet,
    parse_packet,
)
from app.dhcp.server import DhcpService
from app.dhcp.store import LeaseStore, ReferencedBootVersion
from app.main import create_app
from tests.test_dhcp import MAC_A, MAC_B, SERVER, FakeClock, mac_bytes

BOOT_MARKER = b"HTTPClient"


def make_settings(tmpdir: str, **overrides) -> Settings:
    values = dict(
        pool_start=ipaddress.IPv4Address("192.0.2.100"),
        pool_end=ipaddress.IPv4Address("192.0.2.105"),
        server_identifier=ipaddress.IPv4Address(SERVER),
        broadcast=ipaddress.IPv4Address("192.0.2.255"),
        lease_time=120,
        offer_ttl=60,
        db_path=os.path.join(tmpdir, "db.sqlite3"),
        boot_base_url="http://127.0.0.1:8080",
        udp_port=0,
        sim_target_port=0,
    )
    values.update(overrides)
    return Settings(**values)


def discover(mac: str, xid: int, marker_option: int = OPTION_USER_CLASS) -> bytes:
    options = {
        OPTION_CLIENT_ID: b"\x01" + mac_bytes(mac),
        marker_option: BOOT_MARKER,
    }
    return build_packet(
        op=1, xid=xid, chaddr=mac_bytes(mac), message_type=DHCPDISCOVER,
        flags=0x8000, options=options,
    )


def plain_discover(mac: str, xid: int) -> bytes:
    return build_packet(
        op=1, xid=xid, chaddr=mac_bytes(mac), message_type=DHCPDISCOVER,
        flags=0x8000,
        options={OPTION_CLIENT_ID: b"\x01" + mac_bytes(mac)},
    )


def request(mac: str, ip: str, xid: int) -> bytes:
    return build_packet(
        op=1, xid=xid, chaddr=mac_bytes(mac), message_type=DHCPREQUEST,
        flags=0x8000,
        options={
            OPTION_CLIENT_ID: b"\x01" + mac_bytes(mac),
            OPTION_SERVER_ID: ipaddress.IPv4Address(SERVER).packed,
            OPTION_REQUESTED_IP: ipaddress.IPv4Address(ip).packed,
        },
    )


def udp_exchange(port: int, payload: bytes, timeout: float = 2.0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(payload, ("127.0.0.1", port))
        data, _addr = sock.recvfrom(4096)
        return data
    except socket.timeout:
        return None
    finally:
        sock.close()


class Harness:
    def __init__(self, settings: Settings, clock: FakeClock | None = None) -> None:
        self.clock = clock or FakeClock()
        self.store = LeaseStore(settings, clock=self.clock)
        # Mirror the application wiring in app.main: blob unlinks happen in
        # the post-commit sweep, never inside the lease transaction.
        self.store.add_post_commit_hook(self.store.sweep_boot_gc)
        self.service = DhcpService(settings, self.store)

    def send(self, data: bytes):
        parsed = parse_packet(data)
        outcome = self.service.handle(parsed)
        reply = parse_packet(outcome.reply) if outcome.reply else None
        return outcome, reply

    def close(self) -> None:
        self.store.close()


class StoreBootTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.settings = make_settings(self.tmp.name)
        self.clock = FakeClock()
        self.h = Harness(self.settings, self.clock)

    def tearDown(self) -> None:
        self.h.close()
        self.tmp.cleanup()

    def test_publish_activate_and_download_roundtrip(self) -> None:
        payload = b"\x7fELF" + os.urandom(200)
        version = self.h.store.publish_boot_version("vmlinuz.efi", payload)
        self.h.store.activate_boot_version(version["version_id"])
        self.assertEqual(version["size"], len(payload))
        self.assertEqual(version["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertTrue(version["url"].endswith("/boot/v/" + version["version_id"]))

        # Blob on disk matches the published bytes exactly.
        blob = self.h.store._blob_path(version["version_id"])
        self.assertTrue(blob.is_file())
        self.assertEqual(blob.read_bytes(), payload)
        # No staging files left behind.
        self.assertEqual(list(self.h.store.boot_dir.glob("*.part")), [])

        listing = self.h.store.list_boot_versions()
        self.assertEqual(listing["current_version_id"], version["version_id"])
        self.assertEqual(len(listing["versions"]), 1)
        self.assertTrue(listing["versions"][0]["is_current"])

    def test_httpclient_offer_and_ack_carry_option_67(self) -> None:
        payload = b"boot-image-v1"
        version = self.h.store.publish_boot_version("img1.bin", payload)
        self.h.store.activate_boot_version(version["version_id"])
        expected_url = self.settings.boot_url(version["version_id"])

        _outcome, offer = self.h.send(discover(MAC_A, 1))
        self.assertEqual(offer.message_type, DHCPOFFER)
        self.assertEqual(offer.option(OPTION_BOOTFILE), expected_url.encode())
        offered = str(offer.yiaddr)

        _outcome, ack = self.h.send(request(MAC_A, offered, 2))
        self.assertEqual(ack.message_type, DHCPACK)
        self.assertEqual(ack.option(OPTION_BOOTFILE), expected_url.encode())

        lease = self.h.store.list_leases()[0]
        self.assertEqual(lease["boot_version_id"], version["version_id"])

    def test_vendor_class_option_60_marker_also_recognized(self) -> None:
        version = self.h.store.publish_boot_version("img.bin", b"x")
        self.h.store.activate_boot_version(version["version_id"])
        _outcome, offer = self.h.send(
            discover(MAC_A, 1, marker_option=OPTION_VENDOR_CLASS)
        )
        self.assertEqual(
            offer.option(OPTION_BOOTFILE),
            self.settings.boot_url(version["version_id"]).encode(),
        )

    def test_non_httpclient_gets_no_option_67_and_no_pin(self) -> None:
        version = self.h.store.publish_boot_version("img.bin", b"x")
        self.h.store.activate_boot_version(version["version_id"])
        _outcome, offer = self.h.send(plain_discover(MAC_A, 1))
        self.assertIsNone(offer.option(OPTION_BOOTFILE))
        lease = self.h.store.list_leases()[0]
        self.assertIsNone(lease["boot_version_id"])

    def test_no_published_version_means_no_option_67(self) -> None:
        _outcome, offer = self.h.send(discover(MAC_A, 1))
        self.assertIsNone(offer.option(OPTION_BOOTFILE))
        self.assertEqual(self.h.store.list_leases()[0]["boot_version_id"], None)

    def test_switch_version_only_affects_new_reservations(self) -> None:
        v1 = self.h.store.publish_boot_version("a.bin", b"version-one")
        self.h.store.activate_boot_version(v1["version_id"])
        _o, offer1 = self.h.send(discover(MAC_A, 1))
        url1 = offer1.option(OPTION_BOOTFILE).decode()
        self.assertEqual(url1, self.settings.boot_url(v1["version_id"]))
        offered = str(offer1.yiaddr)

        v2 = self.h.store.publish_boot_version("b.bin", b"version-two")
        self.h.store.activate_boot_version(v2["version_id"])

        # The outstanding reservation still answers with the v1 URL.
        _o, ack = self.h.send(request(MAC_A, offered, 2))
        self.assertEqual(
            ack.option(OPTION_BOOTFILE),
            self.settings.boot_url(v1["version_id"]).encode(),
        )

        # A brand-new client pins v2.
        _o, offer2 = self.h.send(discover(MAC_B, 3))
        self.assertEqual(
            offer2.option(OPTION_BOOTFILE),
            self.settings.boot_url(v2["version_id"]).encode(),
        )
        pins = {lease["ip"]: lease["boot_version_id"]
                for lease in self.h.store.list_leases()}
        self.assertEqual(pins[offered], v1["version_id"])
        self.assertIn(v2["version_id"], pins.values())

    def test_retransmitted_discover_keeps_pinned_version(self) -> None:
        v1 = self.h.store.publish_boot_version("a.bin", b"one")
        self.h.store.activate_boot_version(v1["version_id"])
        _o, offer1 = self.h.send(discover(MAC_A, 1))
        v2 = self.h.store.publish_boot_version("b.bin", b"two")
        self.h.store.activate_boot_version(v2["version_id"])
        _o, offer2 = self.h.send(discover(MAC_A, 4))  # retransmission, same client
        self.assertEqual(
            offer2.option(OPTION_BOOTFILE),
            self.settings.boot_url(v1["version_id"]).encode(),
        )
        self.assertEqual(offer1.yiaddr, offer2.yiaddr)

    def test_delete_refused_while_referenced_then_unlinks_after_release(self) -> None:
        v1 = self.h.store.publish_boot_version("a.bin", b"one")
        self.h.store.activate_boot_version(v1["version_id"])
        self.h.send(discover(MAC_A, 1))
        # A newer version becomes current; v1 is no longer active but the
        # outstanding reservation still references it, so deletion is refused.
        v2 = self.h.store.publish_boot_version("b.bin", b"two")
        self.h.store.activate_boot_version(v2["version_id"])
        with self.assertRaises(ReferencedBootVersion):
            self.h.store.delete_boot_version(v1["version_id"])
        blob = self.h.store._blob_path(v1["version_id"])
        self.assertTrue(blob.exists())

        # Expire the offer; the next transaction purges it and runs GC hooks.
        self.clock.advance(self.settings.offer_ttl + 1)
        self.h.send(plain_discover(MAC_B, 2))
        result = self.h.store.delete_boot_version(v1["version_id"])
        self.assertTrue(result["deleted"])
        # Post-commit sweep removes the blob and its tombstone.
        self.assertFalse(blob.exists())
        self.assertIsNone(self.h.store.get_boot_version(v1["version_id"]))

    def test_active_version_cannot_be_deleted(self) -> None:
        v1 = self.h.store.publish_boot_version("a.bin", b"one")
        self.h.store.activate_boot_version(v1["version_id"])
        with self.assertRaises(ValueError):
            self.h.store.delete_boot_version(v1["version_id"])

    def test_expired_lease_releases_reference_for_gc(self) -> None:
        v1 = self.h.store.publish_boot_version("a.bin", b"one")
        self.h.store.activate_boot_version(v1["version_id"])
        _o, offer = self.h.send(discover(MAC_A, 1))
        self.h.send(request(MAC_A, str(offer.yiaddr), 2))
        v2 = self.h.store.publish_boot_version("b.bin", b"two")
        self.h.store.activate_boot_version(v2["version_id"])
        self.clock.advance(self.settings.lease_time + 1)
        # Purge happens inside the next write transaction.
        self.h.send(plain_discover(MAC_B, 3))
        self.h.store.delete_boot_version(v1["version_id"])
        self.assertFalse(self.h.store._blob_path(v1["version_id"]).exists())

    def test_declined_lease_keeps_reference_until_quarantine_ends(self) -> None:
        from app.dhcp.packet import DHCPDECLINE

        v1 = self.h.store.publish_boot_version("a.bin", b"one")
        self.h.store.activate_boot_version(v1["version_id"])
        _o, offer = self.h.send(discover(MAC_A, 1))
        ip = str(offer.yiaddr)
        decline = build_packet(
            op=1, xid=9, chaddr=mac_bytes(MAC_A), message_type=DHCPDECLINE,
            options={
                OPTION_CLIENT_ID: b"\x01" + mac_bytes(MAC_A),
                OPTION_REQUESTED_IP: ipaddress.IPv4Address(ip).packed,
                OPTION_SERVER_ID: ipaddress.IPv4Address(SERVER).packed,
            },
        )
        self.h.send(decline)
        v2 = self.h.store.publish_boot_version("b.bin", b"two")
        self.h.store.activate_boot_version(v2["version_id"])
        with self.assertRaises(ReferencedBootVersion):
            self.h.store.delete_boot_version(v1["version_id"])
        self.clock.advance(self.settings.decline_quarantine + 1)
        self.h.send(plain_discover(MAC_B, 4))
        self.h.store.delete_boot_version(v1["version_id"])
        self.assertFalse(self.h.store._blob_path(v1["version_id"]).exists())

    def test_publish_failure_keeps_previous_version(self) -> None:
        v1 = self.h.store.publish_boot_version("a.bin", b"one")
        self.h.store.activate_boot_version(v1["version_id"])
        self.h.store.inject_next_boot_commit_failure(1)
        with self.assertRaises(OSError):
            self.h.store.publish_boot_version("b.bin", b"two")

        # Current version is untouched and its blob stays readable.
        self.assertEqual(
            self.h.store.list_boot_versions()["current_version_id"],
            v1["version_id"],
        )
        self.assertEqual(
            self.h.store._blob_path(v1["version_id"]).read_bytes(), b"one"
        )
        # The failed version left no metadata row and no blob behind.
        self.assertEqual(len(self.h.store.list_boot_versions()["versions"]), 1)
        blobs = list(self.h.store.boot_dir.glob("*.bin"))
        self.assertEqual([p.name for p in blobs], [f"{v1['version_id']}.bin"])

        # Retry after the injected failure clears works normally.
        v2 = self.h.store.publish_boot_version("b.bin", b"two")
        self.h.store.activate_boot_version(v2["version_id"])
        self.assertEqual(
            self.h.store.list_boot_versions()["current_version_id"],
            v2["version_id"],
        )

    def test_lease_transactions_do_not_consume_boot_failure_injection(self) -> None:
        v1 = self.h.store.publish_boot_version("a.bin", b"one")
        self.h.store.activate_boot_version(v1["version_id"])
        self.h.store.inject_next_boot_commit_failure(1)
        # A normal lease transaction commits fine and must not spend the
        # boot-specific injection.
        _outcome, offer = self.h.send(plain_discover(MAC_A, 1))
        self.assertEqual(offer.message_type, DHCPOFFER)
        with self.assertRaises(OSError):
            self.h.store.publish_boot_version("b.bin", b"two")
        # The injection was consumed by the publish, so another one works.
        v2 = self.h.store.publish_boot_version("b.bin", b"two")
        self.assertEqual(len(v2["version_id"]), 32)

    def test_boot_version_survives_restart_with_pinned_lease(self) -> None:
        v1 = self.h.store.publish_boot_version("a.bin", b"durable-bytes")
        self.h.store.activate_boot_version(v1["version_id"])
        _o, offer = self.h.send(discover(MAC_A, 1))
        offered = str(offer.yiaddr)
        self.h.send(request(MAC_A, offered, 2))
        blob = self.h.store._blob_path(v1["version_id"])
        self.h.close()

        h2 = Harness(self.settings, self.clock)
        try:
            meta = h2.store.get_boot_version(v1["version_id"])
            self.assertIsNotNone(meta)
            self.assertEqual(blob.read_bytes(), b"durable-bytes")
            self.assertEqual(
                h2.store.list_boot_versions()["current_version_id"],
                v1["version_id"],
            )
            lease = h2.store.list_leases()[0]
            self.assertEqual(lease["boot_version_id"], v1["version_id"])
            # Renewal after restart still advertises the pinned version URL.
            _o, ack = h2.send(request(MAC_A, offered, 5))
            self.assertEqual(
                ack.option(OPTION_BOOTFILE),
                self.settings.boot_url(v1["version_id"]).encode(),
            )
        finally:
            h2.close()

    def test_restart_reconciles_orphan_blobs_and_staging_files(self) -> None:
        good = self.h.store.publish_boot_version("good.bin", b"good")
        boot_dir = self.h.store.boot_dir
        (boot_dir / "deadbeef.part").write_bytes(b"partial")
        (boot_dir / "deadbeef.bin").write_bytes(b"orphan")
        self.h.close()

        h2 = LeaseStore(self.settings, clock=self.clock)
        try:
            self.assertFalse((boot_dir / "deadbeef.part").exists())
            self.assertFalse((boot_dir / "deadbeef.bin").exists())
            self.assertTrue(h2._blob_path(good["version_id"]).exists())
        finally:
            h2.close()

    def test_restart_sweeps_committed_tombstone_left_by_a_crash(self) -> None:
        # Simulate a crash *after* the delete commit but *before* the
        # post-commit unlink: metadata row gone, tombstone + blob remain.
        import sqlite3

        v1 = self.h.store.publish_boot_version("a.bin", b"one")
        blob = self.h.store._blob_path(v1["version_id"])
        self.assertTrue(blob.exists())
        conn = sqlite3.connect(self.settings.db_path)
        conn.execute(
            "INSERT INTO boot_gc(version_id, filename, enqueued_at) VALUES (?, ?, ?)",
            (v1["version_id"], "a.bin", self.clock.now),
        )
        conn.execute(
            "DELETE FROM boot_versions WHERE version_id = ?", (v1["version_id"],)
        )
        conn.commit()
        conn.close()
        self.h.close()

        h2 = LeaseStore(self.settings, clock=self.clock)
        try:
            self.assertFalse(blob.exists(), "startup sweep must unlink the blob")
            self.assertIsNone(h2.get_boot_version(v1["version_id"]))
        finally:
            h2.close()

    def test_release_unblocks_garbage_collection(self) -> None:
        from app.dhcp.packet import DHCPRELEASE

        v1 = self.h.store.publish_boot_version("a.bin", b"one")
        self.h.store.activate_boot_version(v1["version_id"])
        _o, offer = self.h.send(discover(MAC_A, 1))
        ip = str(offer.yiaddr)
        self.h.send(request(MAC_A, ip, 2))
        v2 = self.h.store.publish_boot_version("b.bin", b"two")
        self.h.store.activate_boot_version(v2["version_id"])
        with self.assertRaises(ReferencedBootVersion):
            self.h.store.delete_boot_version(v1["version_id"])

        release_packet = build_packet(
            op=1, xid=3, chaddr=mac_bytes(MAC_A), message_type=DHCPRELEASE,
            ciaddr=ipaddress.IPv4Address(ip),
            options={
                OPTION_CLIENT_ID: b"\x01" + mac_bytes(MAC_A),
                OPTION_SERVER_ID: ipaddress.IPv4Address(SERVER).packed,
            },
        )
        self.h.send(release_packet)
        # The lease is gone; the same delete request now succeeds and its
        # post-commit sweep unlinks the blob immediately.
        result = self.h.store.delete_boot_version(v1["version_id"])
        self.assertTrue(result["deleted"])
        self.assertFalse(self.h.store._blob_path(v1["version_id"]).exists())

    def test_switch_and_delete_never_change_bytes_served_by_old_url(self) -> None:
        v1 = self.h.store.publish_boot_version("a.bin", b"AAAA")
        self.h.store.activate_boot_version(v1["version_id"])
        _o, offer = self.h.send(discover(MAC_A, 1))
        self.assertEqual(
            offer.option(OPTION_BOOTFILE),
            self.settings.boot_url(v1["version_id"]).encode(),
        )
        v2 = self.h.store.publish_boot_version("b.bin", b"BBBB")
        self.h.store.activate_boot_version(v2["version_id"])
        # The old version's blob path stays byte-identical while referenced,
        # regardless of how many newer versions are published.
        self.assertEqual(
            self.h.store._blob_path(v1["version_id"]).read_bytes(), b"AAAA"
        )
        self.assertEqual(
            self.h.store._blob_path(v2["version_id"]).read_bytes(), b"BBBB"
        )

    def test_concurrent_publish_switch_download_never_mixes_bytes(self) -> None:
        versions = {}
        for n in range(6):
            payload = bytes([n + 1]) * 512
            version = self.h.store.publish_boot_version(f"f{n}.bin", payload)
            versions[version["version_id"]] = payload
            self.h.store.activate_boot_version(version["version_id"])
        current = self.h.store.list_boot_versions()["current_version_id"]
        errors: list[BaseException] = []
        stop = threading.Event()

        def reader() -> None:
            try:
                while not stop.is_set():
                    for version_id, payload in list(versions.items()):
                        path = self.h.store._blob_path(version_id)
                        if path.exists():
                            assert path.read_bytes() == payload, "mixed/corrupt bytes"
            except BaseException as exc:  # pragma: no cover - failure detail
                errors.append(exc)

        def publisher() -> None:
            try:
                for n in range(6, 12):
                    payload = bytes([n + 1]) * 256
                    version = self.h.store.publish_boot_version(f"f{n}.bin", payload)
                    versions[version["version_id"]] = payload
                    self.h.store.activate_boot_version(version["version_id"])
                    time.sleep(0.002)
            except BaseException as exc:  # pragma: no cover - failure detail
                errors.append(exc)

        threads = [threading.Thread(target=reader) for _ in range(4)]
        pub = threading.Thread(target=publisher)
        threads.append(pub)
        [t.start() for t in threads]
        pub.join(timeout=15)
        stop.set()
        [t.join(timeout=10) for t in threads if t is not pub]
        self.assertEqual(errors, [])
        # Every surviving blob still matches its published content.
        for version_id, payload in versions.items():
            path = self.h.store._blob_path(version_id)
            if path.exists():
                self.assertEqual(path.read_bytes(), payload)
        self.assertIn(current, versions)

    def test_parallel_publishes_keep_distinct_intact_blobs(self) -> None:
        errors: list[BaseException] = []
        results: list[dict] = []
        barrier = threading.Barrier(8)
        lock = threading.Lock()

        def worker(n: int) -> None:
            payload = f"image-{n}".encode() * 10
            try:
                barrier.wait()
                version = self.h.store.publish_boot_version(
                    f"f{n}.bin", payload
                )
                with lock:
                    results.append(version)
            except BaseException as exc:  # pragma: no cover - failure detail
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(errors, [])
        ids = {v["version_id"] for v in results}
        self.assertEqual(len(ids), 8)
        for version in results:
            n = int(version["filename"][1:].split(".")[0])
            self.assertEqual(
                self.h.store._blob_path(version["version_id"]).read_bytes(),
                f"image-{n}".encode() * 10,
            )

    def test_oversized_and_empty_uploads_rejected(self) -> None:
        small_dir = tempfile.mkdtemp()
        tight = make_settings(small_dir, boot_max_bytes=16)
        h = Harness(tight)
        try:
            with self.assertRaises(ValueError):
                h.store.publish_boot_version("big.bin", b"x" * 17)
            with self.assertRaises(ValueError):
                h.store.publish_boot_version("empty.bin", b"")
        finally:
            h.close()


class WebBootTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.settings = make_settings(
            self.tmp.name, allow_failure_injection=True
        )
        self.app = create_app(self.settings)
        self.client = TestClient(self.app)
        self.client.__enter__()

    def tearDown(self) -> None:
        self.client.__exit__(None, None, None)
        self.tmp.cleanup()

    def _upload(self, filename: str, payload: bytes, activate: bool = True):
        response = self.client.post(
            "/api/boot/versions",
            files={"payload": (filename, io.BytesIO(payload), "application/octet-stream")},
            data={"filename": filename, "activate": "true" if activate else "false"},
        )
        return response

    def test_state_includes_boot_section(self) -> None:
        state = self.client.get("/api/state").json()
        self.assertIn("boot", state)
        self.assertIsNone(state["boot"]["current_version_id"])
        self.assertEqual(state["boot"]["versions"], [])

    def test_upload_download_and_verify_bytes(self) -> None:
        payload = b"PXE boot image \x00\x01\x02" * 50
        response = self._upload("pxe.img", payload)
        self.assertEqual(response.status_code, 200, response.text)
        version = response.json()
        self.assertTrue(version["is_current"])

        downloaded = self.client.get(version["url"])
        self.assertEqual(downloaded.status_code, 200)
        self.assertEqual(downloaded.content, payload)
        self.assertEqual(
            downloaded.headers["etag"].strip('"'),
            hashlib.sha256(payload).hexdigest(),
        )
        self.assertIn("immutable", downloaded.headers["cache-control"])
        self.assertEqual(
            downloaded.headers["x-boot-version-id"], version["version_id"]
        )
        # HEAD works too, returning no body.
        head = self.client.head(version["url"])
        self.assertEqual(head.status_code, 200)
        self.assertEqual(head.headers["content-length"], str(len(payload)))

    def test_unknown_version_returns_404(self) -> None:
        self.assertEqual(self.client.get("/boot/v/" + "f" * 32).status_code, 404)
        self.assertEqual(
            self.client.get("/api/boot/versions/" + "f" * 32).status_code, 404
        )

    def test_switch_and_delete_flow_over_http(self) -> None:
        v1 = self._upload("one.bin", b"one").json()
        v2 = self._upload("two.bin", b"two", activate=False).json()
        self.assertEqual(
            self.client.get("/api/boot/versions").json()["current_version_id"],
            v1["version_id"],
        )
        activated = self.client.post(
            f"/api/boot/versions/{v2['version_id']}/activate"
        )
        self.assertEqual(activated.status_code, 200)
        self.assertTrue(activated.json()["is_current"])
        # v1 remains byte-identical after the switch.
        self.assertEqual(self.client.get(v1["url"]).content, b"one")
        # Not referenced by any lease: deletable, blob swept post-commit.
        deleted = self.client.delete(f"/api/boot/versions/{v1['version_id']}")
        self.assertEqual(deleted.status_code, 200, deleted.text)
        self.assertEqual(self.client.get(v1["url"]).status_code, 404)
        # Active version cannot be deleted.
        refused = self.client.delete(f"/api/boot/versions/{v2['version_id']}")
        self.assertEqual(refused.status_code, 409)

    def test_delete_referenced_version_returns_409(self) -> None:
        v1 = self._upload("one.bin", b"one").json()
        discover_resp = self.client.post(
            "/api/simulate",
            json={"kind": "DISCOVER", "mac": MAC_A, "http_client": True},
        )
        self.assertEqual(discover_resp.status_code, 200)
        # v2 becomes current; v1 is non-active but still pinned by the lease.
        v2 = self._upload("two.bin", b"two").json()
        self.assertNotEqual(v1["version_id"], v2["version_id"])
        refused = self.client.delete(
            f"/api/boot/versions/{v1['version_id']}"
        )
        self.assertEqual(refused.status_code, 409)
        self.assertIn("referenced", refused.json()["detail"])

    def test_publish_failure_injection_keeps_old_version(self) -> None:
        v1 = self._upload("one.bin", b"one").json()
        injected = self.client.post(
            "/api/drill/inject-boot-publish-failure?count=1"
        )
        self.assertEqual(injected.status_code, 200)
        failed = self._upload("two.bin", b"two")
        self.assertEqual(failed.status_code, 500)
        self.assertIn("previous version kept", failed.json()["detail"])
        state = self.client.get("/api/boot/versions").json()
        self.assertEqual(state["current_version_id"], v1["version_id"])
        self.assertEqual(len(state["versions"]), 1)
        # Old bytes are still served; a retry succeeds.
        self.assertEqual(self.client.get(v1["url"]).content, b"one")
        v2 = self._upload("two.bin", b"two").json()
        self.assertEqual(
            self.client.get("/api/boot/versions").json()["current_version_id"],
            v2["version_id"],
        )

    def test_simulator_http_client_flag_sets_option_77_and_gets_67(self) -> None:
        version = self._upload("img.bin", b"img").json()
        response = self.client.post(
            "/api/simulate",
            json={"kind": "DISCOVER", "mac": MAC_A, "http_client": True},
        )
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()
        self.assertEqual(data["action"], "DHCPOFFER")
        # The datagram we sent carries the HTTPClient user class (option 77);
        # the server's OFFER answers with the boot URL in option 67.
        sent = parse_packet(bytes.fromhex(data["sent_hex"]))
        self.assertEqual(sent.option(OPTION_USER_CLASS), b"HTTPClient")
        options = data["reply"]["options"]
        self.assertEqual(options["67"], version["url"])

        # A plain client gets neither.
        plain = self.client.post(
            "/api/simulate",
            json={"kind": "DISCOVER", "mac": MAC_B, "http_client": False},
        ).json()
        self.assertNotIn("67", plain["reply"]["options"])

    def test_real_udp_offer_carries_boot_url_and_pins_lease(self) -> None:
        version = self._upload("img.bin", b"img-bytes").json()
        port = self.client.get("/api/health").json()["udp_port"]
        raw = udp_exchange(port, discover(MAC_A, 0x12345678))
        self.assertIsNotNone(raw)
        offer = parse_packet(raw)  # type: ignore[arg-type]
        self.assertEqual(offer.message_type, DHCPOFFER)
        self.assertEqual(
            offer.option(OPTION_BOOTFILE), version["url"].encode()
        )
        leases = self.client.get("/api/leases").json()["leases"]
        self.assertEqual(leases[0]["boot_version_id"], version["version_id"])

    def test_lease_table_exposes_boot_version_after_restart(self) -> None:
        version = self._upload("img.bin", b"img").json()
        self.client.post(
            "/api/simulate",
            json={"kind": "DISCOVER", "mac": MAC_A, "http_client": True},
        )
        db_path = self.settings.db_path
        boot_dir = self.settings.boot_directory
        self.client.__exit__(None, None, None)

        app2 = create_app(self.settings)
        client2 = TestClient(app2)
        client2.__enter__()
        try:
            leases = client2.get("/api/leases").json()["leases"]
            self.assertEqual(leases[0]["boot_version_id"], version["version_id"])
            self.assertEqual(
                client2.get(version["url"]).content, b"img"
            )
            self.assertTrue(Path(boot_dir).is_dir())
            self.assertTrue(Path(db_path).is_file())
        finally:
            client2.__exit__(None, None, None)


if __name__ == "__main__":
    unittest.main(verbosity=2)
