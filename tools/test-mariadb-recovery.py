#!/usr/bin/env python3
"""Offline recovery admission tests; no Docker daemon or database required."""
import copy
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import mariadb_recovery as recovery


class RecoveryAdmission(unittest.TestCase):
    source = "a" * 64
    target = "b" * 64
    nonce = "c" * 32

    def descriptor(self):
        return [self.source, recovery.IMAGE,
                {recovery.LABEL: self.nonce, recovery.ROLE: "source"},
                [{"Type": "volume", "Destination": "/var/lib/mysql", "RW": True, "Name": "d" * 64}],
                {"3306/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18789"}]}]

    def validate(self, desc):
        return recovery.verify_descriptor(self.source, self.nonce, "source", "18789", desc)

    def test_exact_fixture_identity(self):
        self.assertEqual(self.validate(self.descriptor()), "d" * 64)

    def test_refuse_wrong_target_or_storage(self):
        for index, replacement in (
            (0, self.target), (1, "mariadb:latest"),
            (2, {recovery.LABEL: self.nonce, recovery.ROLE: "restore"}),
            (3, [{"Type": "bind", "Destination": "/var/lib/mysql", "RW": True, "Name": "d" * 64}]),
            (3, []),
            (3, [{"Type": "volume", "Destination": "/var/lib/mysql", "RW": True, "Name": "named-production"}]),
            (4, {"3306/tcp": [{"HostIp": "0.0.0.0", "HostPort": "18789"}]}),
            (4, {"3306/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18790"}]}),
        ):
            with self.subTest(index=index, replacement=replacement):
                desc = copy.deepcopy(self.descriptor())
                desc[index] = replacement
                with self.assertRaises(ValueError):
                    self.validate(desc)

    def test_non_hosted_refused_before_docker(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(recovery, "verify_container") as inspect:
            with self.assertRaises(RuntimeError), tempfile.TemporaryDirectory() as work:
                recovery.restore_database(Path(work), self.source, self.target, self.nonce, "18789", "18790")
            inspect.assert_not_called()

    def test_same_container_or_port_refused_before_docker(self):
        with patch.object(recovery, "hosted"), patch.object(recovery, "verify_container") as inspect:
            for cid, port in ((self.source, "18790"), (self.target, "18789")):
                with self.assertRaises(ValueError), tempfile.TemporaryDirectory() as work:
                    recovery.restore_database(Path(work), self.source, cid, self.nonce, "18789", port)
            inspect.assert_not_called()

    def test_shared_volume_refused_before_dump(self):
        with patch.object(recovery, "hosted"), patch.object(recovery, "verify_container", return_value="d"*64), patch.object(recovery.subprocess, "run") as run:
            with self.assertRaises(ValueError), tempfile.TemporaryDirectory() as work:
                recovery.restore_database(Path(work), self.source, self.target, self.nonce, "18789", "18790")
            run.assert_not_called()

    def test_nonempty_destination_refused_and_dump_removed(self):
        def simulated(*args, **kwargs):
            if "stdout" in kwargs and hasattr(kwargs["stdout"], "write"):
                kwargs["stdout"].write(b"synthetic sql")
                return None
            self.assertTrue(kwargs.get("capture_output"))
            return type("Result", (), {"stdout": "1\n"})()
        with patch.object(recovery, "hosted"), patch.object(recovery, "verify_container", side_effect=["d"*64, "e"*64, "e"*64]), patch.object(recovery.subprocess, "run", side_effect=simulated) as run:
            with tempfile.TemporaryDirectory() as work:
                with self.assertRaisesRegex(ValueError, "not empty"):
                    recovery.restore_database(Path(work), self.source, self.target, self.nonce, "18789", "18790")
                self.assertEqual(list(Path(work).iterdir()), [])
            self.assertEqual(run.call_count, 2)


    def test_successful_simulated_restore_and_private_dump_cleanup(self):
        def simulated(command, **kwargs):
            if "mariadb-dump" in command[-1]:
                self.assertEqual(command[2], self.source)
                self.assertEqual(os.fstat(kwargs["stdout"].fileno()).st_mode & 0o777, 0o600)
                kwargs["stdout"].write(b"synthetic sql")
                return None
            self.assertIn(self.target, command)
            if kwargs.get("capture_output"):
                return type("Result", (), {"stdout": "0\n"})()
            self.assertEqual(kwargs["stdin"].read(), b"synthetic sql")
            return None
        with patch.object(recovery, "hosted"), patch.object(recovery, "verify_container", side_effect=["d"*64, "e"*64, "e"*64]), patch.object(recovery.subprocess, "run", side_effect=simulated) as run:
            with tempfile.TemporaryDirectory() as work:
                recovery.restore_database(Path(work), self.source, self.target, self.nonce, "18789", "18790")
                self.assertEqual(list(Path(work).iterdir()), [])
            self.assertEqual(run.call_count, 3)

    def test_changed_destination_refused(self):
        def simulated(*args, **kwargs):
            kwargs["stdout"].write(b"synthetic sql")
        with patch.object(recovery, "hosted"), patch.object(recovery, "verify_container", side_effect=["d"*64, "e"*64, "f"*64]), patch.object(recovery.subprocess, "run", side_effect=simulated) as run:
            with tempfile.TemporaryDirectory() as work:
                with self.assertRaisesRegex(ValueError, "target changed"):
                    recovery.restore_database(Path(work), self.source, self.target, self.nonce, "18789", "18790")
                self.assertEqual(list(Path(work).iterdir()), [])
            self.assertEqual(run.call_count, 1)

    def test_empty_backup_refused(self):
        with patch.object(recovery, "hosted"), patch.object(recovery, "verify_container", side_effect=["d"*64, "e"*64]), patch.object(recovery.subprocess, "run") as run:
            with tempfile.TemporaryDirectory() as work:
                with self.assertRaisesRegex(ValueError, "backup size"):
                    recovery.restore_database(Path(work), self.source, self.target, self.nonce, "18789", "18790")
                self.assertEqual(list(Path(work).iterdir()), [])
            self.assertEqual(run.call_count, 1)


if __name__ == "__main__":
    unittest.main()
