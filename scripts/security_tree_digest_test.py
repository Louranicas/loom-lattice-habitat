#!/usr/bin/env python3
"""Adversarial tests for security_tree_digest.py."""

from pathlib import Path
import tempfile
import unittest
from unittest import mock

import security_tree_digest as subject


class SecurityTreeDigestTests(unittest.TestCase):
    def root(self) -> Path:
        root = Path(tempfile.mkdtemp(prefix="security-tree-digest-test-"))
        (root / "crates").mkdir()
        return root

    def test_digest_is_independent_of_creation_order(self) -> None:
        left = self.root()
        right = self.root()
        (left / "crates" / "a.rs").write_text("a", encoding="utf-8")
        (left / "crates" / "b.rs").write_text("b", encoding="utf-8")
        (right / "crates" / "b.rs").write_text("b", encoding="utf-8")
        (right / "crates" / "a.rs").write_text("a", encoding="utf-8")
        self.assertEqual(subject.digest_tree(left), subject.digest_tree(right))

    def test_security_file_mutation_changes_the_digest(self) -> None:
        root = self.root()
        path = root / "crates" / "lib.rs"
        path.write_text("before", encoding="utf-8")
        before = subject.digest_tree(root)
        path.write_text("after", encoding="utf-8")
        self.assertNotEqual(before, subject.digest_tree(root))

    def test_cargo_configuration_is_part_of_the_digest(self) -> None:
        root = self.root()
        cargo = root / ".cargo"
        cargo.mkdir()
        config = cargo / "config.toml"
        config.write_text("[build]\ntarget-dir = 'one'\n", encoding="utf-8")
        before = subject.digest_tree(root)
        config.write_text("[build]\ntarget-dir = 'two'\n", encoding="utf-8")
        self.assertNotEqual(before, subject.digest_tree(root))

    def test_receipt_artifacts_are_excluded(self) -> None:
        root = self.root()
        receipts = root / "gates" / "receipts"
        receipts.mkdir(parents=True)
        before = subject.digest_tree(root)
        (receipts / "receipt.json").write_text("mutable receipt", encoding="utf-8")
        self.assertEqual(before, subject.digest_tree(root))

    def test_symlinked_leaf_is_refused(self) -> None:
        root = self.root()
        decoy = root / "decoy"
        decoy.write_text("secret", encoding="utf-8")
        (root / "crates" / "lib.rs").symlink_to(decoy)
        with self.assertRaises(RuntimeError):
            subject.digest_tree(root)

    def test_file_over_bound_is_refused(self) -> None:
        root = self.root()
        path = root / "crates" / "lib.rs"
        path.write_bytes(b"abcd")
        original = subject.MAX_FILE_BYTES
        subject.MAX_FILE_BYTES = 3
        try:
            with self.assertRaises(RuntimeError):
                subject.digest_tree(root)
        finally:
            subject.MAX_FILE_BYTES = original

    def test_directory_membership_change_during_hashing_is_refused(self) -> None:
        root = self.root()
        (root / "crates" / "lib.rs").write_text("stable", encoding="utf-8")
        real_listdir = subject.os.listdir
        calls = 0

        def racing_listdir(fd: int) -> list[str]:
            nonlocal calls
            calls += 1
            if calls == 3:
                (root / "crates" / "injected.rs").write_text("late", encoding="utf-8")
            return real_listdir(fd)

        with mock.patch.object(subject.os, "listdir", side_effect=racing_listdir):
            with self.assertRaisesRegex(RuntimeError, "directory changed"):
                subject.digest_tree(root)

    def test_directory_depth_over_bound_is_refused(self) -> None:
        root = self.root()
        (root / "crates" / "nested").mkdir()
        original = subject.MAX_DEPTH
        subject.MAX_DEPTH = 0
        try:
            with self.assertRaisesRegex(RuntimeError, "depth limit"):
                subject.digest_tree(root)
        finally:
            subject.MAX_DEPTH = original

    def test_entry_count_over_bound_is_refused(self) -> None:
        root = self.root()
        (root / "crates" / "lib.rs").write_text("one", encoding="utf-8")
        original = subject.MAX_ENTRIES
        subject.MAX_ENTRIES = 1
        try:
            with self.assertRaisesRegex(RuntimeError, "entry limit"):
                subject.digest_tree(root)
        finally:
            subject.MAX_ENTRIES = original


if __name__ == "__main__":
    unittest.main()
