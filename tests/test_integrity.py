"""Tests for explicit SHA-256 file integrity baselines and comparisons."""

from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path

from linux_security_monitor.integrity import (
    BaselineExistsError,
    IntegrityError,
    build_baseline,
    compare_paths,
    load_baseline,
    scan_paths,
    write_baseline,
)


class IntegrityTests(unittest.TestCase):
    def test_baseline_creation_overwrite_protection_and_compare(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "docs"
            root.mkdir()
            keep = root / "keep.txt"
            change = root / "change.txt"
            remove = root / "remove.txt"
            keep.write_text("same", encoding="utf-8")
            change.write_text("v1", encoding="utf-8")
            remove.write_text("bye", encoding="utf-8")

            # Symlinks must not be followed.
            target = Path(tmp) / "outside.txt"
            target.write_text("outside", encoding="utf-8")
            link = root / "link.txt"
            os.symlink(target, link)

            baseline_path = Path(tmp) / "baseline.json"
            scan = scan_paths([root])
            doc = build_baseline(scan)
            saved = write_baseline(doc, baseline_path, overwrite=False)
            self.assertEqual(stat.S_IMODE(os.stat(saved).st_mode), 0o600)

            # Writing again without --overwrite must fail cleanly.
            with self.assertRaises(BaselineExistsError):
                write_baseline(doc, baseline_path, overwrite=False)

            # Mutate monitored files.
            change.write_text("v2", encoding="utf-8")
            remove.unlink()
            added = root / "added.txt"
            added.write_text("new", encoding="utf-8")

            comparison = compare_paths([root], baseline_path)
            diffs = comparison.roots[str(root.resolve())]
            self.assertEqual(diffs["added"], ["added.txt"])
            self.assertEqual(diffs["removed"], ["remove.txt"])
            self.assertEqual(diffs["changed"], ["change.txt"])
            self.assertIn("link.txt", comparison.skipped_now[str(root.resolve())])

            # Explicit overwrite succeeds.
            new_doc = build_baseline(scan_paths([root]))
            write_baseline(new_doc, baseline_path, overwrite=True)
            reloaded = load_baseline(baseline_path)
            self.assertIn("keep.txt", reloaded["roots"][0]["files"])

    def test_rejects_symlink_and_overlapping_roots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp) / "parent"
            child = parent / "child"
            child.mkdir(parents=True)

            with self.assertRaises(IntegrityError):
                scan_paths([parent, child])

            link_root = Path(tmp) / "link_dir"
            os.symlink(parent, link_root)
            with self.assertRaises(IntegrityError):
                scan_paths([link_root])

    def test_mismatched_roots_on_compare_raises_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dir_a = Path(tmp) / "a"
            dir_b = Path(tmp) / "b"
            dir_a.mkdir()
            dir_b.mkdir()
            (dir_a / "f.txt").write_text("1", encoding="utf-8")
            baseline_path = Path(tmp) / "baseline.json"
            write_baseline(build_baseline(scan_paths([dir_a])), baseline_path)

            with self.assertRaises(IntegrityError):
                compare_paths([dir_b], baseline_path)


if __name__ == "__main__":
    unittest.main()
