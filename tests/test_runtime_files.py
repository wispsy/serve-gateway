"""Protected bounded receipts and ownership-preserving cleanup."""

import json
from pathlib import Path
import tempfile
import unittest

from serve_gateway.runtime_files import remove_receipts, write_receipt


class ReceiptTests(unittest.TestCase):
    def test_atomic_private_replacement_and_cleanup_preserves_other_owners(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / 'ready'
            identity = write_receipt(path, {'pid': 123, 'ready': True})
            self.assertEqual(json.loads(path.read_bytes()), {'pid': 123, 'ready': True})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            replacement = root / 'replacement'
            replacement.write_text('preserve')
            replacement.replace(path)
            remove_receipts({path: identity})
            self.assertEqual(path.read_text(), 'preserve')
            path.chmod(0o600)
            identity = write_receipt(path, {'ready': False})
            remove_receipts({path: identity})
            self.assertFalse(path.exists())

    def test_public_symlink_oversize_and_nonfinite_receipts_are_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / 'ready'
            path.write_text('preserve')
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                write_receipt(path, {})
            alias = root / 'alias'
            alias.symlink_to(path)
            with self.assertRaises(ValueError):
                write_receipt(alias, {})
            path.chmod(0o600)
            for value in ({'large': 'x' * 4096}, {'time': float('nan')}):
                with self.assertRaises(ValueError):
                    write_receipt(path, value)
            self.assertEqual(path.read_text(), 'preserve')
            root.chmod(0o755)
            with self.assertRaises(ValueError):
                write_receipt(path, {})
            root.chmod(0o700)
