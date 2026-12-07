import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import patch_setupcompat


class PatcherUnitTests(unittest.TestCase):
    def test_resolve_missing_target_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            patch_setupcompat._resolve_target_dll(Path("nonexistent_setupcompat.dll"))

    def test_resolve_directory_finds_sources_dll(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dll = root / "sources" / "setupcompat.dll"
            dll.parent.mkdir(parents=True)
            dll.write_bytes(b"MZ")
            self.assertEqual(patch_setupcompat._resolve_target_dll(root), dll)


if __name__ == "__main__":
    unittest.main()
