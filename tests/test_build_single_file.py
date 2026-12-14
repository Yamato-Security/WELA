"""Exercise the PowerShell data boundary before a generated script is run."""
from pathlib import Path
import tempfile
import unittest

from tools.build_single_file import embedded_text


class EmbeddedTextTests(unittest.TestCase):
    def test_here_string_terminators_in_multiline_csv(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rules.csv"
            for quote in ("'", "\u2018", "\u2019", "\u201a", "\u201b"):
                for newline in ("\n", "\r\n", "\r"):
                    with self.subTest(quote=quote, newline=newline):
                        # A quoted CSV field can span physical lines.
                        csv = f'Id,Note{newline}1,"first line{newline}{quote}@example"{newline}'
                        path.write_bytes(csv.encode("utf-8-sig"))
                        with self.assertRaisesRegex(ValueError, "rules.csv"):
                            embedded_text(path)

    def test_quotes_inside_a_line_are_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rules.csv"
            data = "Id,Note\n1,Don't change \u2018@example\u2019 or '@ in a field"
            path.write_bytes(data.encode("utf-8"))
            self.assertEqual(embedded_text(path), data)


if __name__ == "__main__":
    unittest.main()
