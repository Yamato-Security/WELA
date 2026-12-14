#!/usr/bin/env python3
"""Build a single-file WELA.ps1 that carries the config files WELA reads.

The repository keeps WELA.ps1 and config/ separate so that rule updates stay
readable. Release automation runs this script to replace the
`$WelaEmbeddedConfig = @{}` line in WELA.ps1 with single-quoted here-strings.

The data stays plain text. Compressed, Base64-encoded data would be smaller but
looks like obfuscated PowerShell and matches common detection rules.

Usage:
  python tools/build_single_file.py [--output dist/WELA.ps1]
"""
import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MARKER = "$WelaEmbeddedConfig = @{}"
# PowerShell also treats U+2018 through U+201B as single quotes.
HERE_STRING_ENDS = ("'@", "\u2018@", "\u2019@", "\u201a@", "\u201b@")
# The config files that WELA.ps1 reads at run time. update-rules also downloads
# eid_subcategory_mapping.csv, but WELA.ps1 doesn't read it.
FILES = [
    "baselines.json",
    "security_rules.json",
    "audit_sacl_targets.json",
    "audit_sacl_rules.csv",
]


def unique_keys(pairs):
    """Refuse duplicate JSON keys, which a round trip would silently merge."""
    keys = [key for key, _ in pairs]
    duplicates = sorted({key for key in keys if keys.count(key) > 1})
    if duplicates:
        raise ValueError(f"duplicate JSON keys: {', '.join(duplicates)}")
    return dict(pairs)


def embedded_text(path):
    text = path.read_text(encoding="utf-8-sig").replace("\r\n", "\n")
    if path.suffix == ".json":
        data = json.loads(text, object_pairs_hook=unique_keys)
        text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    text = text.rstrip("\n")
    # Check physical lines, including newlines inside a quoted CSV field.
    for number, line in enumerate(text.split("\n"), 1):
        if line.startswith(HERE_STRING_ENDS):
            raise ValueError(f"{path.name}:{number}: PowerShell here-string terminator in data")
    return text


def build(source, config):
    script = source.read_text(encoding="utf-8-sig")
    lines = script.split("\n")
    matches = [i for i, line in enumerate(lines) if line == MARKER]
    if len(matches) != 1:
        raise ValueError(f"expected exactly one '{MARKER}' line in {source}, found {len(matches)}")
    block = ["$WelaEmbeddedConfig = @{"]
    for name in FILES:
        block += [f"'{name}' = @'", embedded_text(config / name), "'@"]
    block.append("}")
    lines[matches[0]:matches[0] + 1] = block
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", type=pathlib.Path, default=ROOT / "WELA.ps1")
    parser.add_argument("--config", type=pathlib.Path, default=ROOT / "config")
    parser.add_argument("--output", type=pathlib.Path, default=ROOT / "dist" / "WELA.ps1")
    args = parser.parse_args()
    if args.output.resolve() == args.source.resolve():
        parser.error("--output must not overwrite the source script")
    text = build(args.source, args.config)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    # Windows PowerShell 5.1 reads a script without a BOM as ANSI.
    args.output.write_bytes(b"\xef\xbb\xbf" + text.encode("utf-8"))
    print(f"Wrote {args.output} ({args.output.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
