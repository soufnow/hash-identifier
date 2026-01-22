"""
Hash Identifier - Identify likely hash types from a given hash string.
"""

import argparse
import json
import re
import sys
from typing import Dict, List


HASH_TYPES: List[Dict[str, object]] = [
    {
        "name": "MD5",
        "length": 32,
        "pattern": r"^[a-fA-F0-9]{32}$",
        "notes": "32 hex characters",
    },
    {
        "name": "NTLM",
        "length": 32,
        "pattern": r"^[a-fA-F0-9]{32}$",
        "notes": "Same length as MD5; Windows NT hash",
    },
    {
        "name": "LM",
        "length": 32,
        "pattern": r"^[A-F0-9]{32}$",
        "notes": "Uppercase hex; legacy Windows hash",
    },
    {
        "name": "SHA1",
        "length": 40,
        "pattern": r"^[a-fA-F0-9]{40}$",
        "notes": "40 hex characters",
    },
    {
        "name": "SHA224",
        "length": 56,
        "pattern": r"^[a-fA-F0-9]{56}$",
        "notes": "56 hex characters",
    },
    {
        "name": "SHA256",
        "length": 64,
        "pattern": r"^[a-fA-F0-9]{64}$",
        "notes": "64 hex characters",
    },
    {
        "name": "SHA384",
        "length": 96,
        "pattern": r"^[a-fA-F0-9]{96}$",
        "notes": "96 hex characters",
    },
    {
        "name": "SHA512",
        "length": 128,
        "pattern": r"^[a-fA-F0-9]{128}$",
        "notes": "128 hex characters",
    },
    {
        "name": "RIPEMD-160",
        "length": 40,
        "pattern": r"^[a-fA-F0-9]{40}$",
        "notes": "40 hex characters",
    },
    {
        "name": "bcrypt",
        "length": 60,
        "pattern": r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$",
        "notes": "$2a$, $2b$, or $2y$ prefix",
    },
    {
        "name": "MD5 crypt",
        "length": None,
        "pattern": r"^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$",
        "notes": "$1$ prefix",
    },
    {
        "name": "SHA256 crypt",
        "length": None,
        "pattern": r"^\$5\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}$",
        "notes": "$5$ prefix",
    },
    {
        "name": "SHA512 crypt",
        "length": None,
        "pattern": r"^\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$",
        "notes": "$6$ prefix",
    },
    {
        "name": "APR1 (Apache MD5)",
        "length": None,
        "pattern": r"^\$apr1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$",
        "notes": "$apr1$ prefix",
    },
    {
        "name": "CRC32",
        "length": 8,
        "pattern": r"^[a-fA-F0-9]{8}$",
        "notes": "8 hex characters",
    },
]


def lookup_by_hash(value: str) -> List[Dict[str, object]]:
    candidates = []
    for entry in HASH_TYPES:
        if re.match(entry["pattern"], value):
            candidates.append(entry)
    return candidates


def lookup_by_text(query: str) -> List[Dict[str, object]]:
    needle = query.lower()
    return [
        entry
        for entry in HASH_TYPES
        if needle in entry["name"].lower() or needle in entry["notes"].lower()
    ]


def print_table(rows: List[Dict[str, object]], quiet: bool = False) -> None:
    if not quiet:
        print("=" * 72)
        print("            HASH IDENTIFIER")
        print("=" * 72)

    if not rows:
        print("No matches found.")
        if not quiet:
            print("\nMore tools: https://entrytocyber.com")
            print("=" * 72)
        return

    header = f"{'Hash Type':<22} {'Length':<8} {'Notes'}"
    print(header)
    print("-" * len(header))
    for entry in rows:
        length = str(entry["length"]) if entry["length"] is not None else "var"
        line = f"{entry['name']:<22} {length:<8} {entry['notes']}"
        print(line)

    if not quiet:
        print("\nMore tools: https://entrytocyber.com")
        print("=" * 72)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Hash Identifier - Identify hash types by length and format."
    )
    parser.add_argument("query", nargs="?", help="Hash value or search text")
    parser.add_argument("-s", "--search", help="Search by hash name or notes")
    parser.add_argument("--list", action="store_true", help="List known hash types")
    parser.add_argument("-j", "--json", action="store_true", help="Output JSON")
    parser.add_argument("-q", "--quiet", action="store_true", help="Output rows only")

    args = parser.parse_args()

    if args.list:
        rows = HASH_TYPES
    else:
        if args.query and not args.search:
            if len(args.query) < 3:
                print("Error: Hash value too short.", file=sys.stderr)
                return 1
            rows = lookup_by_hash(args.query.strip())
            if not rows:
                rows = lookup_by_text(args.query)
        elif args.search:
            rows = lookup_by_text(args.search)
        else:
            parser.print_help()
            return 1

    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        print_table(rows, quiet=args.quiet)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
