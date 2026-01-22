# Hash Identifier

Identify likely hash types based on length and format.

**More cybersecurity tools at [Entry To Cyber](https://entrytocyber.com)**

Tool page: https://entrytocyber.com/tools/hash-identifier/

---

## Features

- Identify common hashes by length and pattern
- Detect hash prefixes (bcrypt, crypt formats)
- Search by hash name or notes
- JSON output for scripting
- Quick list of known hash types

## Installation

```bash
git clone https://github.com/soufnow/hash-identifier.git
cd hash-identifier
```

No dependencies - Python 3.6+ only.

## Usage

### Identify a Hash

```bash
python hash_identifier.py 5d41402abc4b2a76b9719d911017c592
python hash_identifier.py "$2b$12$1xV9uZQ4Z9o3Z2j9pG7q2e8dNwz8ZV1X1tUS0QJQm3Q5p5vGqWQ5C"
```

### Search by Text

```bash
python hash_identifier.py -s sha
python hash_identifier.py "Windows"
```

### List Hash Types

```bash
python hash_identifier.py --list
```

### JSON Output

```bash
python hash_identifier.py 5d41402abc4b2a76b9719d911017c592 -j
```

## Example Output

```
========================================================================
            HASH IDENTIFIER
========================================================================
Hash Type              Length   Notes
--------------------------------------
MD5                    32       32 hex characters
NTLM                   32       Same length as MD5; Windows NT hash
LM                     32       Uppercase hex; legacy Windows hash

More tools: https://entrytocyber.com
========================================================================
```

## Options

| Flag | Description |
|------|-------------|
| `-s, --search` | Search by hash name or notes |
| `--list` | List known hash types |
| `-j, --json` | JSON output |
| `-q, --quiet` | Output rows only |

## Author

**Soufiane Taoufik** - [entrytocyber.com](https://entrytocyber.com)

## License

MIT License
