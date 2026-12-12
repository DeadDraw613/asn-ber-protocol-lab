```
  ___   _____ _   _  __      ______ ___________
 / _ \ /  ___| \ | |/  |     | ___ \  ___| ___ \
/ /_\ \\ `--.|  \| |`| | ___ | |_/ / |__ | |_/ /
|  _  | `--. \ . ` | | ||___|| ___ \  __||    /
| | | |/\__/ / |\  |_| |_    | |_/ / |___| |\ \
\_| |_/\____/\_| \_/\___/    \____/\____/\_| \_|

```

Test application to play with ASN (Abstract Syntax Notation), and BER (Basic Encoding Rules).

## Project Purpose

This project is a Python-based learning and testing environment for ASN.1, BER encoding/decoding, TCP communication, and Wireshark analysis.

The primary goal is to develop practical understanding of ASN.1 and BER, including the ability to manually inspect and interpret BER-encoded hexadecimal data captured from TCP traffic.

This is an educational protocol laboratory, not a production application.

---

```
ASN.1 BER protocol lab

usage: protocol.py [-h] (-s | -c | -l | -d PROTO) [-p PROTO] [-i ID | -a]

options:
-h, --help show this help message and exit
-s, --server Run as TCP server
-c, --client Run as TCP client
-l, --list-protocols List discovered protocol names
-d, --desc PROTO Print the ASN.1 schema for the specified protocol
-p, --protocol PROTO Protocol directory name beneath protocols/ (client only)
-i, --id ID Record ID to request
-a, --all Request all records instead of a single record
```
