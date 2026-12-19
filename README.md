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

## Current Architecture

The application is currently centered around:

- `protocol.py` — main client/server application
- `protocols/<name>/protocol.asn` — ASN.1 protocol definition
- `protocols/<name>/data.json` — source of example data
- `protocols/<name>/type.txt` — ASN.1 type encoded on the wire
- Python ASN.1/BER library — used to compile the ASN.1 specification and encode/decode messages
- TCP sockets — transport the encoded messages
- logging — records ASN.1 objects and raw BER

The same Python program can operate as either a server or client. The server
selects a protocol per client connection, so it does not need to restart when
testing a different protocol:

    python protocol.py --server
    python protocol.py --client

The server listens on:

    127.0.0.1:9000

## Important Design Principle

The raw BER representation is an important part of this project's purpose and remains visible whenever messages are encoded or decoded.
The educational value of being able to see and understand the bytes is more important than hiding implementation details behind high-level abstractions.

Logs should make it possible to compare:

1. The application-level ASN.1 object
2. The raw BER hexadecimal representation

For example:

    ASN.1 object:

    Message:
        messageId = 42
        username = Jason
        active = TRUE

    BER:
        30 0F
            02 01 2A
            0C 05 4A 61 73 6F 6E
            01 01 FF

## ASN.1 Learning Goals

The project will (should ;) eventually demonstrate:

- SEQUENCE
- SET
- SEQUENCE OF
- SET OF
- INTEGER
- BOOLEAN
- OCTET STRING
- BIT STRING
- OBJECT IDENTIFIER
- ENUMERATED
- OPTIONAL
- DEFAULT
- CHOICE
- nested structures
- tagging
- context-specific tags
- APPLICATION tags
- IMPLICIT tagging
- EXPLICIT tagging

## BER Learning Goals

The project should eventually demonstrate:

- TLV (Tag-Length-Value)
- tag classes
- universal tags
- application tags
- context-specific tags
- private tags
- primitive encoding
- constructed encoding
- definite length
- short-form length
- long-form length
- indefinite length
- End-of-Contents
- high-tag-number form
- nested constructed values
- malformed/truncated BER messages

## Protocol / Transport Architecture

Keep the following concepts separate:

ASN.1:
Defines the abstract structure and types of the data.

BER:
Defines how the ASN.1 structure is encoded into bytes.

TCP:
Transports those encoded bytes.

The existing TCP framing is separate from the BER encoding. Do not
assume that the TCP framing header is part of the ASN.1/BER message.

## ASN.1 Specification

The ASN.1 definition is external to the Python source code.

The application should compile the ASN.1 specification using the
existing Python ASN.1 library and use the resulting specification
object for encoding and decoding.

## CLI

The application currently supports:

    python protocol.py --server
    python protocol.py --client

The client selects a protocol and may optionally request a record by ID:

    python protocol.py --client --protocol directory_v1 --id 42
    python protocol.py --client --protocol messages_v1 --all

Query metadata is separate from the BER payload. The selected protocol's
top-level type, recorded in `type.txt`, is encoded directly. There is no
required `GetRequest` or `GetResponse` ASN.1 type.

Future functionality may include:

    python protocol.py --inspect

Future changes may add protocol selection and protocol discovery.

Do not assume the future protocol-library architecture has already been implemented unless it exists in the codebase.
