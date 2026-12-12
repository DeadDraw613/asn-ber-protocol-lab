# ASN.1 / BER Test Lab — Copilot Instructions

## Project Purpose

This project is a Python-based learning and testing environment for ASN.1, BER encoding/decoding, TCP communication, and Wireshark analysis.

The primary goal is to develop practical understanding of ASN.1 and BER, including the ability to manually inspect and interpret BER-encoded hexadecimal data captured from TCP traffic.

This is an educational protocol laboratory, not a production application.

## Current Architecture

The application is currently centered around:

- `protocol.py` — main client/server application
- `protocols/<name>/protocol.asn` — ASN.1 protocol definition
- `protocols/<name>/data.json` — source of example data
- `protocols/<name>/type.txt` — ASN.1 type encoded on the wire
- Python ASN.1/BER library — used to compile the ASN.1 specification and encode/decode messages
- TCP sockets — transport the encoded messages
- logging — records ASN.1 objects and raw BER
- Wireshark — used externally to capture and analyze TCP traffic

The same Python program can operate as either a server or client. The server
selects a protocol per client connection, so it does not need to restart when
testing a different protocol:

    python protocol.py --server
    python protocol.py --client

The server listens on:

    127.0.0.1:9000

## Important Design Principle

NEVER hide the BER encoding.

The raw BER representation is an important part of this project's purpose and should remain visible whenever messages are encoded or decoded.

Logs should make it possible to compare:

1. The application-level ASN.1 object
2. The raw BER hexadecimal representation
3. The bytes observed in Wireshark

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

Do not replace raw BER with a higher-level representation.

## ASN.1 Learning Goals

The project should eventually demonstrate:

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

Application:
Consumes the decoded structured data.

Do not unnecessarily combine these responsibilities.

The existing TCP framing is separate from the BER encoding. Do not
assume that the TCP framing header is part of the ASN.1/BER message.

## ASN.1 Specification

The ASN.1 definition is external to the Python source code.

Do not unnecessarily hard-code ASN.1 structures in Python when they
can be represented in a protocol directory's `protocol.asn` file.

The application should compile the ASN.1 specification using the
existing Python ASN.1 library and use the resulting specification
object for encoding and decoding.

Existing functions such as:

- `run_server(asn1_spec)`
- `run_client(asn1_spec)`
- `encode_message(...)`
- `decode_message(...)`

should preserve the separation between protocol loading and
ASN.1/BER processing.

## Development Guidelines

Before modifying code:

1. Inspect the existing implementation.
2. Understand how data currently flows through the application.
3. Preserve working functionality.
4. Prefer small, incremental changes.
5. Avoid unnecessary rewrites or abstractions.
6. Keep the code readable for someone learning Python networking and ASN.1/BER.
7. Explain significant architectural changes.

Do not introduce a framework or dependency when a simple Python solution is sufficient.

## Testing Philosophy

Testing should include both successful and deliberately unsuccessful cases.

Where practical, tests should allow us to:

- capture TCP traffic in Wireshark
- use Follow TCP Stream
- inspect raw hexadecimal data
- manually decode BER TLV structures
- compare the transmitted bytes with the application's BER log
- deliberately modify or corrupt messages
- observe decoder failures

The educational value of being able to see and understand the bytes is more important than hiding implementation details behind high-level abstractions.

## Shutdown Behavior

The server should be able to shut down cleanly with Ctrl-C.

The server may use a socket timeout to avoid remaining indefinitely blocked in `accept()`.

Do not remove this behavior when modifying the server.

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

## Change Management

When implementing a new feature:

- preserve existing client/server behavior unless the change specifically requires otherwise
- keep changes focused
- do not modify unrelated functionality
- identify files that will be changed before making large changes
- explain any breaking changes
- recommend a test procedure after implementation

When uncertain about an architectural decision, explain the options and trade-offs rather than silently choosing a complex solution.

## Primary Learning Objective

The project is intended to build practical understanding of how:

    ASN.1 schema
        ↓
    BER encoding
        ↓
    TCP transport
        ↓
    captured network bytes
        ↓
    BER decoding
        ↓
    ASN.1/application object

relate to one another.

Maintain this separation when designing new functionality.
