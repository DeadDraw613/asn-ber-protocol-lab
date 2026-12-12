import argparse
import json
import logging
import socket
import struct
from dataclasses import dataclass
from pathlib import Path

import asn1tools

# ============================================================
# Banner Art and Output colors
# ============================================================

art = r'''
  ___   _____ _   _  __      ______ ___________ 
 / _ \ /  ___| \ | |/  |     | ___ \  ___| ___ \
/ /_\ \\ `--.|  \| |`| | ___ | |_/ / |__ | |_/ /
|  _  | `--. \ . ` | | ||___|| ___ \  __||    / 
| | | |/\__/ / |\  |_| |_    | |_/ / |___| |\ \ 
\_| |_/\____/\_| \_/\___/    \____/\____/\_| \_|

ASN.1/BER Protocol Playground
--help for usage instructions
'''

COLORS = {
    "yellow": "\033[93m",
    "white": "\033[97m",
    "cyan": "\033[96m",
    "reset": "\033[0m",
}

# ============================================================
# Configuration
# ============================================================

HOST = "127.0.0.1"
PORT = 9000

BASE_DIR = Path(__file__).resolve().parent
PROTOCOLS_DIR = BASE_DIR / "protocols"
LOG_DIR = BASE_DIR / "logs"
LOG_FILE = LOG_DIR / "protocol.log"

@dataclass(frozen=True)
class ProtocolDefinition:
    name: str
    directory: Path

    @property
    def asn_file(self):
        return self.directory / "protocol.asn"

    @property
    def data_file(self):
        data_file = self.directory / "data.json"
        if not data_file.is_file():
            raise FileNotFoundError(
                f"JSON data file not found: {data_file}"
            )
        return data_file

    @property
    def type_file(self):
        type_file = self.directory / "type.txt"
        if not type_file.is_file():
            raise FileNotFoundError(f"Top-level type file not found: {type_file}")
        return type_file

def discover_protocols():
    """Discover protocol directories beneath the protocols directory."""

    if not PROTOCOLS_DIR.is_dir():
        return []

    return sorted(
        path.name for path in PROTOCOLS_DIR.iterdir()
        if path.is_dir()
    )

def get_protocol_features(protocol_name):
    """Read the ASN.1/BER features documented by a protocol."""

    features_file = PROTOCOLS_DIR / protocol_name / "features.txt"
    if not features_file.is_file():
        return "features not documented"

    return features_file.read_text(encoding="utf-8").strip()

def get_protocol_definition(protocol_name):
    """Resolve a discovered protocol to its schema and test-data directory."""

    if protocol_name not in discover_protocols():
        available = ", ".join(discover_protocols()) or "none"
        raise ValueError(
            f"Unknown protocol '{protocol_name}'. Available protocols: {available}"
        )

    definition = ProtocolDefinition(
        name=protocol_name,
        directory=PROTOCOLS_DIR / protocol_name,
    )

    if not definition.asn_file.is_file():
        raise FileNotFoundError(
            f"ASN.1 schema not found: {definition.asn_file}"
        )

    definition.data_file
    definition.type_file
    return definition

# ============================================================
# Logging
# ============================================================

def setup_logging():
    LOG_DIR.mkdir(exist_ok=True)

    logging.basicConfig(
        filename=LOG_FILE,
        level=logging.INFO,
        format="%(asctime)s\n%(message)s\n",
    )

def log_message(message, color="cyan"):
    print(f"{COLORS[color]}{message}{COLORS['reset']}")
    logging.info(message)

# ============================================================
# ASN.1 / BER
# ============================================================

def load_asn1_schema(asn_file):
    """
    Load protocol.asn and compile it using BER.
    """

    log_message(
        f"Loading ASN.1 schema:\n"
        f"  {asn_file}"
    )

    return asn1tools.compile_files(
        str(asn_file),
        codec="ber"
    )

def encode_message(asn1_spec, message_type, data):
    """
    Encode a Python dictionary using the ASN.1 definition
    and BER encoding rules.
    """

    asn1_type = asn1_spec.types[message_type]._type
    data = normalize_json_data(data, asn1_type)

    encoded = asn1_spec.encode(
        message_type,
        data
    )

    return bytes(encoded)

def normalize_json_data(data, asn1_type):
    """Convert natural JSON structures to asn1tools Python values."""

    if asn1_type.type_name == "OCTET STRING":
        if isinstance(data, dict) and "text" in data:
            return data["text"].encode("utf-8")
        if isinstance(data, dict) and "hex" in data:
            return bytes.fromhex(data["hex"])
        return data

    if asn1_type.type_name == "CHOICE":
        if not isinstance(data, dict) or len(data) != 1:
            return data
        choice_name, choice_value = next(iter(data.items()))
        choice_type = asn1_type.name_to_member[choice_name]
        return choice_name, normalize_json_data(choice_value, choice_type)

    if asn1_type.type_name == "SEQUENCE OF":
        return [
            normalize_json_data(item, asn1_type.element_type)
            for item in data
        ]

    if hasattr(asn1_type, "root_members") and isinstance(data, dict):
        normalized = dict(data)
        for member in asn1_type.root_members:
            if member.name in normalized:
                normalized[member.name] = normalize_json_data(
                    normalized[member.name],
                    member
                )
        return normalized

    return data

def decode_message(asn1_spec, message_type, data):
    """
    Decode BER bytes into a Python data structure.
    """

    return asn1_spec.decode(
        message_type,
        data
    )

# ============================================================
# BER Display
# ============================================================

def format_hex(data):
    """
    Simple hex display.

    Later we can replace/extend this with a proper BER TLV
    pretty-printer that recursively displays the structure.
    """

    return " ".join(f"{byte:02X}" for byte in data)

def log_encoded_message(
    direction,
    message_type,
    asn1_object,
    encoded_data
):
    """
    Log both the logical ASN.1 object and the actual BER bytes.

    This is intentionally verbose because one of the goals of
    this lab is to never hide the encoded data.
    """

    lines = []

    # print(f"{COLORS['white']}{'=' * 60}{COLORS['reset']}")
    lines.append("")
    lines.append(f"{direction}: {message_type}")
    lines.append("")
    lines.append("ASN.1 object:")
    lines.append("")

    lines.append(f"    {asn1_object}")

    lines.append("")
    lines.append("BER:")
    lines.append("")

    lines.append(
        f"    {format_hex(encoded_data)}"
    )

    log_message("\n".join(lines), "yellow")
    # log_message('=' * 60, "white")

# ============================================================
# TCP Framing
# ============================================================

def send_message(sock, encoded_data):
    """
    Send a BER message over TCP.
    TCP is a byte stream and does NOT preserve message boundaries.
    We therefore add a 4-byte network-order length prefix:
        [ 4 byte message length ][ BER message ]
    The BER payload itself remains untouched.

    This framing is outside ASN.1/BER and exists only to make
    message boundaries explicit for our lab protocol.
    """

    length = len(encoded_data)
    header = struct.pack("!I", length)
    sock.sendall(header + encoded_data)

def receive_exact(sock, length):
    """
    Receive exactly 'length' bytes from a TCP stream.
    """
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise ConnectionError(
                "Connection closed before all data was received."
            )
        data += chunk
    return data

def receive_message(sock):
    """
    Receive one framed BER message.
    """
    header = receive_exact(sock, 4)
    message_length = struct.unpack("!I", header)[0]
    return receive_exact(sock,message_length)

# ============================================================
# Data Access
# ============================================================

def load_json_data(data_file):
    """Load JSON data matching the structure expected by the ASN.1 schema."""

    with open(data_file, encoding="utf-8") as data_stream:
        return json.load(data_stream)

def load_top_level_type(protocol_definition):
    """Read the ASN.1 type that is encoded on the wire."""

    type_name = protocol_definition.type_file.read_text(encoding="utf-8").strip()
    if not type_name:
        raise ValueError(f"Top-level type file is empty: {protocol_definition.type_file}")
    return type_name

def select_data(data, asn1_spec, message_type, record_id=None):
    """Apply optional ID filtering to collection data."""

    asn1_type = asn1_spec.types[message_type]._type
    if asn1_type.type_name != "SEQUENCE OF":
        if record_id is not None:
            raise ValueError(f"--id is not supported for top-level type '{message_type}'.")
        return data

    if not isinstance(data, list):
        raise ValueError("A SEQUENCE OF top-level type requires a JSON list.")

    if record_id is None:
        return data

    record_type = asn1_type.element_type
    integer_fields = [
        field for field in record_type.root_members
        if field.type_name == "INTEGER"
    ]
    if not integer_fields:
        raise ValueError("The collection element must contain an INTEGER field for --id.")

    identifier_name = integer_fields[0].name
    return [record for record in data if record.get(identifier_name) == record_id]

# ============================================================
# Server
# ============================================================

def run_server():

    log_message(
        f"Starting server on {HOST}:{PORT}"
    )

    with socket.socket( socket.AF_INET, socket.SOCK_STREAM) as server_socket:

        server_socket.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_REUSEADDR,
            1
        )

        server_socket.bind((HOST, PORT))
        server_socket.listen()
        server_socket.settimeout(1.0)

        log_message(
            "Server listening..."
        )

        try:
            while True:
                try:
                    connection, address = server_socket.accept()
                except TimeoutError:
                    continue
                with connection:
                    print("\n")
                    print("=" * 60)
                    print("\n")

                    log_message(
                        f"Client connected: {address}\n\n"
                    )
                    try:
                        # Protocol selection is connection metadata, not BER.
                        protocol_name = receive_message(connection).decode(
                            "utf-8"
                        )
                        protocol_definition = get_protocol_definition(
                            protocol_name
                        )
                        asn1_spec = load_asn1_schema(
                            protocol_definition.asn_file
                        )
                        message_type = load_top_level_type(protocol_definition)

                        log_message(
                            f"Selected protocol: {protocol_definition.name}"
                        )

                        # Query metadata is JSON, not ASN.1/BER.
                        query = json.loads(receive_message(connection).decode("utf-8"))
                        record_id = query.get("id")

                        # ------------------------------------------------
                        # Get data
                        # ------------------------------------------------

                        data = load_json_data(protocol_definition.data_file)
                        response = select_data(
                            data,
                            asn1_spec,
                            message_type,
                            record_id
                        )

                        if isinstance(response, list) and not response:
                            log_message(
                                f"Record {record_id} not found."
                            )
                            continue

                        # ------------------------------------------------
                        # BER encode
                        # ------------------------------------------------

                        response_bytes = encode_message(
                            asn1_spec,
                            message_type,
                            response
                        )

                        # ------------------------------------------------
                        # Log ASN.1 object + BER
                        # ------------------------------------------------

                        log_encoded_message(
                            "SERVER -> CLIENT",
                            message_type,
                            response,
                            response_bytes
                        )

                        # ------------------------------------------------
                        # Send BER response
                        # ------------------------------------------------

                        send_message(
                            connection,
                            response_bytes
                        )

                    except Exception as error:

                        log_message(
                            f"Server error: {error}"
                        )

        except KeyboardInterrupt:
            print("\nServer stopped.")

        finally:
            server_socket.close()

# ============================================================
# Client
# ============================================================

def run_client(
    asn1_spec,
    protocol_name,
    record_id,
    all_records
):
    protocol_definition = get_protocol_definition(protocol_name)
    message_type = load_top_level_type(protocol_definition)
    query = {"all": True} if all_records else {}
    if record_id is not None:
        query = {"id": record_id}
    query_bytes = json.dumps(query).encode("utf-8")

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    ) as client_socket:

        client_socket.connect(
            (HOST, PORT)
        )

        log_message(
            f"Connected to {HOST}:{PORT}"
        )

        # ------------------------------------------------
        # Select protocol for this connection
        # ------------------------------------------------

        send_message(
            client_socket,
            protocol_name.encode("utf-8")
        )

        # ------------------------------------------------
        # Send query metadata. The BER payload is server-generated.
        # ------------------------------------------------

        send_message(
            client_socket,
            query_bytes
        )

        # ------------------------------------------------
        # Receive BER response
        # ------------------------------------------------

        response_bytes = receive_message(
            client_socket
        )

        response = decode_message(
            asn1_spec,
            message_type,
            response_bytes
        )

        # ------------------------------------------------
        # Display decoded data
        # ------------------------------------------------

        log_message(
            "CLIENT RECEIVED:"
        )

        log_message(
            str(response)
        )

        log_message("RAW BER RESPONSE:", "yellow")

        log_message(format_hex(response_bytes), "yellow")

# ============================================================
# Main
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description="ASN.1 BER protocol lab"
    )

    group = parser.add_mutually_exclusive_group(
        required=True
    )

    group.add_argument(
        "-s",
        "--server",
        action="store_true",
        help="Run as TCP server"
    )

    group.add_argument(
        "-c",
        "--client",
        action="store_true",
        help="Run as TCP client"
    )

    group.add_argument(
        "-l",   
        "--list-protocols",
        action="store_true",
        help="List discovered protocol names"
    )

    group.add_argument(
        "-d",
        "--desc",
        metavar="PROTO",
        help="Print the ASN.1 schema for the specified protocol"
    )

    parser.add_argument(
        "-p",
        "--protocol",
        metavar="PROTO",
        help="Protocol directory name beneath protocols/ (client only)"
    )

    request_mode = parser.add_mutually_exclusive_group()

    request_mode.add_argument(
        "-i",
        "--id",
        type=int,
        default=None,
        help="Record ID to request"
    )

    request_mode.add_argument(
        "-a",
        "--all",
        action="store_true",
        help="Request all records instead of a single record"
    )

    print(f"{COLORS['yellow']}{art}{COLORS['reset']}")
    print("=" * 50)
    print("\n")
    args = parser.parse_args()

    if args.desc:
        try:
            protocol_definition = get_protocol_definition(args.desc)

            print(f"DEFINITION OF: {protocol_definition.name.upper()}\n")
         
            asn_text = protocol_definition.asn_file.read_text(encoding="utf-8")
            asn_text = "\n".join(f"   {line}" for line in asn_text.splitlines())
            print(
                f"{COLORS['cyan']}{asn_text}{COLORS['reset']}",
                end=""
            )
            print("\n")
        except (FileNotFoundError, OSError, ValueError) as error:
            parser.error(str(error))
        return

    if args.list_protocols:
        # print(art)
        # print(f"{COLORS['yellow']}{art}{COLORS['reset']}") **
        for protocol_name in discover_protocols():
            features = get_protocol_features(protocol_name)
            # print(f"{protocol_name} ({features})")
            print(
            f"{COLORS['white']}{protocol_name:<14}{COLORS['reset']} "
                f"({COLORS['cyan']}{features}{COLORS['reset']})"
            )
        return

    if args.server:
        if args.protocol:
            parser.error("--protocol can only be used with --client")
        if args.all:
            parser.error("--all can only be used with --client")
    elif not args.protocol:
        parser.error("--client requires --protocol")

    setup_logging()

    if args.server:
        run_server()

    elif args.client:
        protocol_definition = get_protocol_definition(args.protocol)
        asn1_spec = load_asn1_schema(protocol_definition.asn_file)
        run_client(
            asn1_spec,
            protocol_definition.name,
            args.id,
            args.all
        )

if __name__ == "__main__":
    main()