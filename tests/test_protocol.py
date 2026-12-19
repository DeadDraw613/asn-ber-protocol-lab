import protocol as app
import pytest

def test_discover_protocols_returns_directories(tmp_path, monkeypatch):
    # Arrange: create some sample protocol directories
    (tmp_path / "user_v1").mkdir()
    (tmp_path / "device_v1").mkdir()
    (tmp_path / "message_v1").mkdir()

    # Also create a regular file that should be ignored
    (tmp_path / "notes.txt").touch()

    monkeypatch.setattr(app, "PROTOCOLS_DIR", tmp_path)

    # Act
    result = app.discover_protocols()

    # Assert
    assert result == ["device_v1", "message_v1", "user_v1"]


def test_discover_protocols_finds_new_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "PROTOCOLS_DIR", tmp_path)

    # Initially there are no protocols
    assert app.discover_protocols() == []

    # Add a new, empty protocol directory
    (tmp_path / "new_protocol").mkdir()

    # The application should discover it
    assert app.discover_protocols() == ["new_protocol"]


def test_discover_protocols_returns_empty_if_directory_missing(
    tmp_path, monkeypatch
):
    missing_directory = tmp_path / "does_not_exist"
    monkeypatch.setattr(app, "PROTOCOLS_DIR", missing_directory)
    assert app.discover_protocols() == []


def create_protocol_files(directory):
    """Create a complete sample protocol definition."""
    (directory / "protocol.asn").write_text("sample ASN.1 schema")
    (directory / "data.json").write_text("[]")
    (directory / "type.txt").write_text("Users")


def test_get_protocol_definition_returns_valid_definition(tmp_path, monkeypatch):
    protocol_dir = tmp_path / "user_v1"
    protocol_dir.mkdir()
    create_protocol_files(protocol_dir)

    monkeypatch.setattr(app, "PROTOCOLS_DIR", tmp_path)

    result = app.get_protocol_definition("user_v1")

    assert isinstance(result, app.ProtocolDefinition)
    assert result.name == "user_v1"
    assert result.asn_file == protocol_dir / "protocol.asn"
    assert result.data_file == protocol_dir / "data.json"
    assert result.type_file == protocol_dir / "type.txt"


def test_get_protocol_definition_rejects_unknown_protocol(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "PROTOCOLS_DIR", tmp_path)

    with pytest.raises(ValueError, match="Unknown protocol"):
        app.get_protocol_definition("unknown_v1")


def test_get_protocol_definition_rejects_missing_asn_file(tmp_path, monkeypatch):
    protocol_dir = tmp_path / "user_v1"
    protocol_dir.mkdir()

    # Create supporting files, but deliberately omit protocol.asn
    (protocol_dir / "data.json").write_text("[]")
    (protocol_dir / "type.txt").write_text("Users")

    monkeypatch.setattr(app, "PROTOCOLS_DIR", tmp_path)

    with pytest.raises(FileNotFoundError, match="ASN.1 schema not found"):
        app.get_protocol_definition("user_v1")


def test_get_protocol_definition_rejects_missing_data_file(tmp_path, monkeypatch):
    protocol_dir = tmp_path / "user_v1"
    protocol_dir.mkdir()

    (protocol_dir / "protocol.asn").write_text("sample ASN.1 schema")
    (protocol_dir / "type.txt").write_text("Users")

    monkeypatch.setattr(app, "PROTOCOLS_DIR", tmp_path)

    with pytest.raises(FileNotFoundError, match="JSON data file not found"):
        app.get_protocol_definition("user_v1")


def test_get_protocol_definition_rejects_missing_type_file(tmp_path, monkeypatch):
    protocol_dir = tmp_path / "user_v1"
    protocol_dir.mkdir()

    (protocol_dir / "protocol.asn").write_text("sample ASN.1 schema")
    (protocol_dir / "data.json").write_text("[]")

    monkeypatch.setattr(app, "PROTOCOLS_DIR", tmp_path)

    with pytest.raises(FileNotFoundError, match="Top-level type file not found"):
        app.get_protocol_definition("user_v1")

def test_encode_decode_round_trip(tmp_path):
    asn_file = tmp_path / "protocol.asn"

    asn_file.write_text("""
    ProtocolLab DEFINITIONS ::= BEGIN

    User ::= SEQUENCE {
        messageId INTEGER,
        username  UTF8String,
        active    BOOLEAN
    }

    Users ::= SEQUENCE OF User

    END
    """)

    # Arrange: compile the schema and prepare sample data
    asn1_spec = app.load_asn1_schema(asn_file)

    data = [
        {"messageId": 42, "username": "Jason", "active": True},
        {"messageId": 43, "username": "Bob", "active": False}
    ]

    # Act: encode the data, then decode the resulting BER bytes
    encoded = app.encode_message(asn1_spec, "Users", data)
    decoded = app.decode_message(asn1_spec, "Users", encoded)

    # Assert: the decoded data matches the original
    assert isinstance(encoded, bytes)
    assert decoded == data
