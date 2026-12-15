import protocol as app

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
