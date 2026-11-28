import hashlib

import pytest

from dfirworkbench.core.hashing import digests_equal, hash_file
from dfirworkbench.core.safepath import safe_join, sanitize_filename, validate_uuid
from dfirworkbench.errors import NotFoundError, ValidationError


def test_hash_file_matches_hashlib_for_all_algorithms(tmp_path):
    data = b"abc" * 500_000  # > 1 chunk
    f = tmp_path / "x.bin"
    f.write_bytes(data)
    result = hash_file(f, ("md5", "sha1", "sha256", "sha512"))
    for alg, digest in result.items():
        assert digest == hashlib.new(alg, data).hexdigest()


def test_hash_known_vector(tmp_path):
    f = tmp_path / "abc"
    f.write_bytes(b"abc")
    assert hash_file(f, ("sha256",))["sha256"] == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_hash_rejects_unknown_algorithm_and_missing_file(tmp_path):
    f = tmp_path / "a"
    f.write_bytes(b"1")
    with pytest.raises(ValidationError):
        hash_file(f, ("crc32",))
    with pytest.raises(NotFoundError):
        hash_file(tmp_path / "nope", ("sha256",))
    with pytest.raises(NotFoundError):
        hash_file(tmp_path, ("sha256",))  # directory


def test_digests_equal():
    assert digests_equal("ABCD", "abcd")
    assert not digests_equal("abcd", "abce")
    assert not digests_equal(None, "abcd")
    assert not digests_equal("", "")


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("../../etc/passwd", "passwd"),
        ("C:\\Windows\\System32\\evil.exe", "evil.exe"),
        ("CON.txt", "_CON.txt"),
        ("..", "evidence.bin"),
        ("", "evidence.bin"),
        ("a<b>c|d?.log", "a_b_c_d_.log"),
    ],
)
def test_sanitize_filename(raw, expected):
    assert sanitize_filename(raw) == expected


def test_sanitize_filename_truncates_keeping_suffix():
    out = sanitize_filename("a" * 400 + ".evtx")
    assert len(out) <= 100 and out.endswith(".evtx")


def test_check_path_length(monkeypatch, tmp_path):
    from dfirworkbench.core import safepath

    monkeypatch.setattr(safepath, "windows_long_paths_enabled", lambda: False)
    safepath.check_path_length(tmp_path / "short.txt")
    with pytest.raises(ValidationError, match="260-character"):
        safepath.check_path_length(tmp_path / ("x" * 300))
    monkeypatch.setattr(safepath, "windows_long_paths_enabled", lambda: True)
    safepath.check_path_length(tmp_path / ("x" * 300))


def test_safe_join_blocks_traversal(tmp_path):
    assert safe_join(tmp_path, "a", "b") == (tmp_path / "a" / "b").resolve()
    with pytest.raises(ValidationError):
        safe_join(tmp_path, "..", "outside")
    with pytest.raises(ValidationError):
        safe_join(tmp_path, "a/../../outside")


@pytest.mark.parametrize("bad", ["../x", "not-a-uuid", "", "123", "c3d5e6f0-0000-0000-0000-00000000000g"])
def test_validate_uuid_rejects(bad):
    with pytest.raises(ValidationError):
        validate_uuid(bad)


def test_validate_uuid_accepts_canonical():
    value = "3f2b8c1e-9a4d-4b7e-8f00-123456789abc"
    assert validate_uuid(value) == value
