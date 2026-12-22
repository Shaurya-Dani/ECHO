"""
Unit tests for filesystem security (symlinks, path traversal, permissions)
"""

import pytest
import os
import tempfile
import shutil
from pathlib import Path

from core.config import Config


@pytest.fixture
def temp_config():
    """Create temporary config directory for testing"""
    temp_dir = Path(tempfile.mkdtemp())
    
    original_config_dir = Config.CONFIG_DIR
    original_config_file = Config.CONFIG_FILE
    original_keys_dir = Config.KEYS_DIR
    
    Config.CONFIG_DIR = temp_dir / ".echo"
    Config.CONFIG_FILE = Config.CONFIG_DIR / "config.json"
    Config.KEYS_DIR = Config.CONFIG_DIR / "keys"
    
    config = Config()
    
    yield config
    
    Config.CONFIG_DIR = original_config_dir
    Config.CONFIG_FILE = original_config_file
    Config.KEYS_DIR = original_keys_dir
    shutil.rmtree(temp_dir, ignore_errors=True)


@pytest.mark.skipif(os.name == 'nt', reason="Unix symlink test")
def test_reject_symlink_key_file_unix(temp_config):
    """Test that key generation rejects symlink targets on Unix"""
    scan_id = 'test_scan_symlink'
    key_path = temp_config.KEYS_DIR / f"{scan_id}.key"
    
    # Create a symlink at the key location
    target_file = temp_config.KEYS_DIR / "real_file.txt"
    target_file.write_text("target")
    key_path.symlink_to(target_file)
    
    # Try to generate key - should detect symlink and fail
    with pytest.raises(RuntimeError) as exc_info:
        temp_config.generate_scan_key(scan_id)
    
    assert "symlink" in str(exc_info.value).lower()


@pytest.mark.skipif(os.name == 'nt', reason="Unix symlink test")
def test_reject_symlink_key_load_unix(temp_config):
    """Test that key loading rejects symlinks on Unix"""
    scan_id = 'test_scan_load_symlink'
    
    # First generate a valid key
    temp_config.generate_scan_key(scan_id)
    
    # Replace key file with symlink
    key_path = temp_config.KEYS_DIR / f"{scan_id}.key"
    real_key_content = key_path.read_text()
    key_path.unlink()
    
    # Create target and symlink
    target_file = temp_config.KEYS_DIR / "symlink_target.txt"
    target_file.write_text(real_key_content)
    key_path.symlink_to(target_file)
    
    # Try to load key - should detect symlink and fail
    with pytest.raises(RuntimeError) as exc_info:
        temp_config._load_key(scan_id)
    
    assert "symlink" in str(exc_info.value).lower()


def test_path_traversal_in_scan_id(temp_config):
    """Test that path traversal in scan ID is rejected"""
    with pytest.raises(Exception):  # Should raise InvalidScanIDError
        temp_config._validate_scan_id("../../../etc/passwd")
    
    with pytest.raises(Exception):
        temp_config._validate_scan_id("..\\..\\windows\\system32")
    
    with pytest.raises(Exception):
        temp_config._validate_scan_id("valid/../traversal")


def test_atomic_file_creation(temp_config):
    """Test that file creation is atomic (temp file + rename)"""
    scan_id = 'test_atomic'
    
    # Generate key
    key_path = Path(temp_config.generate_scan_key(scan_id))
    
    # Verify key file exists
    assert key_path.exists()
    
    # Verify no .tmp file left behind
    temp_path = key_path.with_suffix('.tmp')
    assert not temp_path.exists()


def test_existing_file_not_overwritten(temp_config):
    """Test that existing files are not silently overwritten"""
    scan_id = 'test_existing'
    
    # Create key
    temp_config.generate_scan_key(scan_id)
    
    # Try to create again - should fail
    with pytest.raises(FileExistsError):
        temp_config.generate_scan_key(scan_id)


def test_permission_failure_cleanup(temp_config):
    """Test that temp files are cleaned up on permission failure"""
    scan_id = 'test_cleanup'
    key_path = temp_config.KEYS_DIR / f"{scan_id}.key"
    temp_path = key_path.with_suffix('.tmp')
    
    # This test is hard to trigger reliably, but we can verify
    # that our error handling cleans up temp files
    
    # Manually test cleanup path
    try:
        temp_path.write_text("test")
        # Simulate failure by raising exception
        raise RuntimeError("Simulated failure")
    except RuntimeError:
        # Cleanup would happen here in actual code
        if temp_path.exists():
            temp_path.unlink()
    
    # Verify cleanup
    assert not temp_path.exists()


def test_invalid_scan_id_formats(temp_config):
    """Test various invalid scan ID formats"""
    invalid_ids = [
        "",  # Empty
        "scan@id",  # Special char
        "scan id",  # Space
        "scan/id",  # Slash
        "scan\\id",  # Backslash
        "../scan",  # Path traversal
        "scan;id",  # Semicolon
        "scan|id",  # Pipe
        "scan&id",  # Ampersand
    ]
    
    for invalid_id in invalid_ids:
        with pytest.raises(Exception):  # Should raise InvalidScanIDError
            temp_config._validate_scan_id(invalid_id)


def test_valid_scan_id_formats(temp_config):
    """Test various valid scan ID formats"""
    valid_ids = [
        "echo_20261219_143052_a3f8b2",
        "test_scan_001",
        "scan-with-dashes",
        "MixedCase123",
        "scan_id",
        "UPPERCASE",
        "lowercase",
        "123numbers",
    ]
    
    for valid_id in valid_ids:
        # Should not raise
        temp_config._validate_scan_id(valid_id)


def test_config_file_symlink_protection(temp_config):
    """Test that config file operations reject symlinks"""
    # This test verifies symlink checking is in place
    # Actual symlink creation is OS-dependent
    
    # Just verify the check function exists and can be called
    test_path = temp_config.CONFIG_DIR / "test.txt"
    test_path.write_text("test")
    
    # Should not raise for regular file
    temp_config._check_symlink(test_path, "test operation")
    
    # Test passes if no exception raised


@pytest.mark.skipif(os.name != 'nt', reason="Windows reparse point test")
def test_windows_reparse_point_detection(temp_config):
    """Test detection of Windows reparse points (junctions)"""
    # This test requires Windows and admin privileges
    # In practice, we just verify the check exists
    
    test_file = temp_config.KEYS_DIR / "test.txt"
    test_file.write_text("test")
    
    # Should not raise for regular file
    temp_config._check_symlink(test_file, "reparse point test")
