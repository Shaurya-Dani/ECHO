"""
Unit tests for Windows ACL functionality
"""

import pytest
import os
import tempfile
import shutil
from pathlib import Path

# Only run these tests on Windows
pytestmark = pytest.mark.skipif(os.name != 'nt', reason="Windows-only tests")

from core.windows_acl import (
    set_owner_only_acl,
    verify_owner_only_acl,
    is_windows_acl_supported,
    WindowsACLError,
    WINDOWS_ACL_AVAILABLE
)


@pytest.fixture
def temp_dir():
    """Create temporary directory for testing"""
    temp_path = Path(tempfile.mkdtemp())
    yield temp_path
    shutil.rmtree(temp_path, ignore_errors=True)


@pytest.mark.skipif(not WINDOWS_ACL_AVAILABLE, reason="pywin32 not available")
def test_is_windows_acl_supported():
    """Test that Windows ACL support is detected"""
    assert is_windows_acl_supported() is True


@pytest.mark.skipif(not WINDOWS_ACL_AVAILABLE, reason="pywin32 not available")
def test_set_owner_only_acl_success(temp_dir):
    """Test setting owner-only ACL on a file"""
    test_file = temp_dir / "test.txt"
    test_file.write_text("test content")
    
    # Set ACL
    set_owner_only_acl(test_file)
    
    # Verify file still exists and is readable
    assert test_file.exists()
    assert test_file.read_text() == "test content"


@pytest.mark.skipif(not WINDOWS_ACL_AVAILABLE, reason="pywin32 not available")
def test_verify_owner_only_acl_after_set(temp_dir):
    """Test verification succeeds after setting owner-only ACL"""
    test_file = temp_dir / "test.txt"
    test_file.write_text("test content")
    
    # Set ACL
    set_owner_only_acl(test_file)
    
    # Verify
    assert verify_owner_only_acl(test_file) is True


@pytest.mark.skipif(not WINDOWS_ACL_AVAILABLE, reason="pywin32 not available")
def test_set_acl_nonexistent_file_fails(temp_dir):
    """Test that setting ACL on nonexistent file fails"""
    test_file = temp_dir / "nonexistent.txt"
    
    with pytest.raises(WindowsACLError):
        set_owner_only_acl(test_file)


@pytest.mark.skipif(not WINDOWS_ACL_AVAILABLE, reason="pywin32 not available")
def test_verify_acl_nonexistent_file_fails(temp_dir):
    """Test that verifying ACL on nonexistent file fails"""
    test_file = temp_dir / "nonexistent.txt"
    
    with pytest.raises(WindowsACLError):
        verify_owner_only_acl(test_file)


@pytest.mark.skipif(not WINDOWS_ACL_AVAILABLE, reason="pywin32 not available")
def test_acl_on_directory(temp_dir):
    """Test setting ACL on directory"""
    test_subdir = temp_dir / "subdir"
    test_subdir.mkdir()
    
    # Set ACL on directory
    set_owner_only_acl(test_subdir)
    
    # Verify
    assert verify_owner_only_acl(test_subdir) is True


@pytest.mark.skipif(not WINDOWS_ACL_AVAILABLE, reason="pywin32 not available")
def test_multiple_files_independent_acls(temp_dir):
    """Test that multiple files can have independent ACLs"""
    file1 = temp_dir / "file1.txt"
    file2 = temp_dir / "file2.txt"
    
    file1.write_text("content1")
    file2.write_text("content2")
    
    # Set ACL on file1 only
    set_owner_only_acl(file1)
    
    # Verify file1 has secure ACL
    assert verify_owner_only_acl(file1) is True
    
    # File2 should have default permissions (may or may not verify as secure)
    # We don't assert on file2 since it depends on filesystem defaults


def test_windows_acl_not_available_on_unix():
    """Test that Windows ACL is not available on Unix systems"""
    if os.name != 'nt':
        assert is_windows_acl_supported() is False
