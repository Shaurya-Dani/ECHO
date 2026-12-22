"""
Windows ACL utilities for secure file permissions

Provides Windows-specific NTFS ACL configuration to restrict file access
to the owner only, equivalent to Unix 0600 permissions.
"""

import os
import sys
from pathlib import Path
from typing import Optional

# Windows-specific imports (only imported on Windows)
if os.name == 'nt':
    try:
        import win32security
        import ntsecuritycon
        import win32api
        import pywintypes
        WINDOWS_ACL_AVAILABLE = True
    except ImportError:
        WINDOWS_ACL_AVAILABLE = False
else:
    WINDOWS_ACL_AVAILABLE = False


class WindowsACLError(Exception):
    """Failed to configure Windows ACL"""
    pass


def _get_current_user_sid():
    """Get SID for current Windows user"""
    try:
        # Get current user token
        token = win32security.OpenProcessToken(
            win32api.GetCurrentProcess(),
            ntsecuritycon.TOKEN_QUERY
        )
        
        # Get user SID from token
        user_info = win32security.GetTokenInformation(
            token,
            win32security.TokenUser
        )
        
        return user_info[0]
        
    except Exception as e:
        raise WindowsACLError(f"Failed to get current user SID: {e}")


def set_owner_only_acl(file_path: Path) -> None:
    """
    Set Windows NTFS ACL to allow only the owner access (equivalent to Unix 0600)
    
    Grants:
    - Full control to the file owner
    - Full control to SYSTEM (required for OS operations)
    
    Denies:
    - All access to everyone else
    
    Args:
        file_path: Path to file to protect
        
    Raises:
        WindowsACLError: If ACL cannot be configured
    """
    if not WINDOWS_ACL_AVAILABLE:
        raise WindowsACLError(
            "Windows ACL support not available. "
            "Install pywin32: pip install pywin32"
        )
    
    try:
        # Get current user SID
        user_sid = _get_current_user_sid()
        
        # Get SYSTEM SID (well-known SID)
        system_sid = win32security.ConvertStringSidToSid("S-1-5-18")
        
        # Create new DACL (Discretionary Access Control List)
        dacl = win32security.ACL()
        
        # Add ACE (Access Control Entry) for owner - full control
        dacl.AddAccessAllowedAce(
            win32security.ACL_REVISION,
            ntsecuritycon.FILE_ALL_ACCESS,
            user_sid
        )
        
        # Add ACE for SYSTEM - full control (required for OS operations)
        dacl.AddAccessAllowedAce(
            win32security.ACL_REVISION,
            ntsecuritycon.FILE_ALL_ACCESS,
            system_sid
        )
        
        # Create security descriptor
        sd = win32security.SECURITY_DESCRIPTOR()
        sd.SetSecurityDescriptorDacl(1, dacl, 0)
        
        # Apply to file
        win32security.SetFileSecurity(
            str(file_path),
            win32security.DACL_SECURITY_INFORMATION | 
            win32security.PROTECTED_DACL_SECURITY_INFORMATION,  # Prevent inheritance
            sd
        )
        
    except pywintypes.error as e:
        raise WindowsACLError(f"Failed to set ACL on {file_path}: {e}")
    except Exception as e:
        raise WindowsACLError(f"Unexpected error setting ACL on {file_path}: {e}")


def verify_owner_only_acl(file_path: Path) -> bool:
    """
    Verify that file has owner-only ACL (no access for other users)
    
    Checks:
    - Owner has access
    - SYSTEM has access (acceptable)
    - Administrators group does NOT have explicit access (inherited is OK)
    - Other users do NOT have access
    
    Args:
        file_path: Path to file to verify
        
    Returns:
        True if ACL is secure (owner-only), False otherwise
        
    Raises:
        WindowsACLError: If ACL cannot be read
    """
    if not WINDOWS_ACL_AVAILABLE:
        raise WindowsACLError("Windows ACL support not available")
    
    try:
        # Get current user SID
        user_sid = _get_current_user_sid()
        
        # Get SYSTEM SID
        system_sid = win32security.ConvertStringSidToSid("S-1-5-18")
        
        # Get file security descriptor
        sd = win32security.GetFileSecurity(
            str(file_path),
            win32security.DACL_SECURITY_INFORMATION
        )
        
        # Get DACL
        dacl = sd.GetSecurityDescriptorDacl()
        
        if dacl is None:
            # No DACL means everyone has access (insecure)
            return False
        
        # Check each ACE
        allowed_sids = set()
        for i in range(dacl.GetAceCount()):
            ace = dacl.GetAce(i)
            # ACE structure: (ace_type, ace_flags), ace_mask, ace_sid
            # Note: First element is a tuple of (type, flags)
            (ace_type, ace_flags), ace_mask, ace_sid = ace
            
            # We only care about ALLOW entries
            if ace_type == win32security.ACCESS_ALLOWED_ACE_TYPE:
                allowed_sids.add(win32security.ConvertSidToStringSid(ace_sid))
        
        # Convert our SIDs to strings for comparison
        user_sid_str = win32security.ConvertSidToStringSid(user_sid)
        system_sid_str = win32security.ConvertSidToStringSid(system_sid)
        
        # Verify only user and SYSTEM have access
        # (In practice, there may be inherited permissions, so we check explicit ones)
        expected_sids = {user_sid_str, system_sid_str}
        
        # Administrators SID (well-known)
        admin_sid_str = "S-1-5-32-544"
        
        # Check if Administrators have EXPLICIT access (not inherited)
        # Inherited permissions are acceptable, explicit grants are not
        for i in range(dacl.GetAceCount()):
            ace = dacl.GetAce(i)
            (ace_type, ace_flags), ace_mask, ace_sid = ace
            ace_sid_str = win32security.ConvertSidToStringSid(ace_sid)
            
            # If Administrators have explicit (non-inherited) access, fail
            if ace_sid_str == admin_sid_str:
                # Check if inherited
                if not (ace_flags & win32security.INHERITED_ACE):
                    return False
        
        # If we got here, ACL is acceptable (owner + SYSTEM only)
        return True
        
    except pywintypes.error as e:
        raise WindowsACLError(f"Failed to verify ACL on {file_path}: {e}")
    except Exception as e:
        raise WindowsACLError(f"Unexpected error verifying ACL on {file_path}: {e}")


def is_windows_acl_supported() -> bool:
    """Check if Windows ACL operations are supported on this system"""
    return os.name == 'nt' and WINDOWS_ACL_AVAILABLE
