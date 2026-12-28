"""Run from the elevated installer before SQLite or device tokens are created."""

import os
import stat
from pathlib import Path

import win32file
import win32security as security

ADMINISTRATORS = "S-1-5-32-544"
SYSTEM = "S-1-5-18"
# Protected, inheritable full control for Administrators and SYSTEM.
PRIVATE_DIRECTORY = "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"


def protect(directory):
    descriptor = security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        PRIVATE_DIRECTORY, security.SDDL_REVISION_1
    )
    attributes = security.SECURITY_ATTRIBUTES()
    attributes.SECURITY_DESCRIPTOR = descriptor
    if not directory.exists():
        win32file.CreateDirectory(str(directory), attributes)
    if directory.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("ProgramData không được là liên kết")
    info = security.GetNamedSecurityInfo(
        str(directory), security.SE_FILE_OBJECT, security.OWNER_SECURITY_INFORMATION
    )
    owner = security.ConvertSidToStringSid(info.GetSecurityDescriptorOwner())
    if owner not in (ADMINISTRATORS, SYSTEM):
        raise PermissionError("Chủ sở hữu thư mục Agent không hợp lệ")
    security.SetNamedSecurityInfo(
        str(directory),
        security.SE_FILE_OBJECT,
        security.DACL_SECURITY_INFORMATION | security.PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        descriptor.GetSecurityDescriptorDacl(),
        None,
    )


if __name__ == "__main__":
    protect(Path(os.environ["ProgramData"]) / "OpenGuardKids")
