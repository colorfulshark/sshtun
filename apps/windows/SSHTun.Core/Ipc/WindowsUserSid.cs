using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace SSHTun.Core.Ipc;

/// <summary>
/// Resolves the current Windows user's SID and inspects Named Pipe kernel SDDL DACLs.
/// Matches `sshtun-ipc/src/transport.rs` (`\\.\pipe\sshtun-<SID>`).
/// </summary>
public static partial class WindowsUserSid
{
    private const uint SE_KERNEL_OBJECT = 6;
    private const uint DACL_SECURITY_INFORMATION = 0x00000004;
    private const uint SDDL_REVISION_1 = 1;

    /// <summary>
    /// Return the current Windows user's Security Identifier string (e.g. `S-1-5-21-...`).
    /// </summary>
    public static string GetCurrentUserSid()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (identity.User is not null)
        {
            return identity.User.Value;
        }
        return Environment.UserName;
    }

    /// <summary>
    /// Compute the default Windows Named Pipe endpoint matching `sshtun-ipc`:
    /// `SSHTUN_SOCKET` if set, otherwise `\\.\pipe\sshtun-<SID>`.
    /// </summary>
    public static string GetDefaultPipeEndpoint()
    {
        var env = Environment.GetEnvironmentVariable("SSHTUN_SOCKET");
        if (!string.IsNullOrWhiteSpace(env))
        {
            return env.Trim();
        }
        return $@"\\.\pipe\sshtun-{GetCurrentUserSid()}";
    }

    /// <summary>
    /// Normalize a full Windows Named Pipe path (`\\.\pipe\name`) into the bare pipe name
    /// expected by <see cref="System.IO.Pipes.NamedPipeClientStream"/>.
    /// </summary>
    public static string ExtractPipeName(string endpoint)
    {
        const string prefix = @"\\.\pipe\";
        if (endpoint.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return endpoint[prefix.Length..];
        }
        return endpoint.TrimStart('\\');
    }

    /// <summary>
    /// Read the live kernel DACL SDDL string from an open Windows handle (such as a connected Named Pipe).
    /// </summary>
    public static string InspectHandleDaclSddl(SafeHandle handle)
    {
        bool addedRef = false;
        try
        {
            handle.DangerousAddRef(ref addedRef);
            var status = GetSecurityInfo(
                handle.DangerousGetHandle(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                IntPtr.Zero,
                IntPtr.Zero,
                IntPtr.Zero,
                IntPtr.Zero,
                out var sdPtr);
            if (status != 0 || sdPtr == IntPtr.Zero)
            {
                throw new Win32Exception((int)status, "GetSecurityInfo failed for Named Pipe handle");
            }

            try
            {
                if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(
                        sdPtr,
                        SDDL_REVISION_1,
                        DACL_SECURITY_INFORMATION,
                        out var sddlPtr,
                        IntPtr.Zero) || sddlPtr == IntPtr.Zero)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "ConvertSecurityDescriptorToStringSecurityDescriptorW failed");
                }

                try
                {
                    return Marshal.PtrToStringUni(sddlPtr) ?? string.Empty;
                }
                finally
                {
                    LocalFree(sddlPtr);
                }
            }
            finally
            {
                LocalFree(sdPtr);
            }
        }
        finally
        {
            if (addedRef)
            {
                handle.DangerousRelease();
            }
        }
    }

    [LibraryImport("advapi32.dll", SetLastError = false)]
    private static partial uint GetSecurityInfo(
        IntPtr handle,
        uint objectType,
        uint securityInfo,
        IntPtr ppsidOwner,
        IntPtr ppsidGroup,
        IntPtr ppDacl,
        IntPtr ppSacl,
        out IntPtr ppSecurityDescriptor);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ConvertSecurityDescriptorToStringSecurityDescriptorW(
        IntPtr securityDescriptor,
        uint requestedStringSDRevision,
        uint securityInformation,
        out IntPtr stringSecurityDescriptor,
        IntPtr stringSecurityDescriptorLen);

    [LibraryImport("kernel32.dll", SetLastError = false)]
    private static partial IntPtr LocalFree(IntPtr hMem);
}
