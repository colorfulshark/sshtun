using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace SSHTun.Core.Services;

/// <summary>
/// Native Windows Credential Manager storage (`advapi32.dll` CredWriteW / CredReadW / CredDeleteW / CredEnumerateW).
/// Shares exact target naming (`SSHTun:<key>`) and `keyring://<key>` references with Rust `sshtun-core/src/credentials.rs`.
/// </summary>
public sealed partial class CredentialManagerService
{
    public const string KeyringPrefix = "keyring://";
    public const string TargetPrefix = "SSHTun:";

    private const uint CRED_TYPE_GENERIC = 1;
    private const uint CRED_PERSIST_LOCAL_MACHINE = 2;
    private const int ERROR_NOT_FOUND = 1168;

    public static string HostPasswordKey(string hostId) => $"host/{hostId}/password";
    public static string HostPassphraseKey(string hostId) => $"host/{hostId}/passphrase";
    public static string TunnelSocksPasswordKey(string tunnelId) => $"tunnel/{tunnelId}/socks5_password";

    public static string ToKeyringReference(string logicalKey) =>
        logicalKey.StartsWith(KeyringPrefix, StringComparison.Ordinal)
            ? logicalKey
            : KeyringPrefix + logicalKey;

    public static bool IsKeyringReference(string? value) =>
        !string.IsNullOrEmpty(value) && value.StartsWith(KeyringPrefix, StringComparison.Ordinal);

    public static string ToTargetName(string logicalKeyOrRef)
    {
        var stripped = logicalKeyOrRef.StartsWith(KeyringPrefix, StringComparison.Ordinal)
            ? logicalKeyOrRef[KeyringPrefix.Length..]
            : logicalKeyOrRef;
        return TargetPrefix + stripped;
    }

    /// <summary>Store or update a UTF-8 secret in Windows Credential Manager.</summary>
    public unsafe void SetSecret(string logicalKeyOrRef, string secret, string username = "sshtun")
    {
        var targetName = ToTargetName(logicalKeyOrRef);
        var secretBytes = Encoding.UTF8.GetBytes(secret);
        if (secretBytes.Length > 2560)
        {
            throw new ArgumentException("Secret exceeds Windows Credential Manager maximum size (2560 bytes).", nameof(secret));
        }

        fixed (char* targetPtr = targetName)
        fixed (char* userPtr = username)
        fixed (byte* blobPtr = secretBytes)
        {
            var cred = new CREDENTIALW
            {
                Flags = 0,
                Type = CRED_TYPE_GENERIC,
                TargetName = (IntPtr)targetPtr,
                Comment = IntPtr.Zero,
                LastWritten = 0,
                CredentialBlobSize = (uint)secretBytes.Length,
                CredentialBlob = secretBytes.Length == 0 ? IntPtr.Zero : (IntPtr)blobPtr,
                Persist = CRED_PERSIST_LOCAL_MACHINE,
                AttributeCount = 0,
                Attributes = IntPtr.Zero,
                TargetAlias = IntPtr.Zero,
                UserName = (IntPtr)userPtr,
            };

            if (!CredWriteW(ref cred, 0))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), $"CredWriteW failed for '{targetName}'");
            }
        }
    }

    /// <summary>Read a UTF-8 secret from Windows Credential Manager, or `null` if not found.</summary>
    public string? GetSecret(string logicalKeyOrRef)
    {
        var targetName = ToTargetName(logicalKeyOrRef);
        if (!CredReadW(targetName, CRED_TYPE_GENERIC, 0, out var credPtr))
        {
            var err = Marshal.GetLastWin32Error();
            if (err == ERROR_NOT_FOUND)
            {
                return null;
            }
            throw new Win32Exception(err, $"CredReadW failed for '{targetName}'");
        }

        try
        {
            var cred = Marshal.PtrToStructure<CREDENTIALW>(credPtr);
            if (cred.CredentialBlob == IntPtr.Zero || cred.CredentialBlobSize == 0)
            {
                return string.Empty;
            }

            var bytes = new byte[cred.CredentialBlobSize];
            Marshal.Copy(cred.CredentialBlob, bytes, 0, bytes.Length);
            return Encoding.UTF8.GetString(bytes);
        }
        finally
        {
            CredFree(credPtr);
        }
    }

    /// <summary>Delete a stored secret from Windows Credential Manager.</summary>
    public bool DeleteSecret(string logicalKeyOrRef)
    {
        var targetName = ToTargetName(logicalKeyOrRef);
        if (!CredDeleteW(targetName, CRED_TYPE_GENERIC, 0))
        {
            var err = Marshal.GetLastWin32Error();
            if (err == ERROR_NOT_FOUND)
            {
                return false;
            }
            throw new Win32Exception(err, $"CredDeleteW failed for '{targetName}'");
        }
        return true;
    }

    /// <summary>Enumerate all SSHTun-managed credential target names in Windows Credential Manager.</summary>
    public List<string> ListManagedTargets()
    {
        var results = new List<string>();
        if (!CredEnumerateW(TargetPrefix + "*", 0, out var count, out var credsPtr))
        {
            var err = Marshal.GetLastWin32Error();
            if (err == ERROR_NOT_FOUND)
            {
                return results;
            }
            throw new Win32Exception(err, "CredEnumerateW failed");
        }

        try
        {
            for (int i = 0; i < count; i++)
            {
                var itemPtr = Marshal.ReadIntPtr(credsPtr, i * IntPtr.Size);
                var cred = Marshal.PtrToStructure<CREDENTIALW>(itemPtr);
                var name = Marshal.PtrToStringUni(cred.TargetName);
                if (!string.IsNullOrEmpty(name))
                {
                    results.Add(name);
                }
            }
        }
        finally
        {
            CredFree(credsPtr);
        }

        results.Sort(StringComparer.OrdinalIgnoreCase);
        return results;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CREDENTIALW
    {
        public uint Flags;
        public uint Type;
        public IntPtr TargetName;
        public IntPtr Comment;
        public long LastWritten;
        public uint CredentialBlobSize;
        public IntPtr CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public IntPtr Attributes;
        public IntPtr TargetAlias;
        public IntPtr UserName;
    }

    [LibraryImport("advapi32.dll", EntryPoint = "CredWriteW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CredWriteW(ref CREDENTIALW credential, uint flags);

    [LibraryImport("advapi32.dll", EntryPoint = "CredReadW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CredReadW(string targetName, uint type, uint flags, out IntPtr credential);

    [LibraryImport("advapi32.dll", EntryPoint = "CredDeleteW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CredDeleteW(string targetName, uint type, uint flags);

    [LibraryImport("advapi32.dll", EntryPoint = "CredEnumerateW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CredEnumerateW(string filter, uint flags, out uint count, out IntPtr credentials);

    [LibraryImport("advapi32.dll", EntryPoint = "CredFree", SetLastError = false)]
    private static partial void CredFree(IntPtr buffer);
}
