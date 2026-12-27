using SSHTun.Core.Services;
using Xunit;

namespace SSHTun.Tests;

public class CredentialManagerTests
{
    [Fact]
    public void WindowsCredentialManagerWriteReadEnumerateDeleteRoundtrip()
    {
        var svc = new CredentialManagerService();
        var key = $"test/win-cs-{Guid.NewGuid():N}";
        var keyringRef = CredentialManagerService.ToKeyringReference(key);
        const string secret = "WinCred!Test#2026-秘密";

        try
        {
            svc.DeleteSecret(key);
            Assert.Null(svc.GetSecret(key));

            svc.SetSecret(key, secret, "ops");
            Assert.Equal(secret, svc.GetSecret(key));
            Assert.Equal(secret, svc.GetSecret(keyringRef));

            var targets = svc.ListManagedTargets();
            Assert.Contains(CredentialManagerService.ToTargetName(key), targets);

            // Overwrite works cleanly
            svc.SetSecret(keyringRef, "rotated-passphrase", "ops");
            Assert.Equal("rotated-passphrase", svc.GetSecret(key));

            Assert.True(svc.DeleteSecret(keyringRef));
            Assert.False(svc.DeleteSecret(key));
            Assert.Null(svc.GetSecret(key));
        }
        finally
        {
            svc.DeleteSecret(key);
        }
    }
}
