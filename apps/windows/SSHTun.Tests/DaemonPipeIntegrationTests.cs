using System.Net;
using System.Net.Sockets;
using SSHTun.Core.Ipc;
using SSHTun.Core.Models;
using SSHTun.Core.Services;
using Xunit;

namespace SSHTun.Tests;

public class DaemonPipeIntegrationTests
{
    [Fact]
    public void DefaultPipeEndpointUsesRealWindowsUserSid()
    {
        var sid = WindowsUserSid.GetCurrentUserSid();
        Assert.StartsWith("S-1-", sid);
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("SSHTUN_SOCKET")))
        {
            Assert.Equal($@"\\.\pipe\sshtun-{sid}", WindowsUserSid.GetDefaultPipeEndpoint());
        }
    }

    [Fact]
    public async Task LiveRustDaemonNamedPipeSddlFourModesAndWakeupReconnectEndToEnd()
    {
        var daemonExe = DaemonProcessManager.ResolveDaemonExecutable();
        Assert.NotNull(daemonExe);

        var tempDir = Path.Combine(Path.GetTempPath(), $"sshtun-win-e2e-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var configPath = Path.Combine(tempDir, "config.toml");
        var pipeEndpoint = $@"\\.\pipe\sshtun-cs-e2e-{Environment.ProcessId}-{Guid.NewGuid():N}";

        var daemonMgr = new DaemonProcessManager();
        try
        {
            var started = await daemonMgr.EnsureDaemonRunningAsync(pipeEndpoint, daemonExe, configPath);
            Assert.True(started, $"Failed to start sshtun.exe daemon at {pipeEndpoint}");

            await using var client = await NamedPipeIpcClient.ConnectAsync(pipeEndpoint);

            // 1. Verify Named Pipe kernel SDDL allows ONLY SYSTEM (SY) and current user SID
            var sddl = client.InspectServerPipeDaclSddl();
            var userSid = WindowsUserSid.GetCurrentUserSid();
            Assert.StartsWith("D:P", sddl);
            Assert.Contains(";;;SY)", sddl);
            // ConvertSecurityDescriptorToStringSecurityDescriptorW canonicalizes built-in local
            // Administrator (RID -500, e.g. GitHub Actions runneradmin) to the "LA" SDDL alias.
            var hasUserAce = sddl.Contains($";;;{userSid})", StringComparison.Ordinal)
                || (userSid.EndsWith("-500", StringComparison.Ordinal) && sddl.Contains(";;;LA)", StringComparison.Ordinal))
                || (string.Equals(userSid, "S-1-5-18", StringComparison.Ordinal) && sddl.Contains(";;;SY)", StringComparison.Ordinal));
            Assert.True(hasUserAce, $"Expected current user SID '{userSid}' (or LA alias) in SDDL: {sddl}");
            Assert.DoesNotContain(";;;WD)", sddl);
            Assert.DoesNotContain(";;;AU)", sddl);
            Assert.DoesNotContain(";;;BU)", sddl);

            // 2. Ping & Version
            var ping = await client.PingAsync();
            Assert.True(ping.Ok);
            var ver = await client.VersionAsync();
            Assert.Equal("1.0", ver.ProtocolVersion);
            Assert.Equal("windows", ver.Os);

            // 3. Probe local port (occupied vs free)
            using (var tcp = new TcpListener(IPAddress.Loopback, 0))
            {
                tcp.Start();
                ushort occupiedPort = (ushort)((IPEndPoint)tcp.LocalEndpoint).Port;
                var occupiedRes = await client.ProbePortAsync("127.0.0.1", occupiedPort);
                Assert.False(occupiedRes.Available);
            }

            // 4. Upsert host with Windows Credential Manager keyring:// secret reference
            var credSvc = new CredentialManagerService();
            var pwdKey = CredentialManagerService.HostPasswordKey("win-jump");
            credSvc.SetSecret(pwdKey, "E2E-Secret-Pass", "ops");
            try
            {
                var host = new HostConfigDto
                {
                    Id = "win-jump",
                    Name = "Windows Jump Host",
                    Hostname = "127.0.0.1",
                    Port = 2222,
                    Username = "ops",
                    Auth = AuthMethodDto.PasswordAuth(CredentialManagerService.ToKeyringReference(pwdKey)),
                    HostKeyPolicy = HostKeyPolicies.AcceptNew,
                };
                var hostRes = await client.UpsertHostAsync(host);
                Assert.True(hostRes.Ok);

                var hostList = await client.ListHostsAsync();
                Assert.Single(hostList.Hosts);
                Assert.StartsWith("keyring://", hostList.Hosts[0].Auth.Password);

                // 5. Upsert all 4 tunnel modes (L-R, R-L, -D, -R)
                var fourTunnels = new[]
                {
                    new TunnelConfigDto
                    {
                        Id = "win-lr", Name = "win-lr", HostId = "win-jump",
                        Mode = TunnelModes.LocalForward,
                        LocalBind = "127.0.0.1", LocalPort = 15432, RemoteHost = "10.0.1.5", RemotePort = 5432,
                    },
                    new TunnelConfigDto
                    {
                        Id = "win-rl", Name = "win-rl", HostId = "win-jump",
                        Mode = TunnelModes.RemoteForward,
                        RemoteBind = "127.0.0.1", RemotePort = 18080, LocalHost = "127.0.0.1", LocalPort = 8080,
                    },
                    new TunnelConfigDto
                    {
                        Id = "win-d", Name = "win-d", HostId = "win-jump",
                        Mode = TunnelModes.LocalDynamic,
                        LocalBind = "127.0.0.1", LocalPort = 1080,
                    },
                    new TunnelConfigDto
                    {
                        Id = "win-r", Name = "win-r", HostId = "win-jump",
                        Mode = TunnelModes.RemoteDynamic,
                        RemoteBind = "127.0.0.1", RemotePort = 10808,
                        AllowCidrs = ["192.168.50.0/24"], AllowAll = false,
                    },
                };

                foreach (var t in fourTunnels)
                {
                    Assert.True((await client.UpsertTunnelAsync(t)).Ok);
                }

                var tunnelList = await client.ListTunnelsAsync();
                Assert.Equal(4, tunnelList.Tunnels.Count);

                // 6. Subscribe to real-time event stream & trigger OS wake-from-sleep reconnect
                var wakeupLogTcs = new TaskCompletionSource<IpcEventDto>(TaskCreationOptions.RunContinuationsAsynchronously);
                client.EventReceived += ev =>
                {
                    if (ev.Type == "log" && ev.Message?.Contains("wm_powerbroadcast_resume_automatic") == true)
                    {
                        wakeupLogTcs.TrySetResult(ev);
                    }
                };
                Assert.True((await client.SubscribeEventsAsync(includeMetrics: true, includeLogs: true)).Ok);

                using var powerMonitor = new PowerAndNetworkMonitor(
                    async reason => { await client.TriggerReconnectAsync(reason); },
                    debounceWindow: TimeSpan.FromMilliseconds(20));
                powerMonitor.NotifyPowerResume("wm_powerbroadcast_resume_automatic");

                var completed = await Task.WhenAny(wakeupLogTcs.Task, Task.Delay(3000));
                Assert.Same(wakeupLogTcs.Task, completed);

                // 7. Export TOML and SSH config import preview
                var toml = await client.ExportTomlAsync();
                Assert.Contains("r-socks", toml.Toml);

                var sshCfg = Path.Combine(tempDir, "ssh_config");
                await File.WriteAllTextAsync(sshCfg, "Host lab\n  HostName 10.2.3.4\n  User dev\n  LocalForward 127.0.0.1:5433 10.2.3.9:5432\n");
                var preview = await client.PreviewSshConfigAsync(sshCfg);
                Assert.Single(preview.Hosts);
                Assert.Single(preview.Tunnels);

                // 8. Clean shutdown via RPC
                Assert.True((await client.ShutdownDaemonAsync()).Ok);
            }
            finally
            {
                credSvc.DeleteSecret(pwdKey);
            }
        }
        finally
        {
            daemonMgr.StopOwnedProcessIfRunning();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }
}
