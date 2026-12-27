using System.Text.Json;
using SSHTun.Core.Models;
using SSHTun.Core.Services;
using Xunit;

namespace SSHTun.Tests;

public class SchemaAndFormattingTests
{
    [Fact]
    public void ExportedJsonSchemaExistsAndContainsAllRequiredDefinitions()
    {
        var schemaPath = FindSchemaPath();
        Assert.True(File.Exists(schemaPath), $"Missing exported IPC schema at {schemaPath}");

        using var doc = JsonDocument.Parse(File.ReadAllText(schemaPath));
        Assert.Equal("IpcSchemaCatalog", doc.RootElement.GetProperty("title").GetString());

        var defs = doc.RootElement.GetProperty("$defs");
        foreach (var required in new[]
        {
            "RpcRequest",
            "RpcResponse",
            "HostConfig",
            "TunnelConfig",
            "TunnelMode",
            "TunnelState",
            "TunnelStatus",
            "HostKeyChallenge",
            "IpcEvent",
            "TriggerReconnectParams",
            "TriggerReconnectResult",
        })
        {
            Assert.True(defs.TryGetProperty(required, out _), $"Schema $defs missing '{required}'");
        }
    }

    [Fact]
    public void SourceGeneratedJsonMatchesRustFlattenedTunnelModes()
    {
        var lr = new TunnelConfigDto
        {
            Id = "db",
            Name = "db",
            HostId = "jump",
            Mode = TunnelModes.LocalForward,
            LocalBind = "127.0.0.1",
            LocalPort = 15432,
            RemoteHost = "10.0.1.5",
            RemotePort = 5432,
            AutoStart = true,
        };
        var json = JsonSerializer.Serialize(lr, IpcJsonContext.Default.TunnelConfigDto);
        Assert.Contains("\"mode\":\"l-r\"", json);
        Assert.Contains("\"local_port\":15432", json);
        Assert.Contains("\"remote_host\":\"10.0.1.5\"", json);

        var decoded = JsonSerializer.Deserialize(json, IpcJsonContext.Default.TunnelConfigDto);
        Assert.NotNull(decoded);
        Assert.Equal("l-r", decoded!.Mode);
        Assert.Equal((ushort)15432, decoded.LocalPort);

        var rSocks = new TunnelConfigDto
        {
            Id = "rev",
            Name = "rev",
            HostId = "jump",
            Mode = TunnelModes.RemoteDynamic,
            RemoteBind = "127.0.0.1",
            RemotePort = 10808,
            AllowCidrs = ["192.168.50.0/24"],
            AllowAll = false,
        };
        var revFlow = TunnelFormatter.FormatDirectionFlow(rSocks);
        Assert.Contains("◀──", revFlow);
        Assert.Contains("192.168.50.0/24", revFlow);
    }

    [Fact]
    public void CidrValidationAndByteFormattingWork()
    {
        Assert.True(TunnelFormatter.TryValidateCidr("192.168.50.0/24", out _));
        Assert.True(TunnelFormatter.TryValidateCidr("fd00::/8", out _));
        Assert.False(TunnelFormatter.TryValidateCidr("192.168.50.0/33", out _));
        Assert.False(TunnelFormatter.TryValidateCidr("not-a-cidr", out _));

        Assert.Equal("512 B", TunnelFormatter.FormatBytes(512));
        Assert.Equal("2.0 KiB", TunnelFormatter.FormatBytes(2048));
        Assert.Equal("2.00 MiB", TunnelFormatter.FormatBytes(2 * 1024 * 1024));
    }

    private static string FindSchemaPath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 8 && dir is not null; i++)
        {
            var candidate = Path.Combine(dir.FullName, "Schema", "ipc-schema.json");
            if (File.Exists(candidate)) return candidate;
            var alt = Path.Combine(dir.FullName, "apps", "windows", "Schema", "ipc-schema.json");
            if (File.Exists(alt)) return alt;
            dir = dir.Parent;
        }
        return Path.Combine(AppContext.BaseDirectory, "Schema", "ipc-schema.json");
    }
}
