using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using SSHTun.Core.Models;

namespace SSHTun.Core.Ipc;

public sealed class IpcRpcException : Exception
{
    public int Code { get; }

    public IpcRpcException(int code, string message)
        : base($"RPC error ({code}): {message}")
    {
        Code = code;
    }
}

/// <summary>
/// Full-duplex asynchronous Length-Prefixed JSON-RPC 2.0 client over Windows Named Pipes.
/// Uses 4-byte big-endian length framing and source-generated JSON serialization (NativeAOT safe).
/// </summary>
public sealed class NamedPipeIpcClient : IAsyncDisposable
{
    private readonly NamedPipeClientStream _pipe;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly ConcurrentDictionary<ulong, TaskCompletionSource<RpcResponse>> _pending = new();
    private readonly CancellationTokenSource _disposeCts = new();
    private readonly Task _readerTask;
    private long _nextId;

    public string Endpoint { get; }

    public bool IsConnected => _pipe.IsConnected && !_disposeCts.IsCancellationRequested;

    /// <summary>Raised whenever the daemon pushes a real-time <see cref="IpcEventDto"/>.</summary>
    public event Action<IpcEventDto>? EventReceived;

    /// <summary>Raised when the underlying Named Pipe disconnects or encounters an I/O error.</summary>
    public event Action<Exception?>? Disconnected;

    private NamedPipeIpcClient(string endpoint, NamedPipeClientStream pipe)
    {
        Endpoint = endpoint;
        _pipe = pipe;
        _readerTask = Task.Run(ReadLoopAsync);
    }

    public static async Task<NamedPipeIpcClient> ConnectAsync(
        string? endpoint = null,
        int connectTimeoutMs = 3000,
        CancellationToken cancellationToken = default)
    {
        var resolvedEndpoint = string.IsNullOrWhiteSpace(endpoint)
            ? WindowsUserSid.GetDefaultPipeEndpoint()
            : endpoint;
        var pipeName = WindowsUserSid.ExtractPipeName(resolvedEndpoint);

        var pipe = new NamedPipeClientStream(
            serverName: ".",
            pipeName: pipeName,
            direction: PipeDirection.InOut,
            options: PipeOptions.Asynchronous);

        try
        {
            await pipe.ConnectAsync(connectTimeoutMs, cancellationToken).ConfigureAwait(false);
            return new NamedPipeIpcClient(resolvedEndpoint, pipe);
        }
        catch
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// Inspect the live Windows kernel SDDL DACL on the connected Named Pipe handle.
    /// </summary>
    public string InspectServerPipeDaclSddl() => WindowsUserSid.InspectHandleDaclSddl(_pipe.SafePipeHandle);

    public async Task<TResult> CallAsync<TParams, TResult>(
        string method,
        TParams parameters,
        JsonTypeInfo<TParams> paramsTypeInfo,
        JsonTypeInfo<TResult> resultTypeInfo,
        CancellationToken cancellationToken = default)
    {
        var id = (ulong)Interlocked.Increment(ref _nextId);
        var paramElement = JsonSerializer.SerializeToElement(parameters, paramsTypeInfo);
        var req = new RpcRequest
        {
            JsonRpc = IpcProtocolConstants.JsonRpcVersion,
            Id = id,
            Method = method,
            Params = paramElement,
        };

        var tcs = new TaskCompletionSource<RpcResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[id] = tcs;

        using var reg = cancellationToken.Register(() =>
        {
            if (_pending.TryRemove(id, out var pending))
            {
                pending.TrySetCanceled(cancellationToken);
            }
        });

        try
        {
            var payload = JsonSerializer.SerializeToUtf8Bytes(req, IpcJsonContext.Default.RpcRequest);
            await WriteFrameAsync(payload, cancellationToken).ConfigureAwait(false);
            var resp = await tcs.Task.ConfigureAwait(false);

            if (resp.Error is not null)
            {
                throw new IpcRpcException(resp.Error.Code, resp.Error.Message);
            }

            if (resp.Result is null)
            {
                throw new InvalidDataException($"IPC method '{method}' returned null result");
            }

            var parsed = resp.Result.Value.Deserialize(resultTypeInfo);
            if (parsed is null)
            {
                throw new InvalidDataException($"IPC method '{method}' returned undeserializable payload");
            }

            return parsed;
        }
        catch
        {
            _pending.TryRemove(id, out _);
            throw;
        }
    }

    // ========================================================================
    // High-level typed RPC wrappers (aligned with `sshtun-ipc/src/client.rs`)
    // ========================================================================

    public Task<PingResultDto> PingAsync(CancellationToken ct = default) =>
        CallAsync("system.ping", new EmptyParams(), IpcJsonContext.Default.EmptyParams, IpcJsonContext.Default.PingResultDto, ct);

    public Task<VersionResultDto> VersionAsync(CancellationToken ct = default) =>
        CallAsync("system.version", new EmptyParams(), IpcJsonContext.Default.EmptyParams, IpcJsonContext.Default.VersionResultDto, ct);

    public Task<OkResultDto> ShutdownDaemonAsync(CancellationToken ct = default) =>
        CallAsync("system.shutdown", new EmptyParams(), IpcJsonContext.Default.EmptyParams, IpcJsonContext.Default.OkResultDto, ct);

    public Task<ProbePortResultDto> ProbePortAsync(string bindAddr, ushort port, CancellationToken ct = default) =>
        CallAsync(
            "system.probe_port",
            new ProbePortParamsDto { BindAddr = bindAddr, Port = port },
            IpcJsonContext.Default.ProbePortParamsDto,
            IpcJsonContext.Default.ProbePortResultDto,
            ct);

    public Task<TriggerReconnectResultDto> TriggerReconnectAsync(string? reason = null, CancellationToken ct = default) =>
        CallAsync(
            "system.trigger_reconnect",
            new TriggerReconnectParamsDto { Reason = reason },
            IpcJsonContext.Default.TriggerReconnectParamsDto,
            IpcJsonContext.Default.TriggerReconnectResultDto,
            ct);

    public Task<HostListResultDto> ListHostsAsync(CancellationToken ct = default) =>
        CallAsync("host.list", new EmptyParams(), IpcJsonContext.Default.EmptyParams, IpcJsonContext.Default.HostListResultDto, ct);

    public Task<OkResultDto> UpsertHostAsync(HostConfigDto host, CancellationToken ct = default) =>
        CallAsync("host.upsert", new HostUpsertParamsDto { Host = host }, IpcJsonContext.Default.HostUpsertParamsDto, IpcJsonContext.Default.OkResultDto, ct);

    public Task<DeleteResultDto> DeleteHostAsync(string id, CancellationToken ct = default) =>
        CallAsync("host.delete", new IdParamDto { Id = id }, IpcJsonContext.Default.IdParamDto, IpcJsonContext.Default.DeleteResultDto, ct);

    public Task<HostTestResultDto> TestHostAsync(string id, CancellationToken ct = default) =>
        CallAsync("host.test", new IdParamDto { Id = id }, IpcJsonContext.Default.IdParamDto, IpcJsonContext.Default.HostTestResultDto, ct);

    public Task<TunnelListResultDto> ListTunnelsAsync(CancellationToken ct = default) =>
        CallAsync("tunnel.list", new EmptyParams(), IpcJsonContext.Default.EmptyParams, IpcJsonContext.Default.TunnelListResultDto, ct);

    public Task<OkResultDto> UpsertTunnelAsync(TunnelConfigDto tunnel, CancellationToken ct = default) =>
        CallAsync("tunnel.upsert", new TunnelUpsertParamsDto { Tunnel = tunnel }, IpcJsonContext.Default.TunnelUpsertParamsDto, IpcJsonContext.Default.OkResultDto, ct);

    public Task<DeleteResultDto> DeleteTunnelAsync(string id, CancellationToken ct = default) =>
        CallAsync("tunnel.delete", new IdParamDto { Id = id }, IpcJsonContext.Default.IdParamDto, IpcJsonContext.Default.DeleteResultDto, ct);

    public Task<TunnelControlResultDto> StartTunnelAsync(string? id, bool all = false, CancellationToken ct = default) =>
        CallAsync("tunnel.start", new TunnelControlParamsDto { Id = id, All = all }, IpcJsonContext.Default.TunnelControlParamsDto, IpcJsonContext.Default.TunnelControlResultDto, ct);

    public Task<TunnelControlResultDto> StopTunnelAsync(string? id, bool all = false, CancellationToken ct = default) =>
        CallAsync("tunnel.stop", new TunnelControlParamsDto { Id = id, All = all }, IpcJsonContext.Default.TunnelControlParamsDto, IpcJsonContext.Default.TunnelControlResultDto, ct);

    public Task<TunnelControlResultDto> RestartTunnelAsync(string id, CancellationToken ct = default) =>
        CallAsync("tunnel.restart", new TunnelControlParamsDto { Id = id, All = false }, IpcJsonContext.Default.TunnelControlParamsDto, IpcJsonContext.Default.TunnelControlResultDto, ct);

    public Task<SshConfigImportPreviewDto> PreviewSshConfigAsync(string? path = null, CancellationToken ct = default) =>
        CallAsync("config.preview_ssh_config", new PreviewSshConfigParamsDto { Path = path }, IpcJsonContext.Default.PreviewSshConfigParamsDto, IpcJsonContext.Default.SshConfigImportPreviewDto, ct);

    public Task<ImportSshConfigResultDto> ImportSshConfigAsync(
        string? path,
        List<string> hostIds,
        List<string> tunnelIds,
        string conflictPolicy = ConflictPolicies.Skip,
        CancellationToken ct = default) =>
        CallAsync(
            "config.import_ssh_config",
            new ImportSshConfigParamsDto
            {
                Path = path,
                HostIds = hostIds,
                TunnelIds = tunnelIds,
                ConflictPolicy = conflictPolicy,
            },
            IpcJsonContext.Default.ImportSshConfigParamsDto,
            IpcJsonContext.Default.ImportSshConfigResultDto,
            ct);

    public Task<ApplyTomlResultDto> ApplyTomlAsync(string toml, bool prune = false, bool startAuto = false, CancellationToken ct = default) =>
        CallAsync(
            "config.apply_toml",
            new ApplyTomlParamsDto { Toml = toml, Prune = prune, StartAuto = startAuto },
            IpcJsonContext.Default.ApplyTomlParamsDto,
            IpcJsonContext.Default.ApplyTomlResultDto,
            ct);

    public Task<ExportTomlResultDto> ExportTomlAsync(CancellationToken ct = default) =>
        CallAsync("config.export_toml", new EmptyParams(), IpcJsonContext.Default.EmptyParams, IpcJsonContext.Default.ExportTomlResultDto, ct);

    public Task<RespondChallengeResultDto> RespondChallengeAsync(string challengeId, string decision, CancellationToken ct = default) =>
        CallAsync(
            "auth.respond_challenge",
            new RespondChallengeParamsDto { ChallengeId = challengeId, Decision = decision },
            IpcJsonContext.Default.RespondChallengeParamsDto,
            IpcJsonContext.Default.RespondChallengeResultDto,
            ct);

    public Task<OkResultDto> SubscribeEventsAsync(bool includeMetrics = true, bool includeLogs = true, string? tunnelId = null, CancellationToken ct = default) =>
        CallAsync(
            "events.subscribe",
            new SubscribeEventsParamsDto
            {
                IncludeMetrics = includeMetrics,
                IncludeLogs = includeLogs,
                TunnelId = tunnelId,
            },
            IpcJsonContext.Default.SubscribeEventsParamsDto,
            IpcJsonContext.Default.OkResultDto,
            ct);

    public Task<LogsTailResultDto> TailLogsAsync(string? tunnelId = null, int lines = 100, CancellationToken ct = default) =>
        CallAsync(
            "logs.tail",
            new LogsTailParamsDto { TunnelId = tunnelId, Lines = lines },
            IpcJsonContext.Default.LogsTailParamsDto,
            IpcJsonContext.Default.LogsTailResultDto,
            ct);

    // ========================================================================
    // Wire Framing (4-byte Big-Endian length prefix + UTF-8 JSON payload)
    // ========================================================================

    private async Task WriteFrameAsync(byte[] payload, CancellationToken ct)
    {
        if (payload.Length > IpcProtocolConstants.MaxFrameBytes)
        {
            throw new InvalidOperationException($"IPC frame size {payload.Length} exceeds limit");
        }

        var header = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)payload.Length);

        await _writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await _pipe.WriteAsync(header, ct).ConfigureAwait(false);
            await _pipe.WriteAsync(payload, ct).ConfigureAwait(false);
            await _pipe.FlushAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private async Task ReadLoopAsync()
    {
        var header = new byte[4];
        Exception? disconnectError = null;
        try
        {
            while (!_disposeCts.IsCancellationRequested)
            {
                var ok = await ReadExactOrEofAsync(_pipe, header, _disposeCts.Token).ConfigureAwait(false);
                if (!ok)
                {
                    break;
                }

                var len = BinaryPrimitives.ReadUInt32BigEndian(header);
                if (len == 0 || len > IpcProtocolConstants.MaxFrameBytes)
                {
                    throw new InvalidDataException($"Invalid IPC frame length: {len}");
                }

                var buf = new byte[len];
                var gotBody = await ReadExactOrEofAsync(_pipe, buf, _disposeCts.Token).ConfigureAwait(false);
                if (!gotBody)
                {
                    break;
                }

                var envelope = JsonSerializer.Deserialize(buf, IpcJsonContext.Default.ServerFrameEnvelope);
                if (envelope is null)
                {
                    continue;
                }

                if (envelope.Id.HasValue)
                {
                    if (_pending.TryRemove(envelope.Id.Value, out var tcs))
                    {
                        tcs.TrySetResult(new RpcResponse
                        {
                            JsonRpc = envelope.JsonRpc ?? IpcProtocolConstants.JsonRpcVersion,
                            Id = envelope.Id.Value,
                            Result = envelope.Result,
                            Error = envelope.Error,
                        });
                    }
                }
                else if (envelope.Params is not null)
                {
                    try
                    {
                        EventReceived?.Invoke(envelope.Params);
                    }
                    catch
                    {
                        // Never let subscriber callback errors terminate the reader loop.
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Clean disposal
        }
        catch (Exception ex)
        {
            disconnectError = ex;
        }
        finally
        {
            foreach (var kvp in _pending)
            {
                if (_pending.TryRemove(kvp.Key, out var tcs))
                {
                    tcs.TrySetException(disconnectError ?? new IOException("IPC connection closed"));
                }
            }

            if (!_disposeCts.IsCancellationRequested)
            {
                Disconnected?.Invoke(disconnectError);
            }
        }
    }

    private static async Task<bool> ReadExactOrEofAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(offset), ct).ConfigureAwait(false);
            if (n == 0)
            {
                return false;
            }
            offset += n;
        }
        return true;
    }

    public async ValueTask DisposeAsync()
    {
        if (!_disposeCts.IsCancellationRequested)
        {
            await _disposeCts.CancelAsync().ConfigureAwait(false);
        }

        try
        {
            await _pipe.DisposeAsync().ConfigureAwait(false);
        }
        catch
        {
            // Ignore disposal races.
        }

        try
        {
            await _readerTask.ConfigureAwait(false);
        }
        catch
        {
            // Already handled.
        }

        _writeLock.Dispose();
        _disposeCts.Dispose();
    }
}
