using System.Text.Json.Serialization;

namespace SSHTun.Core.Models;

/// <summary>
/// System.Text.Json Source Generator context ensuring 100% reflection-free serialization
/// compatible with C# NativeAOT (`PublishAot=true`).
/// </summary>
[JsonSourceGenerationOptions(
    DefaultIgnoreCondition = JsonIgnoreCondition.Never,
    WriteIndented = false)]
[JsonSerializable(typeof(RpcRequest))]
[JsonSerializable(typeof(RpcResponse))]
[JsonSerializable(typeof(RpcNotification))]
[JsonSerializable(typeof(ServerFrameEnvelope))]
[JsonSerializable(typeof(EmptyParams))]
[JsonSerializable(typeof(PingResultDto))]
[JsonSerializable(typeof(VersionResultDto))]
[JsonSerializable(typeof(ProbePortParamsDto))]
[JsonSerializable(typeof(ProbePortResultDto))]
[JsonSerializable(typeof(TriggerReconnectParamsDto))]
[JsonSerializable(typeof(TriggerReconnectResultDto))]
[JsonSerializable(typeof(IdParamDto))]
[JsonSerializable(typeof(DeleteResultDto))]
[JsonSerializable(typeof(OkResultDto))]
[JsonSerializable(typeof(HostConfigDto))]
[JsonSerializable(typeof(HostUpsertParamsDto))]
[JsonSerializable(typeof(HostListResultDto))]
[JsonSerializable(typeof(HostTestResultDto))]
[JsonSerializable(typeof(TunnelConfigDto))]
[JsonSerializable(typeof(TunnelUpsertParamsDto))]
[JsonSerializable(typeof(TunnelListResultDto))]
[JsonSerializable(typeof(TunnelStatusDto))]
[JsonSerializable(typeof(TunnelStateDto))]
[JsonSerializable(typeof(TunnelMetricsSnapshotDto))]
[JsonSerializable(typeof(TunnelControlParamsDto))]
[JsonSerializable(typeof(TunnelControlResultDto))]
[JsonSerializable(typeof(PreviewSshConfigParamsDto))]
[JsonSerializable(typeof(SshConfigImportPreviewDto))]
[JsonSerializable(typeof(ImportSshConfigParamsDto))]
[JsonSerializable(typeof(ImportSshConfigResultDto))]
[JsonSerializable(typeof(ApplyTomlParamsDto))]
[JsonSerializable(typeof(ApplyTomlResultDto))]
[JsonSerializable(typeof(ExportTomlResultDto))]
[JsonSerializable(typeof(RespondChallengeParamsDto))]
[JsonSerializable(typeof(RespondChallengeResultDto))]
[JsonSerializable(typeof(SubscribeEventsParamsDto))]
[JsonSerializable(typeof(LogsTailParamsDto))]
[JsonSerializable(typeof(LogsTailResultDto))]
[JsonSerializable(typeof(LogEntryDto))]
[JsonSerializable(typeof(IpcEventDto))]
[JsonSerializable(typeof(HostKeyChallengeDto))]
public partial class IpcJsonContext : JsonSerializerContext
{
}
