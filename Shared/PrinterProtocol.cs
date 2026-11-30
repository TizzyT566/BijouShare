namespace BijouShare.Shared;

public sealed record PrinterDescriptor(Guid Id, string Name);

internal static class PrinterProtocol
{
    internal const int MaxBytes = 32 * 1024 * 1024;
    internal const int ChunkSize = RelayFrame.MaxStreamPayload;
    internal static bool IsPdf(ReadOnlySpan<byte> data) =>
        data.StartsWith("%PDF-"u8) && data[^Math.Min(1024, data.Length)..].IndexOf("%%EOF"u8) >= 0;
}
