using System.Buffers.Binary;

namespace PrimeBridge;

// Foundation API 5.9.0 / prime-ble-firmware dle: 244-byte packets,
// 8-byte little-endian header, 236 bytes of payload. No invented framing.
public sealed class Btp
{
    public const int PacketSize = 244, DataSize = 236, MaxMessage = 65536;
    private sealed record Assembly(int Count, DateTime Started, byte[]?[] Chunks);
    private readonly Dictionary<ushort, Assembly> messages = new();

    public static IEnumerable<byte[]> Split(byte[] payload, ushort id)
    {
        if (payload.Length is 0 or > MaxMessage) throw new InvalidDataException("Invalid message length");
        var count = (payload.Length + DataSize - 1) / DataSize;
        for (var index = 0; index < count; index++)
        {
            var packet = new byte[PacketSize];
            BinaryPrimitives.WriteUInt16LittleEndian(packet, id);
            BinaryPrimitives.WriteUInt16LittleEndian(packet.AsSpan(2), (ushort)index);
            BinaryPrimitives.WriteUInt16LittleEndian(packet.AsSpan(4), (ushort)count);
            var length = Math.Min(DataSize, payload.Length - index * DataSize);
            packet[6] = (byte)length;
            payload.AsSpan(index * DataSize, length).CopyTo(packet.AsSpan(8));
            yield return packet;
        }
    }

    public byte[]? Receive(byte[] packet)
    {
        if (packet.Length is < 8 or > PacketSize) throw new InvalidDataException("Invalid BLE packet size");
        var id = BinaryPrimitives.ReadUInt16LittleEndian(packet);
        var index = BinaryPrimitives.ReadUInt16LittleEndian(packet.AsSpan(2));
        var count = BinaryPrimitives.ReadUInt16LittleEndian(packet.AsSpan(4));
        var length = packet[6];
        if (count == 0 || count > (MaxMessage + DataSize - 1) / DataSize || index >= count
            || length == 0 || length > DataSize || length > packet.Length - 8 || packet[7] != 0
            || (index < count - 1 && length != DataSize))
            throw new InvalidDataException("Invalid BTP header");
        foreach (var expired in messages.Where(p => DateTime.UtcNow - p.Value.Started > TimeSpan.FromSeconds(15)).Select(p => p.Key).ToArray())
            messages.Remove(expired);
        if (!messages.TryGetValue(id, out var assembly))
        {
            if (messages.Count >= 4) throw new InvalidDataException("Too many incomplete messages");
            messages[id] = assembly = new Assembly(count, DateTime.UtcNow, new byte[count][]);
        }
        if (assembly.Count != count) { messages.Remove(id); throw new InvalidDataException("BTP chunk count changed"); }
        var data = packet.AsSpan(8, length).ToArray();
        if (assembly.Chunks[index] is { } previous && !previous.SequenceEqual(data))
        { messages.Remove(id); throw new InvalidDataException("Conflicting duplicate chunk"); }
        assembly.Chunks[index] = data;
        if (assembly.Chunks.Any(c => c is null)) return null;
        messages.Remove(id);
        var result = assembly.Chunks.SelectMany(c => c!).ToArray();
        if (result.Length > MaxMessage) throw new InvalidDataException("Message too large");
        return result;
    }

    public void Clear() => messages.Clear();
}
