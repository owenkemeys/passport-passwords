using System.Runtime.InteropServices.WindowsRuntime;
using System.Security.Cryptography;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Devices.Bluetooth.GenericAttributeProfile;

namespace PrimeBridge;

public sealed record PrimeDevice(ulong Address, string Name, short Rssi)
{
    public override string ToString() => $"{Name}  ·  {Rssi} dBm";
}

public sealed class BleTransport : IDisposable
{
    public static readonly Guid ServiceId = Guid.Parse("6e400001-b5a3-f393-e0a9-e50e24dcca9e");
    private static readonly Guid WriteId = Guid.Parse("6e400002-b5a3-f393-e0a9-e50e24dcca9e");
    private static readonly Guid NotifyId = Guid.Parse("6e400003-b5a3-f393-e0a9-e50e24dcca9e");
    private BluetoothLEDevice? device;
    private GattDeviceService? service;
    private GattSession? session;
    private GattCharacteristic? write, notify;
    private readonly SemaphoreSlim writes = new(1, 1);
    public event Action<byte[]>? Packet;
    public event Action? Disconnected;
    public bool Connected => device?.ConnectionStatus == BluetoothConnectionStatus.Connected && write is not null;
    public int MaxPdu => session?.MaxPduSize ?? 0;

    public static async Task<IReadOnlyList<PrimeDevice>> ScanAsync(CancellationToken cancellation = default)
    {
        var found = new Dictionary<ulong, PrimeDevice>();
        var watcher = new BluetoothLEAdvertisementWatcher { ScanningMode = BluetoothLEScanningMode.Active };
        BluetoothError failure = BluetoothError.Success;
        watcher.Stopped += (_, e) => failure = e.Error;
        watcher.Received += (_, e) =>
        {
            var name = e.Advertisement.LocalName;
            if (!e.Advertisement.ServiceUuids.Contains(ServiceId) && !name.Contains("Passport", StringComparison.OrdinalIgnoreCase)) return;
            lock (found) found[e.BluetoothAddress] = new(e.BluetoothAddress, string.IsNullOrEmpty(name) ? "Passport candidate" : name, e.RawSignalStrengthInDBm);
        };
        try { watcher.Start(); await Task.Delay(TimeSpan.FromSeconds(10), cancellation); }
        finally { watcher.Stop(); }
        if (failure != BluetoothError.Success) throw new IOException($"Bluetooth scan failed: {failure}");
        lock (found) return found.Values.OrderByDescending(p => p.Rssi).ToArray();
    }

    public async Task ConnectAsync(PrimeDevice selected, CancellationToken cancellation)
    {
        DisposeConnection();
        device = await BluetoothLEDevice.FromBluetoothAddressAsync(selected.Address).AsTask(cancellation)
            ?? throw new IOException("Windows could not open this Bluetooth device");
        device.ConnectionStatusChanged += OnStatus;
        var services = await device.GetGattServicesForUuidAsync(ServiceId, BluetoothCacheMode.Uncached).AsTask(cancellation);
        if (services.Status != GattCommunicationStatus.Success || services.Services.Count != 1)
            throw new IOException($"QuantumLink service discovery failed: {services.Status}");
        service = services.Services[0];
        session = await GattSession.FromDeviceIdAsync(device.BluetoothDeviceId).AsTask(cancellation);
        session.MaintainConnection = true;
        var characteristics = await service.GetCharacteristicsAsync(BluetoothCacheMode.Uncached).AsTask(cancellation);
        if (characteristics.Status != GattCommunicationStatus.Success) throw new IOException("Could not discover QuantumLink characteristics");
        write = characteristics.Characteristics.SingleOrDefault(c => c.Uuid == WriteId) ?? throw new IOException("Missing NUS write characteristic");
        notify = characteristics.Characteristics.SingleOrDefault(c => c.Uuid == NotifyId) ?? throw new IOException("Missing NUS notification characteristic");
        if (!write.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Write)) throw new IOException("NUS does not support acknowledged writes");
        notify.ValueChanged += OnValue;
        var status = await notify.WriteClientCharacteristicConfigurationDescriptorAsync(GattClientCharacteristicConfigurationDescriptorValue.Notify).AsTask(cancellation);
        if (status != GattCommunicationStatus.Success) throw new IOException($"Could not subscribe to BLE notifications: {status}");
        // Windows negotiates ATT MTU. Never split a BTP packet across GATT writes.
        for (int i = 0; session.MaxPduSize < 247 && i < 20; i++) await Task.Delay(100, cancellation);
        if (session.MaxPduSize < 247) throw new IOException($"Negotiated ATT MTU is {session.MaxPduSize}; QuantumLink needs at least 247");
    }

    public async Task SendAsync(byte[] payload, CancellationToken cancellation)
    {
        await writes.WaitAsync(cancellation);
        try
        {
            var target = write ?? throw new IOException("Not connected");
            var id = BitConverter.ToUInt16(RandomNumberGenerator.GetBytes(2));
            foreach (var packet in Btp.Split(payload, id))
            {
                cancellation.ThrowIfCancellationRequested();
                var result = await target.WriteValueAsync(packet.AsBuffer(), GattWriteOption.WriteWithResponse).AsTask(cancellation);
                if (result != GattCommunicationStatus.Success) throw new IOException($"BLE write failed: {result}");
            }
        }
        finally { writes.Release(); }
    }

    private void OnValue(GattCharacteristic sender, GattValueChangedEventArgs args) => Packet?.Invoke(args.CharacteristicValue.ToArray());
    private void OnStatus(BluetoothLEDevice sender, object args)
    {
        if (sender.ConnectionStatus == BluetoothConnectionStatus.Disconnected) Disconnected?.Invoke();
    }
    public void DisposeConnection()
    {
        if (notify is not null) notify.ValueChanged -= OnValue;
        if (device is not null) device.ConnectionStatusChanged -= OnStatus;
        write = notify = null;
        if (session is not null) session.MaintainConnection = false;
        session?.Dispose(); service?.Dispose(); device?.Dispose();
        session = null; service = null; device = null;
    }
    public void Dispose() => DisposeConnection();
}
