using System.Text.Json;

namespace PrimeBridge;

internal static class Program
{
    [STAThread]
    static void Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        if (args.Length == 2 && args[0] == "--self-test")
        {
            var report = SelfTest().GetAwaiter().GetResult();
            File.WriteAllText(Path.GetFullPath(args[1]), JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true }));
            return;
        }
        if (args.Length == 2 && args[0] == "--diagnose")
        {
            var report = Diagnose().GetAwaiter().GetResult();
            File.WriteAllText(Path.GetFullPath(args[1]), JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true }));
            return;
        }
        if (args.Length == 2 && args[0] == "--render")
        {
            using var form = new BridgeWindow();
            form.CaptureOnly = true; form.ShowInTaskbar = false; form.StartPosition = FormStartPosition.Manual; form.Location = new Point(-30000, -30000);
            form.Show(); Application.DoEvents();
            using var bitmap = new Bitmap(form.Width, form.Height);
            form.DrawToBitmap(bitmap, new Rectangle(Point.Empty, form.Size));
            bitmap.Save(Path.GetFullPath(args[1]));
            return;
        }
        using var mutex = new Mutex(true, "Local\\PrimeBridgeExperiment", out bool acquired);
        if (!acquired) return;
        Application.Run(new TrayContext());
    }

    private static async Task<object> Diagnose()
    {
        try
        {
            var adapter = await Windows.Devices.Bluetooth.BluetoothAdapter.GetDefaultAsync();
            if (adapter is null) return new { status = "no_adapter", observedAt = DateTimeOffset.UtcNow };
            var devices = await BleTransport.ScanAsync();
            return new
            {
                status = "scan_complete",
                observedAt = DateTimeOffset.UtcNow,
                lowEnergy = adapter.IsLowEnergySupported,
                devices = devices.Select(d => new { d.Name, d.Rssi, address = d.Address.ToString("X12") }),
                connectionAttempted = false,
                pairingChanged = false
            };
        }
        catch (Exception e) { return new { status = "scan_failed", error = e.Message, observedAt = DateTimeOffset.UtcNow }; }
    }

    private static async Task<object> SelfTest()
    {
        try
        {
            using var first = new ProtocolProcess();
            var identity = await first.CallAsync(new() { { "op", "init" } });
            var bytes = System.Text.Encoding.UTF8.GetBytes(identity.ToJsonString());
            var encrypted = System.Security.Cryptography.ProtectedData.Protect(bytes, null, System.Security.Cryptography.DataProtectionScope.CurrentUser);
            var restored = System.Security.Cryptography.ProtectedData.Unprotect(encrypted, null, System.Security.Cryptography.DataProtectionScope.CurrentUser);
            if (!bytes.SequenceEqual(restored)) throw new IOException("DPAPI round trip mismatch");
            var input = System.Text.Json.Nodes.JsonNode.Parse(restored)!.AsObject(); input["op"] = "init";
            using var second = new ProtocolProcess();
            var result = await second.CallAsync(input);
            if (identity["xid"]!.GetValue<string>() != result["xid"]!.GetValue<string>()) throw new IOException("Restored identity mismatch");
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(restored);
            return new { status = "passed", cryptoPipe = true, dpapi = true, identityRestored = true, observedAt = DateTimeOffset.UtcNow };
        }
        catch (Exception e) { return new { status = "failed", error = e.Message, observedAt = DateTimeOffset.UtcNow }; }
    }
}

internal sealed class TrayContext : ApplicationContext
{
    private readonly NotifyIcon tray;
    private BridgeWindow? window;
    public TrayContext()
    {
        var menu = new ContextMenuStrip();
        menu.Items.Add("Open Prime Bridge", null, (_, _) => Open());
        menu.Items.Add("Exit", null, (_, _) => ExitThread());
        tray = new NotifyIcon
        {
            Icon = new Icon(Path.Combine(AppContext.BaseDirectory, "Assets", "foundation.ico")),
            Text = "Prime Bridge · connection experiment",
            ContextMenuStrip = menu,
            Visible = true
        };
        tray.DoubleClick += (_, _) => Open();
    }
    private void Open() { if (window is null || window.IsDisposed) window = new BridgeWindow(); window.Show(); window.Activate(); }
    protected override void ExitThreadCore() { window?.Dispose(); tray.Visible = false; tray.Dispose(); base.ExitThreadCore(); }
}
