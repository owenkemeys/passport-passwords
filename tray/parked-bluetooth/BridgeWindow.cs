using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading.Channels;

namespace PrimeBridge;

public sealed class BridgeWindow : Form
{
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal bool CaptureOnly { get; set; }
    protected override bool ShowWithoutActivation => CaptureOnly;
    private readonly BleTransport ble = new();
    private readonly Btp btp = new();
    private ProtocolProcess? protocol;
    private CancellationTokenSource lifetime = new();
    private readonly ComboBox devices = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 350 };
    private readonly TextBox identity = new() { Multiline = true, Width = 474, Height = 64, PlaceholderText = "Paste the Prime public identity (CBOR hex)", MaxLength = 32768, ScrollBars = ScrollBars.Vertical };
    private readonly Button scan = new() { Text = "Find Prime", Width = 110, Height = 34 };
    private readonly Button connect = new() { Text = "Connect", Width = 110, Height = 34 };
    private readonly Button pair = new() { Text = "Pair test device", Width = 145, Height = 36, Enabled = false };
    private readonly Button request = new() { Text = "Send connection test", Width = 190, Height = 40, Enabled = false };
    private readonly Label state = new() { Text = "Ready to find your Prime", AutoSize = false, Width = 474, Height = 52, Font = new Font("Segoe UI", 12, FontStyle.Bold) };
    private readonly Label detail = new() { Text = "Scanning only discovers devices. Pairing and test requests are separate actions.", AutoSize = false, Width = 474, Height = 62 };
    private readonly System.Windows.Forms.Timer expiry = new() { Interval = 1000 };
    private DateTimeOffset? deadline;
    private readonly Channel<byte[]> incoming = Channel.CreateBounded<byte[]>(512);
    private bool closing;
    private bool sessionReady;
    private bool busy;

    public BridgeWindow()
    {
        Text = "Prime Bridge"; ClientSize = new Size(530, 620); FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false; StartPosition = FormStartPosition.CenterScreen; BackColor = Color.FromArgb(248, 246, 242);
        Font = new Font("Segoe UI", 10); Icon = new Icon(Path.Combine(AppContext.BaseDirectory, "Assets", "foundation.ico"));
        var stack = new FlowLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(24), FlowDirection = FlowDirection.TopDown, WrapContents = false };
        Controls.Add(stack);
        var heading = new FlowLayoutPanel { Width = 474, Height = 72 };
        heading.Controls.Add(new PictureBox { Image = Icon.ToBitmap(), SizeMode = PictureBoxSizeMode.Zoom, Size = new Size(52, 52), Margin = new Padding(0, 0, 14, 0) });
        heading.Controls.Add(new Label { Text = "Prime Bridge\nConnection experiment", Font = new Font("Segoe UI", 15, FontStyle.Bold), Size = new Size(390, 60) });
        stack.Controls.Add(heading);
        stack.Controls.Add(state);
        stack.Controls.Add(detail);
        var row = new FlowLayoutPanel { Width = 474, Height = 42 };
        row.Controls.Add(devices); row.Controls.Add(scan); stack.Controls.Add(row);
        stack.Controls.Add(connect);
        var identityRow = new FlowLayoutPanel { Width = 474, Height = 38, Margin = new Padding(0, 10, 0, 0) };
        identityRow.Controls.Add(new Label { Text = "Prime public identity", Width = 270, Height = 28 });
        var importIdentity = new Button { Text = "Import identity file", Width = 185, Height = 30 };
        importIdentity.Click += (_, _) =>
        {
            if (sessionReady) { SetState("Disconnect before changing identity", "The connected peer is pinned for this session."); return; }
            using var picker = new OpenFileDialog { Filter = "Prime public identity|prime-bridge-public-identity.txt|Text files|*.txt" };
            if (picker.ShowDialog(this) != DialogResult.OK) return;
            try { if (new FileInfo(picker.FileName).Length > 32768) throw new IOException("Identity file too large"); identity.Text = File.ReadAllText(picker.FileName).Trim(); }
            catch (Exception e) { SetState("Could not load identity", e.Message); }
        };
        identityRow.Controls.Add(importIdentity); stack.Controls.Add(identityRow);
        stack.Controls.Add(identity);
        var actions = new FlowLayoutPanel { Width = 474, Height = 48, Margin = new Padding(0, 10, 0, 0) };
        actions.Controls.Add(pair); actions.Controls.Add(request); stack.Controls.Add(actions);
        var disconnect = new Button { Text = "Disconnect / cancel", Width = 170, Height = 34 };
        stack.Controls.Add(disconnect);
        stack.Controls.Add(new Label { Text = "Requires the experimental KeyOS extension. Use a test device: KeyOS currently supports one QuantumLink companion. Existing Envoy pairing is never removed here.", Size = new Size(474, 80), ForeColor = Color.FromArgb(105, 75, 57), Margin = new Padding(3, 14, 3, 3) });
        scan.Click += async (_, _) => await Run(async () =>
        {
            SetState("Looking for Prime…", "Keep Prime nearby with QuantumLink enabled.");
            var found = await BleTransport.ScanAsync(lifetime.Token); devices.Items.Clear();
            foreach (var item in found) devices.Items.Add(item);
            if (devices.Items.Count > 0) devices.SelectedIndex = 0;
            SetState(found.Count > 0 ? $"Found {found.Count} candidate device(s)" : "No Prime advertisement found", "A scan does not pair or change your device.");
        });
        connect.Click += async (_, _) => await Run(async () =>
        {
            if (devices.SelectedItem is not PrimeDevice selected) throw new IOException("Find and select a Prime first");
            await Disconnect();
            SetState("Connecting…", "Opening the QuantumLink Bluetooth service.");
            using var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
            connectTimeout.CancelAfter(TimeSpan.FromSeconds(25));
            await ble.ConnectAsync(selected, connectTimeout.Token);
            protocol = new ProtocolProcess(); await protocol.InitializeAsync();
            SetState("Bluetooth connected", $"ATT MTU {ble.MaxPdu}. Load the Prime identity to authenticate messages.");
            pair.Enabled = request.Enabled = true;
        });
        pair.Click += async (_, _) => await Run(async () =>
        {
            if (MessageBox.Show(this, "Pair only an unpaired TEST Prime. This establishes Prime Bridge as its QuantumLink companion. Continue?", "Pair test device", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            await LoadPeer(); await Send(await Engine(new() { { "op", "pair" } }));
            SetState("Pairing request sent", "Waiting for an authenticated pairing response. This is not test approval.");
        });
        request.Click += async (_, _) => await Run(async () =>
        {
            if (deadline is not null) throw new IOException("A test is already pending");
            await LoadPeer();
            var result = await Engine(new() { { "op", "request" }, { "request_id", Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant() } });
            deadline = DateTimeOffset.FromUnixTimeSeconds(result["expires_at"]!.GetValue<long>());
            await Send(result); expiry.Start();
            SetState("Check your Prime", "Approve or reject the connection test on Prime. Nothing will be executed.");
        });
        disconnect.Click += async (_, _) => await Disconnect();
        expiry.Tick += async (_, _) =>
        {
            if (deadline is { } until && DateTimeOffset.UtcNow >= until)
            {
                deadline = null; expiry.Stop(); await Run(async () => { await Engine(new() { { "op", "cancel" } }); SetState("Test expired", "No approval received. You can send a fresh test."); });
            }
        };
        ble.Packet += packet => { if (!incoming.Writer.TryWrite(packet)) Post(async () => { await Disconnect(); SetState("Receive queue full", "Connection closed without approval."); }); };
        ble.Disconnected += () => Post(async () => { await Disconnect(); SetState("Disconnected", "Pending tests were cancelled. No approval is assumed."); });
        Shown += (_, _) => _ = ProcessIncoming();
    }

    private async Task ProcessIncoming()
    {
        try
        {
            await foreach (var packet in incoming.Reader.ReadAllAsync(lifetime.Token))
            {
                try
                {
                    var payload = btp.Receive(packet); if (payload is null || !sessionReady) continue;
                    var result = await Engine(new() { { "op", "receive" }, { "payload", Convert.ToHexString(payload).ToLowerInvariant() } });
                    await Send(result);
                    var eventName = result["event"]?.GetValue<string>();
                    if (eventName is "approved" or "rejected")
                    {
                        deadline = null; expiry.Stop(); SetState(eventName == "approved" ? "Approved on Prime" : "Rejected on Prime", "Authenticated response matched this connection test. No action was executed.");
                    }
                    else if (eventName == "paired") SetState("QuantumLink paired", "Send a connection test, then respond on Prime.");
                }
                catch (Exception e) { await Disconnect(); SetState("Message rejected", e.Message); }
            }
        }
        catch (OperationCanceledException) { }
    }
    private async Task LoadPeer()
    {
        if (!ble.Connected) throw new IOException("Connect to Prime first");
        if (sessionReady) return;
        var value = string.Concat(identity.Text.Where(c => !char.IsWhiteSpace(c)));
        if (value.Length == 0) throw new IOException("Paste Prime's public identity first");
        await Engine(new() { { "op", "peer" }, { "xid", value } }); sessionReady = true; identity.ReadOnly = true;
    }
    private Task<JsonObject> Engine(JsonObject input) => (protocol ?? throw new IOException("Connect first")).CallAsync(input);
    private async Task Send(JsonObject result)
    {
        if (result["outbound"] is { } outbound)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token); timeout.CancelAfter(TimeSpan.FromSeconds(20));
            await ble.SendAsync(Convert.FromHexString(outbound.GetValue<string>()), timeout.Token);
        }
    }
    private async Task Disconnect()
    {
        deadline = null; expiry.Stop(); sessionReady = false; identity.ReadOnly = false; pair.Enabled = request.Enabled = false;
        ble.DisposeConnection(); btp.Clear(); while (incoming.Reader.TryRead(out _)) { }
        if (protocol is not null) { try { await protocol.CallAsync(new() { { "op", "cancel" } }); } catch { } protocol.Dispose(); protocol = null; }
        if (!closing) SetState("Disconnected", "No pending approval. Your stored Windows identity is retained.");
    }
    private async Task Run(Func<Task> action)
    {
        if (busy) return; busy = true; scan.Enabled = connect.Enabled = false;
        try { await action(); }
        catch (Exception e) { await Disconnect(); SetState("Could not complete the test", e.Message); }
        finally { busy = false; scan.Enabled = connect.Enabled = true; }
    }
    private void SetState(string title, string message) { if (closing) return; state.Text = title; detail.Text = message; }
    private void Post(Func<Task> action) { if (!closing && IsHandleCreated) BeginInvoke(async () => await action()); }
    protected override void Dispose(bool disposing)
    {
        if (disposing) { closing = true; expiry.Dispose(); lifetime.Cancel(); ble.Dispose(); protocol?.Dispose(); lifetime.Dispose(); }
        base.Dispose(disposing);
    }
}
