using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace PrimeBridge;

public sealed class ProtocolProcess : IDisposable
{
    private readonly Process process;
    private readonly SemaphoreSlim serial = new(1, 1);
    public ProtocolProcess()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "prime-bridge-protocol.exe");
        process = Process.Start(new ProcessStartInfo(path)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        })
            ?? throw new IOException("Could not start QuantumLink engine");
        process.ErrorDataReceived += (_, _) => { }; // Never echo crypto diagnostics or input into UI logs.
        process.BeginErrorReadLine();
    }

    public async Task InitializeAsync()
    {
        var directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PrimeBridge");
        var path = Path.Combine(directory, "identity.dpapi");
        JsonObject input = new() { ["op"] = "init" };
        if (File.Exists(path))
        {
            var protectedBytes = await File.ReadAllBytesAsync(path);
            var plaintext = ProtectedData.Unprotect(protectedBytes, null, DataProtectionScope.CurrentUser);
            try { input = JsonNode.Parse(plaintext)!.AsObject(); input["op"] = "init"; }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
        }
        var result = await CallAsync(input);
        if (!File.Exists(path))
        {
            Directory.CreateDirectory(directory);
            var bytes = Encoding.UTF8.GetBytes(result.ToJsonString());
            try
            {
                var encrypted = ProtectedData.Protect(bytes, null, DataProtectionScope.CurrentUser);
                var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
                await File.WriteAllBytesAsync(temporary, encrypted);
                File.Move(temporary, path, false);
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
    }

    public async Task<JsonObject> CallAsync(JsonObject command)
    {
        await serial.WaitAsync();
        try
        {
            if (process.HasExited) throw new IOException("QuantumLink engine stopped");
            await process.StandardInput.WriteLineAsync(command.ToJsonString());
            await process.StandardInput.FlushAsync();
            string? line;
            try { line = await process.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(15)); }
            catch (TimeoutException) { process.Kill(); throw new IOException("QuantumLink engine timed out"); }
            if (line is null || line.Length > 140000) throw new IOException("Invalid QuantumLink engine response");
            var reply = JsonNode.Parse(line)!.AsObject();
            if (reply["ok"]?.GetValue<bool>() != true) throw new IOException(reply["error"]?.GetValue<string>() ?? "QuantumLink request failed");
            return reply["result"]!.AsObject();
        }
        finally { serial.Release(); }
    }

    public void Dispose() { if (!process.HasExited) process.Kill(); process.Dispose(); }
}
