using Microsoft.Win32;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace SuperWall.Agent;

// A fixed-purpose HVMC repair, not a remote command runner. The service only
// launches its own installed binary in the enrolled, non-admin user's session.
// All downloads and writes to that user's HVMC directory happen as that user.
internal static class HvmcUpdaterRepair
{
    private static readonly Version RepairVersion = new(3, 108);
    private const string AgentHash = "959e4931d494a910ef83bbf608742826d67301043089aa23427ce208e34ef181";
    private const long AgentLength = 73561851;
    private const string ReleaseUrl = "https://accounts.hvmc.nl/v1/launcher/releases/launcher/current";
    private const string AgentUrl = "https://github.com/Bendemen-Studios/HVMC/releases/download/v3.108/HVMC.UpdateAgent.exe";
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const uint CreateUnicodeEnvironment = 0x400;
    private const uint CreateNoWindow = 0x08000000;

    public static bool TryStartForTargetUser()
    {
        if (!OperatingSystem.IsWindows()) return false;
        using var serviceIdentity = WindowsIdentity.GetCurrent();
        if (!serviceIdentity.IsSystem) return false;
        var target = WindowsUserScope.TargetSid();
        if (target is null) return false;
        var executable = Environment.ProcessPath;
        var installed = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "SuperWall Kids", "SuperWall.Agent.exe");
        // Never start an executable selected by a dashboard or from a user-writable directory.
        if (executable is null || !string.Equals(executable, installed, StringComparison.OrdinalIgnoreCase))
            return false;
        var session = WTSGetActiveConsoleSessionId();
        if (session == uint.MaxValue || !WTSQueryUserToken(session, out var token)) return false;
        try
        {
            using var user = new WindowsIdentity(token);
            if (user.IsSystem || user.User is null || !user.User.Equals(target) ||
                new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator))
                return false;
            if (!CreateEnvironmentBlock(out var environment, token, false)) return false;
            try
            {
                var startup = new StartupInfo { cb = Marshal.SizeOf<StartupInfo>(), lpDesktop = @"winsta0\default" };
                var args = new StringBuilder("\"" + executable + "\" --hvmc-repair");
                if (!CreateProcessAsUser(token, executable, args, IntPtr.Zero, IntPtr.Zero, false,
                    CreateUnicodeEnvironment | CreateNoWindow, environment, Path.GetDirectoryName(executable),
                    ref startup, out var process)) return false;
                CloseHandle(process.hThread);
                CloseHandle(process.hProcess);
                return true;
            }
            finally { DestroyEnvironmentBlock(environment); }
        }
        finally { CloseHandle(token); }
    }

    private static Version? ReadVersion(string path)
    {
        if (!File.Exists(path)) return null;
        var v = FileVersionInfo.GetVersionInfo(path);
        return v.FileMajorPart > 0 ? new Version(v.FileMajorPart, v.FileMinorPart) : null;
    }

    private static async Task<bool> IsApprovedAsync(HttpClient client, CancellationToken ct)
    {
        using var response = await client.GetAsync(ReleaseUrl, ct);
        if (!response.IsSuccessStatusCode) return false;
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStreamAsync(ct));
        return IsApproved(doc.RootElement);
    }

    private static bool IsApproved(JsonElement value)
    {
        if (!value.TryGetProperty("version", out var version) || version.ValueKind != JsonValueKind.String ||
            !value.TryGetProperty("sourceRef", out var tag) || tag.ValueKind != JsonValueKind.String ||
            !value.TryGetProperty("allowDowngrade", out var downgrade) || downgrade.ValueKind != JsonValueKind.False)
            return false;
        // A later normally approved release can also be handled by the known
        // repair agent. Never bootstrap into a deliberately selected rollback.
        return Version.TryParse(version.GetString(), out var selected) &&
            selected.Build == -1 && selected.Revision == -1 && selected >= RepairVersion &&
            tag.GetString() == $"v{selected.Major}.{selected.Minor}";
    }

    private static bool IsAgentRunning(string agent)
    {
        foreach (var process in Process.GetProcessesByName("HVMC.UpdateAgent"))
        {
            using (process)
            {
                try { if (string.Equals(process.MainModule?.FileName, agent, StringComparison.OrdinalIgnoreCase)) return true; }
                catch { }
            }
        }
        return false;
    }

    private static void RegisterStartup(string agent, string launcher)
    {
        using var key = Registry.CurrentUser.CreateSubKey(RunKey, true);
        if (key is null) throw new IOException("HVMC startup registration unavailable.");
        key.SetValue("HVMC Update Agent", $"\"{agent}\" --target \"{launcher}\"", RegistryValueKind.String);
    }

    private static void RegisterAndStart(string agent, string launcher)
    {
        RegisterStartup(agent, launcher);
        if (!IsAgentRunning(agent))
            using (Process.Start(new ProcessStartInfo {
                FileName = agent, WorkingDirectory = Path.GetDirectoryName(agent)!,
                UseShellExecute = false, CreateNoWindow = true,
                ArgumentList = { "--target", launcher }
            })) { }
    }

    private static async Task<bool> VerifyAgentAsync(string path, CancellationToken ct)
    {
        if (!File.Exists(path) || new FileInfo(path).Length != AgentLength) return false;
        await using var stream = File.OpenRead(path);
        return Convert.ToHexString(await SHA256.HashDataAsync(stream, ct)).Equals(AgentHash, StringComparison.OrdinalIgnoreCase)
            && ReadVersion(path) == RepairVersion;
    }

    public static async Task<int> RunAsync()
    {
        if (!OperatingSystem.IsWindows()) return 0;
        using var identity = WindowsIdentity.GetCurrent();
        // This is a per-user process, never an installer executed as SYSTEM.
        if (identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return 2;
        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Bendemen", "HVMC");
        var app = Path.Combine(root, "App");
        var launcher = Path.Combine(app, "HVMC.exe");
        var agent = Path.Combine(app, "HVMC.UpdateAgent.exe");
        if (!File.Exists(launcher)) return 0; // No new HVMC installation or registration.
        var logDir = Path.Combine(root, "UpdateAgent");
        void Log(string message) {
            try { Directory.CreateDirectory(logDir); File.AppendAllText(Path.Combine(logDir, "superwall-repair.log"), $"{DateTime.UtcNow:O} {message}\n"); }
            catch { }
        }
        try
        {
            Directory.CreateDirectory(logDir);
            // Lock in the user's directory to avoid concurrent downloads.
            using var repairLock = new FileStream(Path.Combine(logDir, "superwall-repair.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            var local = ReadVersion(launcher);
            var existing = ReadVersion(agent);
            if (local is null || local > RepairVersion || existing > RepairVersion) return 0;
            using var ct = new CancellationTokenSource(TimeSpan.FromMinutes(10));
            using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(10) };
            if (!await IsApprovedAsync(http, ct.Token)) return 0;
            if (IsAgentRunning(agent))
            {
                if (existing is not null) RegisterStartup(agent, launcher);
                return 0;
            }

            if (!await VerifyAgentAsync(agent, ct.Token))
            {
                var temp = Path.Combine(app, $"HVMC-repair-{Guid.NewGuid():N}.exe");
                try
                {
                    using var response = await http.GetAsync(AgentUrl, HttpCompletionOption.ResponseHeadersRead, ct.Token);
                    response.EnsureSuccessStatusCode();
                    if (response.Content.Headers.ContentLength is long length && length != AgentLength)
                        throw new InvalidDataException("Unexpected HVMC agent size.");
                    await using (var input = await response.Content.ReadAsStreamAsync(ct.Token))
                    await using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        var buffer = new byte[81920];
                        long total = 0;
                        int read;
                        while ((read = await input.ReadAsync(buffer, ct.Token)) != 0)
                        {
                            total += read;
                            if (total > AgentLength) throw new InvalidDataException("HVMC agent exceeds expected size.");
                            await output.WriteAsync(buffer.AsMemory(0, read), ct.Token);
                        }
                    }
                    if (!await VerifyAgentAsync(temp, ct.Token)) throw new InvalidDataException("HVMC agent checksum or version mismatch.");
                    if (!await IsApprovedAsync(http, ct.Token) || IsAgentRunning(agent) ||
                        ReadVersion(agent) > RepairVersion || ReadVersion(launcher) > RepairVersion) return 0;
                    File.Move(temp, agent, true);
                }
                finally { try { File.Delete(temp); } catch { } }
            }
            RegisterAndStart(agent, launcher);
            Log("Verified HVMC updater registered and started.");
            return 0;
        }
        catch (Exception ex) { Log("HVMC updater repair deferred: " + ex.GetType().Name); return 1; }
    }

    internal static int SelfTest()
    {
        foreach (var (json, expected) in new[] {
            ("{\"version\":\"3.108\",\"sourceRef\":\"v3.108\",\"allowDowngrade\":false}", true),
            ("{\"version\":\"3.109\",\"sourceRef\":\"v3.109\",\"allowDowngrade\":false}", true),
            ("{\"version\":\"3.99\",\"sourceRef\":\"v3.99\",\"allowDowngrade\":false}", false),
            ("{\"version\":\"3.108\",\"sourceRef\":\"v3.108\",\"allowDowngrade\":true}", false),
            ("{\"version\":\"3.108\",\"sourceRef\":\"v3.99\",\"allowDowngrade\":false}", false),
            ("{\"version\":\"3.108\",\"sourceRef\":\"v3.108\"}", false)
        })
        {
            using var doc = JsonDocument.Parse(json);
            if (IsApproved(doc.RootElement) != expected) return 1;
        }
        return 0;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo {
        public int cb;
        public string? lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInfo { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }
    [DllImport("kernel32.dll")] private static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("Wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr token);
    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool CreateEnvironmentBlock(out IntPtr environment, IntPtr token, bool inherit);
    [DllImport("userenv.dll")] private static extern bool DestroyEnvironmentBlock(IntPtr environment);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessAsUser(IntPtr token, string applicationName, StringBuilder commandLine,
        IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles, uint creationFlags,
        IntPtr environment, string? currentDirectory, ref StartupInfo startupInfo, out ProcessInfo processInformation);
}
