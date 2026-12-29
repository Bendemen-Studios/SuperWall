using Microsoft.Extensions.DependencyInjection;
using System.Diagnostics;
using Microsoft.Extensions.Hosting;
using System.Security.Principal;

namespace SuperWall.Agent;

public static class Program
{
    public static async Task Main(string[] args)
    {
        var command = args.FirstOrDefault()?.Trim().ToLowerInvariant();

        if (command == "--hvmc-repair")
        {
            Environment.ExitCode = await HvmcUpdaterRepair.RunAsync();
            return;
        }

        if (command == "--self-test-hvmc-repair")
        {
            Environment.ExitCode = HvmcUpdaterRepair.SelfTest();
            return;
        }

        if (command is "-uninstall" or "--uninstall")
        {
            if (!SuperWallUninstaller.IsAdministrator())
            {
                try
                {
                    var elevated = Process.Start(new ProcessStartInfo
                    {
                        FileName = Environment.ProcessPath ?? throw new InvalidOperationException("SuperWall executable path is onbekend."),
                        Arguments = "-uninstall --elevated",
                        UseShellExecute = true,
                        Verb = "runas"
                    });
                    Environment.ExitCode = elevated is null ? 1 : 0;
                }
                catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
                {
                    Environment.ExitCode = 1223;
                }

                return;
            }

            Environment.ExitCode = SuperWallUninstaller.Run();
            return;
        }

        if (command is "-update" or "--update")
        {
            if (!SuperWallUninstaller.IsAdministrator())
            {
                try
                {
                    var elevated = Process.Start(new ProcessStartInfo
                    {
                        FileName = Environment.ProcessPath ?? throw new InvalidOperationException("SuperWall executable path is onbekend."),
                        Arguments = "-update --elevated",
                        UseShellExecute = true,
                        Verb = "runas"
                    });
                    Environment.ExitCode = elevated is null ? 1 : 0;
                }
                catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
                {
                    Environment.ExitCode = 1223;
                }

                return;
            }

            var stateDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "SuperWall");

            Console.WriteLine("SuperWall update controleren...");
            var updated = await new AutoUpdater(stateDir).CheckAndInstallAsync(CancellationToken.None, installNow: true);
            Console.WriteLine(updated
                ? "SuperWall update is gestart. De installer wordt nu weergegeven."
                : "Geen nieuwere SuperWall-release beschikbaar.");
            return;
        }

        if (command is "-version" or "--version")
        {
            if (!SuperWallUninstaller.IsAdministrator())
            {
                Environment.ExitCode = 740;
                return;
            }

            Console.WriteLine(typeof(Program).Assembly.GetName().Version?.ToString(3) ?? "0.5.17");
            return;
        }

        if (command is "-status" or "--status")
        {
            if (!SuperWallUninstaller.IsAdministrator())
            {
                Environment.ExitCode = 740;
                return;
            }

            Environment.ExitCode = SuperWallUninstaller.PrintStatus();
            return;
        }

        var builder = Host.CreateApplicationBuilder(args);
        builder.Services.AddWindowsService(options => options.ServiceName = "SuperWallAgent");
        builder.Services.AddHostedService<PolicySyncService>();
        await builder.Build().RunAsync();
    }
}
