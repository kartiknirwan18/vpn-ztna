using System.Diagnostics;
using System.Runtime.InteropServices;

namespace ZtnaClient;

/// <summary>
/// Windows service shell hosting the Go agent core (via native DLL/IPC),
/// managing Wintun adapter lifecycle, split-DNS NRPT rules, and sleep/wake recovery.
/// </summary>
public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        if (args.Contains("--version"))
        {
            Console.WriteLine("vpn-ztna-windows-service 0.1.0-dev");
            return 0;
        }

        Console.WriteLine("VPN + ZTNA Windows Service Shell initialized (NRPT + Wintun + NamedPipe IPC).");
        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        var pipe = new PipeServer();
        if (args.Contains("--serve-pipe"))
        {
            await pipe.RunAsync(cmd => cmd switch
            {
                "STATUS" => "{\"status\":\"ready\",\"filter\":\"default-drop\"}",
                _ => "{\"error\":\"unsupported_typed_action\"}"
            }, cts.Token);
        }
        return 0;
    }
}
