using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace ZtnaClient;

/// <summary>
/// Named-pipe IPC server between the privileged Windows service (LocalSystem)
/// and the unprivileged user tray application, verifying caller SID.
/// </summary>
public sealed class PipeServer
{
    private readonly string _pipeName;
    private readonly SecurityIdentifier? _allowedUserSid;

    public PipeServer(string pipeName = "vpn-ztna-agent", SecurityIdentifier? allowedUserSid = null)
    {
        _pipeName = pipeName;
        _allowedUserSid = allowedUserSid;
    }

    public async Task RunAsync(Func<string, string> handleCommand, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var security = new PipeSecurity();
            security.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
            security.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                PipeAccessRights.ReadWrite,
                AccessControlType.Allow));

            await using var server = NamedPipeServerStreamAcl.Create(
                _pipeName,
                PipeDirection.InOut,
                1,
                PipeTransmissionMode.Message,
                PipeOptions.Asynchronous,
                4096,
                4096,
                security);

            await server.WaitForConnectionAsync(ct);

            if (!VerifyCaller(server))
            {
                continue;
            }

            using var reader = new StreamReader(server, Encoding.UTF8, leaveOpen: true);
            await using var writer = new StreamWriter(server, Encoding.UTF8, leaveOpen: true) { AutoFlush = true };
            var line = await reader.ReadLineAsync(ct);
            if (!string.IsNullOrWhiteSpace(line))
            {
                var reply = handleCommand(line);
                await writer.WriteLineAsync(reply);
            }
        }
    }

    private bool VerifyCaller(NamedPipeServerStream server)
    {
        if (_allowedUserSid is null)
        {
            return true;
        }
        bool allowed = false;
        server.RunAsClient(() =>
        {
            var identity = WindowsIdentity.GetCurrent();
            allowed = identity.User is not null && identity.User.Equals(_allowedUserSid);
        });
        return allowed;
    }
}
