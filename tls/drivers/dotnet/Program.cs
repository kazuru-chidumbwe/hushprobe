// .NET SslStream client driver. Arms: default (custom root trust, revocation off, no callback),
// callback (RemoteCertificateValidationCallback returns true; the caller reads sslPolicyErrors).
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

if (args.Length != 4 || (args[0] != "default" && args[0] != "callback"))
{
    Console.Error.WriteLine("usage: ARM PORT NAME CAFILE");
    return 2;
}
string arm = args[0], name = args[2], cafile = args[3];
int port = int.Parse(args[1]);
var root = X509Certificate2.CreateFromPem(File.ReadAllText(cafile));

bool err = false, done = false, app = false, called = false, statusSignal = false;
string emsg = "", ver = "";
SslPolicyErrors seen = SslPolicyErrors.None;
string chainStatus = "";

// SslStream checks no revocation by default; a chain policy's own default (Online) would replace that, so NoCheck keeps it.
var policy = new X509ChainPolicy
{
    TrustMode = X509ChainTrustMode.CustomRootTrust,
    RevocationMode = X509RevocationMode.NoCheck,
};
policy.CustomTrustStore.Add(root);
var opts = new SslClientAuthenticationOptions
{
    TargetHost = name,
    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
    CertificateChainPolicy = policy,
};
if (arm == "callback")
{
    opts.RemoteCertificateValidationCallback = (sender, cert, chain, errors) =>
    {
        called = true;
        seen = errors;
        if (chain != null)
            chainStatus = string.Join(",", chain.ChainStatus.Select(s => s.Status.ToString()));
        return true;
    };
}

using var tcp = new TcpClient();
tcp.ReceiveTimeout = 30000;
tcp.SendTimeout = 30000;
await tcp.ConnectAsync("127.0.0.1", port);
using var ssl = new SslStream(tcp.GetStream(), false);
try
{
    await ssl.AuthenticateAsClientAsync(opts);
    done = true;
    ver = ssl.SslProtocol.ToString();
    await ssl.WriteAsync(Encoding.ASCII.GetBytes("ping\n"));
    await ssl.FlushAsync();
    var buf = new byte[16];
    int n = await ssl.ReadAsync(buf);
    app = Encoding.ASCII.GetString(buf, 0, n).Trim() == "pong";
}
catch (Exception e)
{
    if (!done) { err = true; emsg = e.GetType().FullName + ": " + e.Message + (e.InnerException != null ? " / " + e.InnerException.Message : ""); }
}
var status = new Dictionary<string, object>();
if (arm == "callback" && called)
{
    status["sslPolicyErrors"] = new Dictionary<string, object> { ["value"] = (int)seen, ["text"] = seen.ToString() + (chainStatus != "" ? " [" + chainStatus + "]" : "") };
    statusSignal = done && seen != SslPolicyErrors.None;
}
var outObj = new Dictionary<string, object>
{
    ["arm"] = arm,
    ["lib_version"] = RuntimeInformation.FrameworkDescription,
    ["returned_error"] = err,
    ["error"] = emsg,
    ["handshake_done"] = done,
    ["status_signal"] = statusSignal,
    ["status"] = status,
    ["app_ok"] = app,
    ["version"] = ver,
};
Console.WriteLine(JsonSerializer.Serialize(outObj));
return 0;
