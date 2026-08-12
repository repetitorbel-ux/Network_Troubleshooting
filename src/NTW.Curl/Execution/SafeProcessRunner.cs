using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

namespace NTW.Curl.Execution;

public sealed record ProcessRunResult(int ExitCode, string StdOut, string StdErr, int ElapsedMs, bool TimedOut);

public interface IProcessRunner
{
    Task<ProcessRunResult> RunAsync(string executable, IReadOnlyList<string> arguments,
                                    TimeSpan timeout, CancellationToken ct = default);
}

/// <summary>
/// Spec §10 / §24, AC-15. Arguments are passed through ArgumentList — never concatenated into a
/// shell string — so user input cannot inject commands. UseShellExecute is always false.
/// This is the shared execution layer for every adapter, not only curl (plan stage 2).
/// </summary>
public sealed class SafeProcessRunner : IProcessRunner
{
    public async Task<ProcessRunResult> RunAsync(string executable, IReadOnlyList<string> arguments,
                                                 TimeSpan timeout, CancellationToken ct = default)
    {
        var psi = new ProcessStartInfo
        {
            FileName = executable,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        foreach (var arg in arguments) psi.ArgumentList.Add(arg);

        var stdout = new StringBuilder();
        var stderr = new StringBuilder();
        var sw = Stopwatch.StartNew();

        using var process = new Process { StartInfo = psi };
        process.OutputDataReceived += (_, e) => { if (e.Data is not null) stdout.AppendLine(e.Data); };
        process.ErrorDataReceived += (_, e) => { if (e.Data is not null) stderr.AppendLine(e.Data); };

        process.Start();
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeout);

        var timedOut = false;
        try
        {
            await process.WaitForExitAsync(timeoutCts.Token);
        }
        catch (OperationCanceledException)
        {
            timedOut = !ct.IsCancellationRequested;
            TryKill(process);
        }

        sw.Stop();
        return new ProcessRunResult(
            timedOut ? -1 : process.ExitCode,
            stdout.ToString(), stderr.ToString(),
            (int)sw.ElapsedMilliseconds, timedOut);
    }

    private static void TryKill(Process p)
    {
        try { if (!p.HasExited) p.Kill(entireProcessTree: true); } catch { /* best effort */ }
    }
}

/// <summary>§5.11 / AC-21 — startup integrity verification of the bundled curl binary.</summary>
public static class BinaryIntegrity
{
    public static string Sha256File(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }

    public static bool HashesEqual(string? a, string? b)
        => !string.IsNullOrWhiteSpace(a) && !string.IsNullOrWhiteSpace(b)
           && CryptographicOperations.FixedTimeEquals(
                  Encoding.ASCII.GetBytes(a.Trim().ToLowerInvariant()),
                  Encoding.ASCII.GetBytes(b.Trim().ToLowerInvariant()));
}
