# CWE-59
applicability: native
context: .NET worker running as root on Linux, writing into a directory owned by the app's service account

## Vulnerable
```csharp
// Nightly job, runs as root. /var/lib/shop/reports is owned by the "shop" service user.
public sealed class SalesReportJob(IReportBuilder builder)
{
    private const string ReportDir = "/var/lib/shop/reports";

    public async Task RunAsync(CancellationToken ct)
    {
        string report = await builder.BuildDailyCsvAsync(ct);
        string path = Path.Combine(ReportDir, "daily-sales.csv");
>>>         await File.WriteAllTextAsync(path, report, ct);
    }
}
```

## Secure
```csharp
// Nightly job, runs as root. /var/lib/shop/reports is owned by the "shop" service user.
public sealed class SalesReportJob(IReportBuilder builder)
{
    private const string ReportDir = "/var/lib/shop/reports";

    public async Task RunAsync(CancellationToken ct)
    {
        string report = await builder.BuildDailyCsvAsync(ct);
        string path = Path.Combine(ReportDir, "daily-sales.csv");
+++         File.Delete(path); // deletes a link itself, never the file it points to
        // CreateNew = O_CREAT | O_EXCL: fails if anything (even a link) appears at path again
+++         await using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write);
        await using var writer = new StreamWriter(stream);
        await writer.WriteAsync(report.AsMemory(), ct);
    }
}
```

## Why
`File.WriteAllTextAsync` opens the path with "create or truncate" and follows a symlink. Whoever controls the `shop` account (for example through a bug in the web app) can replace `daily-sales.csv` with a link to `/etc/sudoers.d/shop` or `/root/.ssh/authorized_keys`, and the root job overwrites that file. Linux's `protected_symlinks` doesn't help, because this is not a sticky world-writable directory like `/tmp`.

## Fix
`FileMode.CreateNew` maps to `O_CREAT | O_EXCL`, which never follows a link: if anything exists at the path, the open fails instead of writing through it. `File.Delete` removes the old report (or a planted link) without touching its target. This protects only the file name itself: the open still follows links in the directories above it, which is safe here only because `shop` can't replace `/var/lib/shop/reports` itself. Simpler still: run the job as the `shop` user, or write to a directory only root can change.
