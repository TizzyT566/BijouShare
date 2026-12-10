namespace BijouShare.Server;

// Reads and approvals enforce the exact deadline. Remove stale data on disk even on idle servers.
internal sealed class PendingEnrollmentExpiry(StateStore store, ILogger<PendingEnrollmentExpiry> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try { store.ExpirePendingEnrollments(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                log.LogWarning(ex, "Could not persist expired enrollment cleanup. Will retry on the next sweep.");
            }
        }
    }
}
