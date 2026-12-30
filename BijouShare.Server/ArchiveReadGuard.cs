using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using BijouShare.Shared;

namespace BijouShare.Server;

// A level-one Windows oplock requires acknowledgement before conflicting backing
// file I/O can proceed. One break permanently returns this open to ordinary reads.
internal sealed class ArchiveReadGuard : IDisposable
{
    private const uint RequestLevelOne = 0x90000, RequestLevelTwo = 0x90004, AcknowledgeBreak = 0x90050;
    private readonly SafeFileHandle file;
    private readonly ManualResetEvent completed = new(false);
    private readonly nint overlapped;
    private RegisteredWaitHandle? callback;
    private readonly object gate = new();
    private bool pending, disposed, levelOne;
    private long deadline;

    private ArchiveReadGuard(SafeFileHandle file)
    {
        this.file = file;
        // Use a private event and suppress IOCP delivery for this native OVERLAPPED.
        var state = new NativeOverlapped { EventHandle = completed.SafeWaitHandle.DangerousGetHandle() | 1 };
        overlapped = Marshal.AllocHGlobal(Marshal.SizeOf<NativeOverlapped>());
        Marshal.StructureToPtr(state, overlapped, false);
    }

    // Level 2 allows other readers but gives no grace period on a break.
    // Only server RAM entries may use this weaker guard, checked on every hit.
    internal bool IsCurrent
    {
        get { lock (gate) return !disposed && pending && !completed.WaitOne(0); }
    }

    internal static ArchiveReadGuard? TryAcquire(SafeFileHandle file, bool shared = false)
    {
        var guard = new ArchiveReadGuard(file);
        try
        {
            if (!guard.Submit(shared ? RequestLevelTwo : RequestLevelOne) && Marshal.GetLastPInvokeError() == 997) // ERROR_IO_PENDING grants the oplock
            {
                guard.pending = true;
                guard.levelOne = !shared;
                if (!shared)
                    guard.callback = ThreadPool.RegisterWaitForSingleObject(guard.completed, (_, _) => guard.OnBreak(),
                        null, Timeout.Infinite, true);
                return guard;
            }
            guard.Dispose();
            return null;
        }
        catch { guard.Dispose(); throw; }
    }

    internal bool TryGrant(StateStore store)
    {
        lock (gate)
        {
            if (!pending || completed.WaitOne(0)) return false;
            // Allow for timer granularity on two independently ticking Windows machines.
            deadline = Environment.TickCount64 + Wire.ArchiveReadMilliseconds + 100;
            store.RegisterArchiveRead(deadline);
            return true;
        }
    }

    internal void Drain() => WaitUntil(Volatile.Read(ref deadline));

    internal static void WaitUntil(long end)
    {
        for (long remaining = end - Environment.TickCount64; remaining > 0; remaining = end - Environment.TickCount64)
            Thread.Sleep((int)Math.Min(remaining, Wire.ArchiveReadMilliseconds + 100));
    }

    // The authenticated owner has discarded its window and stopped using this handle for cached reads.
    internal void EndClientReads() => Interlocked.Exchange(ref deadline, 0);

    private bool Submit(uint code) => DeviceIoControl(file, code, 0, 0, 0, 0, out _, overlapped);

    private void OnBreak()
    {
        lock (gate)
        {
            if (!pending || disposed) return;
            pending = false;
            if (!GetOverlappedResult(file, overlapped, out _, false)) return;
            WaitUntil(deadline);
            Acknowledge();
        }
    }

    private void Acknowledge()
    {
        // The FileStream owns this handle. Closing it here would strand late
        // paging reads even though Windows still has the image mapped.
        completed.Reset();
        if (!Submit(AcknowledgeBreak) && Marshal.GetLastPInvokeError() == 997)
        {
            CancelIoEx(file, overlapped);
            GetOverlappedResult(file, overlapped, out _, true);
        }
    }

    public void Dispose()
    {
        lock (gate)
        {
            if (disposed) return;
            disposed = true;
            callback?.Unregister(null);
            if (pending)
            {
                WaitUntil(deadline);
                CancelIoEx(file, overlapped);
                // A break can win the race with cancellation but lose the race
                // for gate. In that case the callback won't acknowledge it.
                if (GetOverlappedResult(file, overlapped, out _, true) && levelOne)
                    Acknowledge();
                pending = false;
            }
            Marshal.FreeHGlobal(overlapped);
            completed.Dispose();
        }
    }

    [DllImport("kernel32", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle file, uint code, nint input, int inputSize,
        nint output, int outputSize, out uint returned, nint overlapped);
    [DllImport("kernel32", SetLastError = true)]
    private static extern bool GetOverlappedResult(SafeFileHandle file, nint overlapped, out uint transferred, bool wait);
    [DllImport("kernel32", SetLastError = true)]
    private static extern bool CancelIoEx(SafeFileHandle file, nint overlapped);
}
