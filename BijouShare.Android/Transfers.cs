using Android.Content;
using Android.Graphics;
using Android.Views;
using Android.Widget;
using BijouShare.Shared;
using Icons = BijouShare.Mobile.Resource.Drawable;

namespace BijouShare.Mobile;

public sealed partial class MainActivity
{
    private void Transfers()
    {
        var stats = Card(vertical: 14);
        var head = Stack(stats, true);
        Icon(head, Icons.bs_activity, 21, 8);
        Label(head, "File transfers", 18, true, true);
        var peak = Label(head, "", 12);
        peak.SetTextColor(Secondary);
        var chart = new Chart(this);
        stats.AddView(chart, Fill, Dp(104));
        var timeline = Stack(stats, true);
        Label(timeline, "60s ago", 11, flex: true);
        Label(timeline, "Now", 11);
        Divider(stats, 10);
        var speeds = new TextView[3];
        var totals = new TextView[3];

        TextView Cell(LinearLayout row, string text, float weight, bool bold = false, bool header = false)
        {
            var cell = Label(row, text, header ? 12 : 14, bold);
            cell.LayoutParameters = new LinearLayout.LayoutParams(0, Fit, weight);
            cell.Gravity = GravityFlags.End;
            cell.FontFeatureSettings = "tnum";
            if (header) cell.SetTextColor(Secondary);
            return cell;
        }

        var cols = Stack(stats, true);
        Cell(cols, "Transfer", 1, header: true).Gravity = GravityFlags.Start;
        Cell(cols, "Speed", 1.15f, header: true);
        Cell(cols, "Total", 1.35f, header: true);
        string[] labels = ["Read", "Write", "Total"];
        for (int i = 0; i < labels.Length; i++)
        {
            var metric = Stack(stats, true);
            metric.SetPadding(0, Dp(6), 0, 0);
            var key = Stack(row: true);
            metric.AddView(key, new LinearLayout.LayoutParams(0, Fit, 1));
            var mark = new View(this) { Background = Tile(Chart.Inks[i], 2) };
            key.AddView(mark, new LinearLayout.LayoutParams(Dp(12), Dp(3)) { MarginEnd = Dp(7) });
            Label(key, labels[i], 14, true).SetTextColor(Chart.Inks[i]);
            speeds[i] = Cell(metric, "", 1.15f, i == 2);
            totals[i] = Cell(metric, "", 1.35f, i == 2);
        }
        TransferSnapshot? previous = null;
        void Update()
        {
            var snapshot = Phone.Client.Meter.SnapshotAt(TransferMeter.CurrentSecond, compactIdle: true);
            if (previous != null && previous.ReadBytes == snapshot.ReadBytes && previous.WriteBytes == snapshot.WriteBytes &&
                previous.Samples.AsSpan().SequenceEqual(snapshot.Samples)) return;
            previous = snapshot;
            var now = snapshot.Samples.LastOrDefault();
            long[] counts = [snapshot.ReadBytes, snapshot.WriteBytes, snapshot.ReadBytes + snapshot.WriteBytes];
            for (int i = 0; i < counts.Length; i++)
            {
                speeds[i].Text = Bytes(Chart.At(now, i)) + "/s";
                totals[i].Text = Bytes(counts[i]);
                totals[i].ContentDescription = $"{labels[i]} {counts[i]:N0} bytes";
            }
            var max = snapshot.Samples.Length == 0 ? 0 : snapshot.Samples.Max(s => Chart.At(s, 2));
            peak.Text = max > 0 ? "Peak  " + Bytes(max) + "/s" : "Idle";
            chart.Plot(snapshot.Samples, max);
        }
        stats.Click += (_, _) =>
        {
            var t = Phone.Client.Meter.Totals();
            new Android.App.AlertDialog.Builder(this)!.SetTitle("Transfer totals")!
                .SetMessage($"Read     {t.ReadBytes:N0} B\nWrite     {t.WriteBytes:N0} B\nTotal     {t.ReadBytes + t.WriteBytes:N0} B")!
                .SetPositiveButton("Close", (_, _) => { })!.Show();
        };
        stats.TooltipText = "Show exact byte counts";
        onTick += Update;
        Update();
    }

    private sealed class Chart(Context context) : View(context)
    {
        public static readonly Color[] Inks = [Color.Rgb(172, 201, 235), Color.Rgb(200, 181, 224), White];
        private TransferSample[] samples = [];
        private float peak;
        public static long At(TransferSample s, int i) => i == 0 ? s.ReadBytes : i == 1 ? s.WriteBytes : s.ReadBytes + s.WriteBytes;
        public void Plot(TransferSample[] values, long max)
        {
            samples = values;
            peak = Math.Max(1, max);
            Invalidate();
        }

        protected override void OnDraw(Canvas canvas)
        {
            base.OnDraw(canvas);
            float dp = Resources!.DisplayMetrics!.Density;
            float top = 6 * dp, bottom = Height - top, right = Width - 4 * dp;
            using var paint = new Paint(PaintFlags.AntiAlias) { Color = Fine, StrokeWidth = 1 };
            for (int i = 0; i <= 4; i++)
            {
                float y = top + (bottom - top) * i / 4;
                canvas.DrawLine(0, y, right, y, paint);
            }
            for (int i = 0; i <= 12; i++)
                canvas.DrawLine(right * i / 12, top, right * i / 12, bottom, paint);
            if (samples.Length < 2)
            {
                paint.Color = Muted;
                paint.StrokeWidth = dp;
                canvas.DrawLine(0, bottom, right, bottom, paint);
                return;
            }
            float step = right / (samples.Length - 1);
            float Y(int j, int line) => bottom - (bottom - top) * (At(samples[j], line) / peak);
            for (int line = 2; line >= 0; line--)
            {
                if (line != 2 && !samples.Any(s => At(s, line) > 0)) continue;
                using var path = new Android.Graphics.Path();
                path.MoveTo(0, Y(0, line));
                for (int j = 1; j < samples.Length; j++) path.LineTo(j * step, Y(j, line));
                if (line == 2)
                {
                    using var area = new Android.Graphics.Path(path);
                    area.LineTo(right, bottom);
                    area.LineTo(0, bottom);
                    area.Close();
                    using var fill = new LinearGradient(0, top, 0, bottom, Color.Argb(53, 220, 227, 248),
                        Color.Transparent, Shader.TileMode.Clamp!);
                    paint.SetShader(fill);
                    canvas.DrawPath(area, paint);
                    paint.SetShader(null);
                }
                paint.SetStyle(Paint.Style.Stroke!);
                paint.StrokeWidth = dp * (line == 2 ? 1.9f : 1.2f);
                paint.Color = Inks[line];
                canvas.DrawPath(path, paint);
            }
            paint.SetStyle(Paint.Style.Fill!);
            paint.Color = White;
            canvas.DrawCircle(right, Y(samples.Length - 1, 2), 2.7f * dp, paint);
        }
    }
}
