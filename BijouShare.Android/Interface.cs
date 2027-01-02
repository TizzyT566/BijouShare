using Android.Content;
using Android.Content.Res;
using Android.Graphics;
using Android.Graphics.Drawables;
using Android.Views;
using Android.Widget;
using Orientation = Android.Widget.Orientation;
using Icons = BijouShare.Mobile.Resource.Drawable;

namespace BijouShare.Mobile;

public sealed partial class MainActivity
{
    private static readonly Color Dark = Color.Rgb(11, 14, 19), Shell = Color.Rgb(16, 21, 30),
        Panel = Color.Rgb(21, 26, 34), Raised = Color.Rgb(32, 39, 51), Edge = Color.Rgb(44, 53, 68),
        White = Color.Rgb(244, 247, 253), Muted = Color.Rgb(168, 181, 202),
        Blue = Color.Rgb(135, 185, 255), Violet = Color.Rgb(184, 165, 250),
        Mint = Color.Rgb(99, 215, 188), Amber = Color.Rgb(248, 187, 111),
        Red = Color.Rgb(255, 146, 156), ActiveTab = Color.Rgb(32, 62, 102);
    private static Color Wash(Color color, int opacity = 32) => Color.Argb(opacity, color.R, color.G, color.B);
    private static readonly Typeface Medium = Typeface.Create("sans-serif-medium", TypefaceStyle.Normal)!;
    private int Dp(int value) => (int)Math.Round(value * Resources!.DisplayMetrics!.Density);
    // Size text-heavy rows by the available width at the user's font scale.
    // A phone in split screen can have less space than a small handset.
    private int TextWidth => (int)(Resources!.Configuration!.ScreenWidthDp /
        Math.Max(1f, Resources.Configuration.FontScale));
    private bool Compact => TextWidth < 355;
    private bool Narrow => TextWidth < 300;

    private GradientDrawable Tile(Color color, int radius, bool outline = false)
    {
        var box = new GradientDrawable();
        box.SetColor(color);
        box.SetCornerRadius(Dp(radius));
        if (outline) box.SetStroke(Math.Max(1, Dp(1) / 2), Edge);
        return box;
    }

    private RippleDrawable Touch(Color color, int radius, bool border = false) =>
        new(ColorStateList.ValueOf(Wash(Blue, 58)), Tile(color, radius, border), Tile(White, radius));

    private LinearLayout Stack(LinearLayout? parent = null, bool row = false)
    {
        var stack = new LinearLayout(this) { Orientation = row ? Orientation.Horizontal : Orientation.Vertical };
        if (row) stack.SetGravity(GravityFlags.CenterVertical);
        parent?.AddView(stack, Fill, Fit);
        return stack;
    }

    private LinearLayout Expand(LinearLayout parent, bool row = false)
    {
        var stack = Stack(row: row);
        parent.AddView(stack, new LinearLayout.LayoutParams(0, Fit, 1));
        return stack;
    }

    private LinearLayout Card(int top = 12, int vertical = 10, Color? accent = null)
    {
        var stack = Stack();
        var background = Tile(Panel, 15, true);
        if (accent is { } tone)
        {
            var wash = new GradientDrawable(GradientDrawable.Orientation.TlBr,
                [Wash(tone, 27).ToArgb(), Wash(tone, 2).ToArgb()]);
            wash.SetCornerRadius(Dp(15));
            wash.SetStroke(Math.Max(1, Dp(1) / 2), Wash(tone, 54));
            stack.Background = new LayerDrawable([background, wash]);
        }
        else stack.Background = background;
        int side = Dp(Compact ? 11 : 14);
        stack.SetPadding(side, Dp(vertical), side, Dp(vertical));
        content.AddView(stack, new LinearLayout.LayoutParams(Fill, Fit) { TopMargin = Dp(top) });
        return stack;
    }

    private void Divider(LinearLayout box, int gap = 5, int inset = 0)
    {
        var line = new View(this);
        line.SetBackgroundColor(Edge);
        box.AddView(line, new LinearLayout.LayoutParams(Fill, Math.Max(1, Dp(1) / 2))
            { TopMargin = Dp(gap), BottomMargin = Dp(gap), MarginStart = Dp(inset) });
    }

    private TextView Label(LinearLayout parent, string text, int size = 14, bool strong = false, bool flex = false)
    {
        var label = new TextView(this) { Text = text, TextSize = size };
        label.SetIncludeFontPadding(false);
        label.SetTextColor(strong ? White : Muted);
        if (strong) label.Typeface = size >= 18 ? Typeface.DefaultBold : Medium;
        if (strong && size >= 17) label.LetterSpacing = size >= 22 ? -.027f : -.013f;
        label.SetPadding(0, Dp(2), 0, Dp(2));
        parent.AddView(label, new LinearLayout.LayoutParams(flex ? 0 : parent.Orientation == Orientation.Horizontal ? Fit : Fill,
            Fit, flex ? 1 : 0));
        return label;
    }

    private void Tappable(View view, string hint, Action action)
    {
        if (view.MinimumHeight < Dp(48)) view.SetMinimumHeight(Dp(48));
        view.ContentDescription = hint;
        view.Focusable = true;
        view.Background = Touch(Color.Transparent, 9);
        view.Click += (_, _) => Guard(action);
    }

    private ImageView Icon(LinearLayout parent, int id, int size, int gap = 0, bool tile = false, Color? tint = null)
    {
        var icon = new ImageView(this);
        icon.SetImageResource(id);
        icon.ImportantForAccessibility = ImportantForAccessibility.No;
        if (tile || tint != null) icon.SetColorFilter(tint ?? Blue);
        if (tile)
        {
            icon.Background = Tile(Wash(tint ?? Blue), 10);
            int inset = Dp(size / 4);
            icon.SetPadding(inset, inset, inset, inset);
        }
        parent.AddView(icon, new LinearLayout.LayoutParams(Dp(size), Dp(size)) { MarginEnd = Dp(gap) });
        return icon;
    }

    private ImageButton IconAction(LinearLayout parent, int id, string hint, Action action)
    {
        var button = new ImageButton(this) { TooltipText = hint };
        button.SetImageResource(id);
        button.SetColorFilter(Muted);
        button.SetPadding(0, 0, 0, 0);
        Tappable(button, hint, action);
        parent.AddView(button, Dp(48), Dp(48));
        return button;
    }

    private Button ActionButton(LinearLayout parent, string title, Action clicked, bool primary = false,
        bool flex = false, int icon = 0, bool outlined = false)
    {
        var b = new Button(this) { Text = title, TextSize = 14, Gravity = GravityFlags.Center, Typeface = Medium };
        b.SetAllCaps(false);
        b.SetIncludeFontPadding(false);
        b.SetMinWidth(Dp(48));
        b.SetMinimumWidth(Dp(48));
        b.SetMinHeight(Dp(48));
        b.SetMinimumHeight(Dp(48));
        var ink = primary ? Dark : outlined ? White : Blue;
        b.SetTextColor(ink);
        b.Background = new InsetDrawable(Touch(primary ? Blue : outlined ? Raised : Color.Transparent, 10, outlined),
            0, Dp(5), 0, Dp(5));
        b.StateListAnimator = null;
        int inset = Dp(Compact ? 9 : 12);
        b.SetPadding(inset, Dp(10), inset, Dp(10));
        b.SetSingleLine(false);
        if (icon != 0)
        {
            var glyph = GetDrawable(icon)!.Mutate()!;
            glyph.SetTint(ink);
            glyph.SetBounds(0, 0, Dp(17), Dp(17));
            b.SetCompoundDrawablesRelative(glyph, null, null, null);
            b.CompoundDrawablePadding = Dp(6);
        }
        b.Click += (_, _) => Guard(clicked);
        // Weight distributes width only in a horizontal row. In a column a
        // flexible button should fill the width and keep its natural height.
        var weighted = flex && parent.Orientation == Orientation.Horizontal;
        parent.AddView(b, new LinearLayout.LayoutParams(weighted ? 0 : flex ? Fill : Fit, Fit, weighted ? 1 : 0));
        return b;
    }

    private LinearLayout Heading(string text, int size = 26, int top = 0)
    {
        var row = Stack(content, !Narrow);
        row.SetPadding(0, Dp(top), 0, 0);
        row.SetMinimumHeight(Dp(size > 19 ? 44 : 25));
        Label(row, text, size, true, !Narrow);
        return row;
    }

    private LinearLayout Section(string title) => Heading(title, 16, 15);

    private LinearLayout BackHeading(string title, Action back)
    {
        var group = Narrow ? Stack(content) : content;
        var row = Stack(group, true);
        BackButton(row, "Back", back);
        Label(row, title, Compact ? 21 : 24, true, true);
        return Narrow ? group : row;
    }

    private void BackButton(LinearLayout row, string label, Action back)
    {
        var button = IconAction(row, Icons.bs_back, label, back);
        button.LayoutParameters = new LinearLayout.LayoutParams(Dp(48), Dp(48)) { MarginStart = -Dp(12) };
    }

    private TextView Badge(LinearLayout parent, string text, Color color)
    {
        var chip = Label(parent, text, 12, true);
        chip.SetTextColor(color);
        chip.Background = Tile(Wash(color), 8);
        chip.SetPadding(Dp(8), Dp(4), Dp(8), Dp(4));
        chip.LayoutParameters = new LinearLayout.LayoutParams(Fit, Fit)
            { MarginStart = parent.Orientation == Orientation.Horizontal ? Dp(6) : 0, MarginEnd = Dp(5) };
        return chip;
    }

    private ScrollView DialogContent(LinearLayout body)
    {
        body.SetPadding(Dp(20), Dp(10), Dp(20), Dp(6));
        var viewport = new ScrollView(this);
        viewport.AddView(body, Fill, Fit);
        return viewport;
    }

    // Android's default alert item template truncates filenames, device IDs and
    // server suffixes. Keep all identifying text visible in a scrolling list.
    private void Choose(string title, string[] choices, Action<int> selected)
    {
        new Android.App.AlertDialog.Builder(this)!.SetTitle(title)!
            .SetAdapter(new ChoiceAdapter(this, choices), (_, e) => Guard(() => selected(e.Which)))!
            .SetNegativeButton("Cancel", (_, _) => { })!.Show();
    }

    private sealed class ChoiceAdapter(MainActivity owner, string[] choices) : BaseAdapter<string>
    {
        public override int Count => choices.Length;
        public override string this[int position] => choices[position];
        public override long GetItemId(int position) => position;
        public override View GetView(int position, View? convertView, ViewGroup? parent)
        {
            var text = convertView as TextView;
            if (text == null)
            {
                text = new TextView(owner) { TextSize = 16, Gravity = GravityFlags.CenterVertical };
                text.SetTextColor(White);
                text.SetMinimumHeight(owner.Dp(52));
                text.SetPadding(owner.Dp(22), owner.Dp(12), owner.Dp(22), owner.Dp(12));
            }
            text.Text = choices[position];
            return text;
        }
    }

    private void Hint(string message, int icon = 0)
    {
        var row = Stack(content, true);
        row.SetPadding(Dp(2), Dp(12), Dp(2), Dp(4));
        Icon(row, icon == 0 ? Icons.bs_info : icon, 17, 10, tint: Blue);
        Label(row, message, 13, flex: true);
    }

    private void Empty(int icon, string title, string body)
    {
        var row = Stack(Card(vertical: 18), true);
        Icon(row, icon, 40, 13, true);
        var info = Expand(row);
        Label(info, title, 16, true);
        Label(info, body, 13);
    }

    private void Copy(string label, string value)
    {
        var clipboard = (ClipboardManager)GetSystemService(ClipboardService)!;
        clipboard.PrimaryClip = ClipData.NewPlainText(label, value);
        if (!OperatingSystem.IsAndroidVersionAtLeast(33))
            Toast.MakeText(this, label + " copied", ToastLength.Short)!.Show();
    }

    private void BuildNavigation(LinearLayout root)
    {
        Divider(root, 0);
        navigation = Stack(root, true);
        navigation.SetBackgroundColor(Shell);
        navigation.SetPadding(Dp(4), Dp(6), Dp(4), Dp(6));
        int[] icons = [Icons.overview, Icons.drives, Icons.services, Icons.vpn, Icons.device];
        foreach (var item in new[] { Tab.Overview, Tab.Drives, Tab.Services, Tab.VPN, Tab.Device })
        {
            var target = Expand(navigation);
            target.SetGravity(GravityFlags.Center);
            var symbol = new ImageView(this) { ImportantForAccessibility = ImportantForAccessibility.No };
            symbol.SetImageResource(icons[(int)item]);
            target.AddView(symbol, Dp(54), Dp(31));
            symbol.SetPadding(0, Dp(4), 0, Dp(4));
            symbol.SetScaleType(ImageView.ScaleType.FitCenter);
            var label = Label(target, item.ToString(), 12, true);
            label.Gravity = GravityFlags.Center;
            label.SetMaxLines(1);
            int size = (int)Math.Ceiling(label.TextSize);
            label.SetAutoSizeTextTypeUniformWithConfiguration(Math.Min(Dp(10), size - 1), size, 1,
                (int)Android.Util.ComplexUnitType.Px);
            Tappable(target, item.ToString(), () => Navigate(item));
            tabs[item] = (target, symbol, label);
        }
    }

    private void SelectTab()
    {
        foreach (var (key, (target, icon, label)) in tabs)
        {
            bool active = key == ActiveTabForPage();
            target.Selected = active;
            icon.Background = Tile(active ? ActiveTab : Color.Transparent, 16);
            icon.SetColorFilter(active ? Color.Rgb(176, 211, 255) : Muted);
            label.SetTextColor(active ? Blue : Muted);
        }
    }
}
