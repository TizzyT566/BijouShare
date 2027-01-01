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
    private static readonly Color Panel = Color.Rgb(28, 28, 31), Raised = Color.Rgb(43, 43, 48),
        Fine = Color.Rgb(48, 48, 52), Secondary = Color.Rgb(159, 159, 169);
    private static readonly Typeface Medium = Typeface.Create("sans-serif-medium", TypefaceStyle.Normal)!;
    private int Dp(int value) => (int)Math.Round(value * Resources!.DisplayMetrics!.Density);
    private bool Compact => Resources!.Configuration!.ScreenWidthDp < 355 || Resources.Configuration.FontScale > 1.2f;

    private GradientDrawable Tile(Color color, int radius, bool outline = false)
    {
        var box = new GradientDrawable();
        box.SetColor(color);
        box.SetCornerRadius(Dp(radius));
        if (outline) box.SetStroke(Math.Max(1, Dp(1) / 2), Edge);
        return box;
    }

    private RippleDrawable Touch(Color color, int radius, bool border = false) =>
        new(ColorStateList.ValueOf(Color.Argb(65, 148, 148, 154)), Tile(color, radius, border), Tile(White, radius));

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

    private LinearLayout Card(int top = 13, int vertical = 10)
    {
        var stack = Stack();
        stack.Background = Tile(Panel, 16, true);
        int side = Dp(Compact ? 12 : 15);
        stack.SetPadding(side, Dp(vertical), side, Dp(vertical));
        content.AddView(stack, new LinearLayout.LayoutParams(Fill, Fit) { TopMargin = Dp(top) });
        return stack;
    }

    private void Divider(LinearLayout box, int gap = 5, int inset = 0)
    {
        var line = new View(this);
        line.SetBackgroundColor(Fine);
        box.AddView(line, new LinearLayout.LayoutParams(Fill, Math.Max(1, Dp(1) / 2))
            { TopMargin = Dp(gap), BottomMargin = Dp(gap), MarginStart = Dp(inset) });
    }

    private TextView Label(LinearLayout parent, string text, int size = 14, bool strong = false, bool flex = false)
    {
        var label = new TextView(this) { Text = text, TextSize = size };
        label.SetIncludeFontPadding(false);
        label.SetTextColor(strong ? White : Muted);
        if (strong) label.Typeface = size >= 18 ? Typeface.DefaultBold : Medium;
        label.SetPadding(0, Dp(2), 0, Dp(2));
        parent.AddView(label, new LinearLayout.LayoutParams(flex ? 0 : parent.Orientation == Orientation.Horizontal ? Fit : Fill,
            Fit, flex ? 1 : 0));
        return label;
    }

    private void Tappable(View view, string hint, Action action)
    {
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
        if (tint != null) icon.SetColorFilter(tint.Value);
        if (tile)
        {
            icon.Background = Tile(Raised, 10, true);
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
        var ink = primary ? Dark : White;
        b.SetTextColor(ink);
        b.Background = new InsetDrawable(Touch(primary ? White : outlined ? Raised : Color.Transparent, 10, outlined),
            0, Dp(6), 0, Dp(6));
        b.StateListAnimator = null;
        int inset = Dp(Compact ? 10 : 14);
        b.SetPadding(inset, Dp(10), inset, Dp(10));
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

    private LinearLayout Heading(string text, int size = 27, int top = 0)
    {
        var row = Stack(content, true);
        row.SetPadding(0, Dp(top), 0, 0);
        row.SetMinimumHeight(Dp(46));
        Label(row, text, size, true, true);
        return row;
    }

    private void Hint(string message)
    {
        var row = Stack(content, true);
        row.SetPadding(Dp(2), Dp(12), Dp(2), Dp(4));
        Icon(row, Icons.bs_info, 16, 9, tint: Secondary);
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
        navigation.SetBackgroundColor(Color.Rgb(23, 23, 26));
        navigation.SetPadding(Dp(4), Dp(6), Dp(4), Dp(6));
        int[] icons = [Icons.overview, Icons.drives, Icons.services, Icons.vpn, Icons.device];
        foreach (var item in Enum.GetValues<Tab>().Where(t => t != Tab.Sharing))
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
            bool active = key == tab;
            target.Selected = active;
            icon.Background = Tile(active ? Edge : Color.Transparent, 16);
            icon.SetColorFilter(active ? White : Secondary);
            label.SetTextColor(active ? White : Secondary);
        }
    }
}
