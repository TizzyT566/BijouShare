using System;
using System.Drawing;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Windows.Forms;
using BijouShare.Shared;

namespace BijouShare.Installer
{
    // Keep the console password out of MSI properties, arguments, logs and
    // configuration files. Only the SYSTEM custom action consumes this map.
    internal sealed class ServerInitialSetup : IDisposable
    {
        private MemoryMappedFile map;
        internal string Id { get; private set; }

        internal static bool Needed(string operation, bool unattended, Func<bool> hasConfiguration)
        {
            return operation == null && !unattended && !hasConfiguration();
        }

        internal static bool HasConfiguration()
        {
            var root = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (String.IsNullOrEmpty(root)) throw new IOException("Windows could not locate ProgramData.");
            return File.Exists(Path.Combine(root, "BijouShare", "Server", "state.json"));
        }

        internal bool Prompt()
        {
            using (var dialog = new InitialDialog())
            {
                if (dialog.ShowDialog() != DialogResult.OK) return false;
                var security = new MemoryMappedFileSecurity();
                var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                security.SetOwner(administrators);
                security.SetAccessRuleProtection(true, false);
                foreach (var sid in new[] { administrators, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null) })
                    security.AddAccessRule(new AccessRule<MemoryMappedFileRights>(sid,
                        MemoryMappedFileRights.FullControl, AccessControlType.Allow));
                var id = Guid.NewGuid();
                map = MemoryMappedFile.CreateNew(ServerSetupData.MapName(id), ServerSetupData.Capacity,
                    MemoryMappedFileAccess.ReadWrite, MemoryMappedFileOptions.None, security, HandleInheritability.None);
                using (var stream = map.CreateViewStream(0, ServerSetupData.Capacity))
                    dialog.Write(stream);
                Id = id.ToString("N");
                return true;
            }
        }

        public void Dispose()
        {
            if (map == null) return;
            try
            {
                using (var stream = map.CreateViewStream(0, ServerSetupData.Capacity)) ServerSetupData.Clear(stream);
            }
            finally { map.Dispose(); map = null; }
        }

        private sealed class InitialDialog : Form
        {
            private readonly TextBox server, host, admin, password, confirmation;
            private readonly Label error;

            internal InitialDialog()
            {
                Text = "BijouShare Server Setup";
                Font = SystemFonts.MessageBoxFont;
                AutoScaleMode = AutoScaleMode.Font;
                AutoSize = true;
                AutoSizeMode = AutoSizeMode.GrowAndShrink;
                FormBorderStyle = FormBorderStyle.FixedDialog;
                StartPosition = FormStartPosition.CenterScreen;
                MaximizeBox = MinimizeBox = false;
                var panel = new TableLayoutPanel { AutoSize = true, ColumnCount = 1, Padding = new Padding(16) };
                Controls.Add(panel);
                var heading = TextLine("Set up your server");
                heading.Font = new Font(Font.FontFamily, Font.Size + 3, FontStyle.Bold);
                panel.Controls.Add(heading);
                server = Field(panel, "Server name", 100, false);
                panel.Controls.Add(TextLine("Use letters, digits and hyphens. Clients see this name on their drives."));
                host = Field(panel, "Hostname or IP address for links", 253, false);
                panel.Controls.Add(TextLine("Enter an address clients can reach, such as files.example.com or 192.168.1.20. Omit the port."));
                admin = Field(panel, "Console administrator name", 100, false);
                password = Field(panel, "Console password (at least 14 characters)", 1024, true);
                confirmation = Field(panel, "Confirm console password", 1024, true);
                panel.Controls.Add(TextLine("You’ll choose the Windows service account on the next screen."));
                error = TextLine("");
                error.ForeColor = Color.Firebrick;
                error.Visible = false;
                panel.Controls.Add(error);
                var actions = new FlowLayoutPanel { AutoSize = true, WrapContents = false,
                    Anchor = AnchorStyles.Right, Padding = new Padding(0, 9, 0, 0) };
                var next = new Button { AutoSize = true, Text = "Next" };
                var cancel = new Button { AutoSize = true, Text = "Cancel", DialogResult = DialogResult.Cancel };
                next.Click += delegate { Submit(); };
                actions.Controls.Add(next);
                actions.Controls.Add(cancel);
                panel.Controls.Add(actions);
                AcceptButton = next;
                CancelButton = cancel;
            }

            private static Label TextLine(string text)
            {
                return new Label { AutoSize = true, MaximumSize = new Size(404, 0), Text = text, UseMnemonic = false };
            }

            private static TextBox Field(TableLayoutPanel panel, string label, int limit, bool secret)
            {
                var caption = TextLine(label);
                caption.Margin = new Padding(3, 11, 3, 1);
                panel.Controls.Add(caption);
                var field = new TextBox { Width = 404, AccessibleName = label, MaxLength = limit,
                    UseSystemPasswordChar = secret };
                panel.Controls.Add(field);
                return field;
            }

            private void Submit()
            {
                try
                {
                    ServerSetupData.Validate(server.Text, host.Text.Trim(), admin.Text, password.Text, confirmation.Text);
                    DialogResult = DialogResult.OK;
                }
                catch (ArgumentException problem) { error.Text = problem.Message; error.Visible = true; }
            }

            internal void Write(Stream stream)
            {
                ServerSetupData.Write(stream, server.Text, host.Text.Trim(), admin.Text, password.Text);
            }

            protected override void Dispose(bool disposing)
            {
                if (disposing && password != null) { password.Clear(); confirmation.Clear(); }
                base.Dispose(disposing);
            }
        }
    }
}
