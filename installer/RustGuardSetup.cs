using System;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace RustGuardSetup
{
    internal static class Program
    {
        internal const string AppName = "WFS-RustGuard";
        internal const string AppVersion = "0.1.0";
        internal const string PublisherName = "HAZK (fruitsaladwindowsai-zammy)";
        internal const string RepoUrl = "https://github.com/fruitsaladwindowsai-zammy/WFS-RustGuard";
        internal const string UninstallRegKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\WFS-RustGuard";
        internal const string RunRegKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        internal const string RunRegValueName = "WfsRustGuardUi";
        internal const string PayloadResourceName = "RustGuardPayload.zip";

        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [STAThread]
        private static int Main(string[] args)
        {
            try { SetProcessDPIAware(); } catch { }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            var opts = CliOptions.Parse(args);

            if (opts.Silent)
            {
                try
                {
                    if (opts.Uninstall)
                    {
                        InstallerCore.PerformUninstall(
                            opts.InstallDir,
                            opts.RemoveUserData,
                            opts.SkipRegistry,
                            opts.SkipStop,
                            null);
                    }
                    else
                    {
                        InstallerCore.PerformInstall(
                            opts.InstallDir,
                            opts.CreateDesktopShortcut,
                            opts.EnableStartup,
                            opts.InstallService,
                            opts.LaunchAfterInstall,
                            opts.SkipRegistry,
                            opts.SkipStop,
                            null);
                    }
                    return 0;
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("Setup failed: " + ex.Message);
                    return 1;
                }
            }

            using (var form = new SetupForm(opts))
            {
                Application.Run(form);
            }
            return 0;
        }
    }

    internal sealed class CliOptions
    {
        public bool Uninstall;
        public bool Silent;
        public bool CreateDesktopShortcut = true;
        public bool EnableStartup = true;
        public bool InstallService = InstallerCore.IsAdministrator();
        public bool LaunchAfterInstall = true;
        public bool RemoveUserData = false;
        public bool SkipRegistry = false;
        public bool SkipStop = false;
        public string InstallDir = InstallerCore.DefaultInstallDir();

        public static CliOptions Parse(string[] args)
        {
            var opts = new CliOptions();
            string exeName = Path.GetFileName(Assembly.GetExecutingAssembly().Location ?? "");
            if (exeName.IndexOf("Uninstall", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                opts.Uninstall = true;
                opts.InstallDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location) ?? opts.InstallDir;
            }

            foreach (var raw in args ?? Array.Empty<string>())
            {
                string a = (raw ?? "").Trim();
                if (a.Equals("--uninstall", StringComparison.OrdinalIgnoreCase) || a.Equals("/uninstall", StringComparison.OrdinalIgnoreCase))
                {
                    opts.Uninstall = true;
                }
                else if (a.Equals("--silent", StringComparison.OrdinalIgnoreCase) || a.Equals("-S", StringComparison.Ordinal) || a.Equals("/S", StringComparison.OrdinalIgnoreCase))
                {
                    opts.Silent = true;
                }
                else if (a.Equals("--no-desktop", StringComparison.OrdinalIgnoreCase))
                {
                    opts.CreateDesktopShortcut = false;
                }
                else if (a.Equals("--no-startup", StringComparison.OrdinalIgnoreCase))
                {
                    opts.EnableStartup = false;
                }
                else if (a.Equals("--no-service", StringComparison.OrdinalIgnoreCase))
                {
                    opts.InstallService = false;
                }
                else if (a.Equals("--no-launch", StringComparison.OrdinalIgnoreCase))
                {
                    opts.LaunchAfterInstall = false;
                }
                else if (a.Equals("--purge-data", StringComparison.OrdinalIgnoreCase))
                {
                    opts.RemoveUserData = true;
                }
                else if (a.Equals("--no-registry", StringComparison.OrdinalIgnoreCase))
                {
                    opts.SkipRegistry = true;
                }
                else if (a.Equals("--no-stop", StringComparison.OrdinalIgnoreCase))
                {
                    opts.SkipStop = true;
                }
                else if (a.StartsWith("--install-dir=", StringComparison.OrdinalIgnoreCase))
                {
                    string val = a.Substring("--install-dir=".Length).Trim('"');
                    if (!string.IsNullOrWhiteSpace(val)) opts.InstallDir = val;
                }
            }
            return opts;
        }
    }

    internal static class InstallerCore
    {
        public static bool IsAdministrator()
        {
            try
            {
                using (var id = WindowsIdentity.GetCurrent())
                {
                    var p = new WindowsPrincipal(id);
                    return p.IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch
            {
                return false;
            }
        }

        public static string DefaultInstallDir()
        {
            return IsAdministrator()
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WFS-RustGuard")
                : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "WFS-RustGuard");
        }

        public static string ProgramDataDir()
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "RustGuard");
        }

        public static string StartMenuDir()
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Programs),
                "WFS-RustGuard");
        }

        public static void PerformInstall(
            string installDir,
            bool createDesktopShortcut,
            bool enableStartup,
            bool installService,
            bool launchAfterInstall,
            bool skipRegistry,
            bool skipStop,
            Action<int, string> progress)
        {
            if (string.IsNullOrWhiteSpace(installDir))
            {
                throw new InvalidOperationException("Please choose a valid installation folder.");
            }

            Action<int, string> report = (pct, msg) =>
            {
                if (progress != null) progress(pct, msg);
            };

            if (!skipStop)
            {
                report(8, "Stopping any running WFS-RustGuard processes...");
                StopRunningApps();
            }

            report(20, "Preparing installation directory...");
            Directory.CreateDirectory(installDir);

            report(32, "Extracting native RustGuard service, GPU UI, and CLI...");
            using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(Program.PayloadResourceName))
            {
                if (stream == null)
                {
                    throw new InvalidOperationException("Embedded payload missing from Setup executable.");
                }

                using (var archive = new ZipArchive(stream, ZipArchiveMode.Read))
                {
                    int total = Math.Max(1, archive.Entries.Count);
                    int done = 0;
                    string fullRoot = Path.GetFullPath(installDir);
                    if (!fullRoot.EndsWith(Path.DirectorySeparatorChar.ToString()))
                        fullRoot += Path.DirectorySeparatorChar;

                    foreach (var entry in archive.Entries)
                    {
                        done++;
                        if (string.IsNullOrEmpty(entry.Name))
                        {
                            string dirTarget = Path.GetFullPath(Path.Combine(installDir, entry.FullName));
                            if (dirTarget.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase))
                            {
                                Directory.CreateDirectory(dirTarget);
                            }
                            continue;
                        }

                        string targetPath = Path.GetFullPath(Path.Combine(installDir, entry.FullName));
                        if (!targetPath.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        Directory.CreateDirectory(Path.GetDirectoryName(targetPath));
                        using (var entryStream = entry.Open())
                        using (var outFile = new FileStream(targetPath, FileMode.Create, FileAccess.Write, FileShare.None))
                        {
                            entryStream.CopyTo(outFile);
                        }

                        int pct = 32 + (done * 42 / total);
                        report(pct, "Installing " + entry.Name + "...");
                    }
                }
            }

            report(78, "Copying uninstaller...");
            string selfExe = Assembly.GetExecutingAssembly().Location;
            string uninstallExe = Path.Combine(installDir, "WFS-RustGuard-Uninstall.exe");
            if (!string.IsNullOrEmpty(selfExe) && File.Exists(selfExe) &&
                !string.Equals(Path.GetFullPath(selfExe), Path.GetFullPath(uninstallExe), StringComparison.OrdinalIgnoreCase))
            {
                File.Copy(selfExe, uninstallExe, true);
            }

            string serviceExe = Path.Combine(installDir, "rustguard-service.exe");
            string uiExe = Path.Combine(installDir, "rustguard-ui.exe");

            if (installService && File.Exists(serviceExe) && IsAdministrator())
            {
                report(84, "Registering & starting RustGuardSvc Windows Service...");
                RunHidden(serviceExe, "--install");
                RunHidden("sc.exe", "start RustGuardSvc");
            }

            if (!skipRegistry)
            {
                report(90, "Creating Start Menu & Desktop shortcuts...");
                string startMenu = StartMenuDir();
                Directory.CreateDirectory(startMenu);
                CreateShortcut(
                    Path.Combine(startMenu, "WFS-RustGuard.lnk"),
                    uiExe,
                    installDir,
                    "Open WFS-RustGuard Control Center & System Tray",
                    "");
                CreateShortcut(
                    Path.Combine(startMenu, "WFS-RustGuard Console Service.lnk"),
                    serviceExe,
                    installDir,
                    "Run WFS-RustGuard Service in foreground console mode",
                    "--console");
                CreateShortcut(
                    Path.Combine(startMenu, "Uninstall WFS-RustGuard.lnk"),
                    uninstallExe,
                    installDir,
                    "Uninstall WFS-RustGuard",
                    "--uninstall");

                if (createDesktopShortcut)
                {
                    string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                    CreateShortcut(
                        Path.Combine(desktop, "WFS-RustGuard.lnk"),
                        uiExe,
                        installDir,
                        "Launch WFS-RustGuard",
                        "");
                }

                report(95, "Registering Windows Apps & startup preferences...");
                UpdateStartupRegistry(enableStartup ? uiExe : null);
                RegisterAddRemovePrograms(installDir, uiExe, uninstallExe);
            }

            if (launchAfterInstall && File.Exists(uiExe))
            {
                report(98, "Launching WFS-RustGuard...");
                try
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = uiExe,
                        WorkingDirectory = installDir,
                        UseShellExecute = true
                    });
                }
                catch { }
            }

            report(100, "Installed successfully!");
        }

        public static void PerformUninstall(
            string installDir,
            bool removeUserData,
            bool skipRegistry,
            bool skipStop,
            Action<int, string> progress)
        {
            Action<int, string> report = (pct, msg) =>
            {
                if (progress != null) progress(pct, msg);
            };

            if (!skipStop)
            {
                report(15, "Stopping RustGuardSvc & Tray UI...");
                if (IsAdministrator())
                {
                    RunHidden("sc.exe", "stop RustGuardSvc");
                    string svcExe = Path.Combine(installDir ?? "", "rustguard-service.exe");
                    if (File.Exists(svcExe)) RunHidden(svcExe, "--uninstall");
                }
                StopRunningApps();
            }

            if (!skipRegistry)
            {
                report(45, "Removing startup & Windows App registration...");
                UpdateStartupRegistry(null);
                try { Registry.CurrentUser.DeleteSubKeyTree(Program.UninstallRegKey, false); } catch { }

                report(60, "Removing Start Menu & Desktop shortcuts...");
                try
                {
                    string sm = StartMenuDir();
                    if (Directory.Exists(sm)) Directory.Delete(sm, true);
                }
                catch { }

                try
                {
                    string desktopLnk = Path.Combine(
                        Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                        "WFS-RustGuard.lnk");
                    if (File.Exists(desktopLnk)) File.Delete(desktopLnk);
                }
                catch { }
            }

            report(78, "Removing installed program files...");
            string selfExe = Path.GetFullPath(Assembly.GetExecutingAssembly().Location ?? "");
            bool selfInsideInstall = !string.IsNullOrEmpty(installDir) &&
                selfExe.StartsWith(Path.GetFullPath(installDir), StringComparison.OrdinalIgnoreCase);

            if (!string.IsNullOrEmpty(installDir) && Directory.Exists(installDir))
            {
                foreach (var file in Directory.GetFiles(installDir, "*", SearchOption.AllDirectories))
                {
                    if (string.Equals(Path.GetFullPath(file), selfExe, StringComparison.OrdinalIgnoreCase))
                        continue;
                    try { File.Delete(file); } catch { }
                }
                foreach (var dir in Directory.GetDirectories(installDir))
                {
                    try { Directory.Delete(dir, true); } catch { }
                }

                if (!selfInsideInstall)
                {
                    try { Directory.Delete(installDir, true); } catch { }
                }
                else
                {
                    ScheduleSelfFolderCleanup(installDir);
                }
            }

            if (removeUserData)
            {
                report(92, "Purging cached filter databases & settings...");
                try
                {
                    string pdata = ProgramDataDir();
                    if (Directory.Exists(pdata)) Directory.Delete(pdata, true);
                }
                catch { }
            }

            report(100, "WFS-RustGuard has been uninstalled cleanly.");
        }

        private static void RunHidden(string file, string args)
        {
            try
            {
                using (var p = Process.Start(new ProcessStartInfo
                {
                    FileName = file,
                    Arguments = args,
                    WindowStyle = ProcessWindowStyle.Hidden,
                    CreateNoWindow = true,
                    UseShellExecute = false
                }))
                {
                    if (p != null) p.WaitForExit(4000);
                }
            }
            catch { }
        }

        private static void StopRunningApps()
        {
            foreach (var name in new[] { "rustguard-ui", "rustguard-service", "rustguardctl" })
            {
                try
                {
                    foreach (var p in Process.GetProcessesByName(name))
                    {
                        try
                        {
                            p.CloseMainWindow();
                            if (!p.WaitForExit(1200))
                            {
                                p.Kill();
                                p.WaitForExit(2000);
                            }
                        }
                        catch { }
                    }
                }
                catch { }
            }
            System.Threading.Thread.Sleep(200);
        }

        private static void UpdateStartupRegistry(string uiExePathOrNull)
        {
            try
            {
                using (var key = Registry.CurrentUser.CreateSubKey(Program.RunRegKey))
                {
                    if (key == null) return;
                    if (!string.IsNullOrEmpty(uiExePathOrNull))
                    {
                        key.SetValue(Program.RunRegValueName, "\"" + uiExePathOrNull + "\"");
                    }
                    else
                    {
                        key.DeleteValue(Program.RunRegValueName, false);
                    }
                }
            }
            catch { }
        }

        private static void RegisterAddRemovePrograms(string installDir, string iconExe, string uninstallExe)
        {
            long kb = 8192;
            try
            {
                long bytes = 0;
                foreach (var f in Directory.GetFiles(installDir, "*", SearchOption.AllDirectories))
                {
                    bytes += new FileInfo(f).Length;
                }
                kb = Math.Max(512, bytes / 1024);
            }
            catch { }

            using (var key = Registry.CurrentUser.CreateSubKey(Program.UninstallRegKey))
            {
                if (key == null) return;
                key.SetValue("DisplayName", Program.AppName);
                key.SetValue("DisplayVersion", Program.AppVersion);
                key.SetValue("Publisher", Program.PublisherName);
                key.SetValue("InstallLocation", installDir);
                key.SetValue("DisplayIcon", iconExe + ",0");
                key.SetValue("UninstallString", "\"" + uninstallExe + "\" --uninstall");
                key.SetValue("QuietUninstallString", "\"" + uninstallExe + "\" --uninstall --silent");
                key.SetValue("URLInfoAbout", Program.RepoUrl);
                key.SetValue("EstimatedSize", (int)kb, RegistryValueKind.DWord);
                key.SetValue("NoModify", 1, RegistryValueKind.DWord);
                key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
            }
        }

        private static void CreateShortcut(string shortcutPath, string targetPath, string workDir, string description, string arguments)
        {
            try
            {
                Type shellType = Type.GetTypeFromProgID("WScript.Shell");
                if (shellType == null) return;
                object shell = Activator.CreateInstance(shellType);
                object shortcut = shellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { shortcutPath });
                Type scType = shortcut.GetType();
                scType.InvokeMember("TargetPath", BindingFlags.SetProperty, null, shortcut, new object[] { targetPath });
                scType.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, shortcut, new object[] { workDir });
                scType.InvokeMember("Description", BindingFlags.SetProperty, null, shortcut, new object[] { description });
                scType.InvokeMember("Arguments", BindingFlags.SetProperty, null, shortcut, new object[] { arguments ?? "" });
                scType.InvokeMember("Save", BindingFlags.InvokeMethod, null, shortcut, null);
                Marshal.FinalReleaseComObject(shortcut);
                Marshal.FinalReleaseComObject(shell);
            }
            catch { }
        }

        private static void ScheduleSelfFolderCleanup(string installDir)
        {
            try
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = "/c ping -n 3 127.0.0.1 >nul & rmdir /s /q \"" + installDir + "\"",
                    WindowStyle = ProcessWindowStyle.Hidden,
                    CreateNoWindow = true,
                    UseShellExecute = false
                });
            }
            catch { }
        }
    }

    internal sealed class SetupForm : Form
    {
        private readonly CliOptions _opts;
        private readonly TextBox _dirBox = new TextBox();
        private readonly Button _browseBtn = new Button();
        private readonly CheckBox _chkDesktop = new CheckBox();
        private readonly CheckBox _chkStartup = new CheckBox();
        private readonly CheckBox _chkService = new CheckBox();
        private readonly CheckBox _chkLaunch = new CheckBox();
        private readonly CheckBox _chkPurgeData = new CheckBox();
        private readonly ProgressBar _progress = new ProgressBar();
        private readonly Label _statusLbl = new Label();
        private readonly Button _actionBtn = new Button();
        private readonly Button _cancelBtn = new Button();

        private bool _completed;
        private bool _busy;

        public SetupForm(CliOptions opts)
        {
            _opts = opts;
            Text = opts.Uninstall
                ? "Uninstall " + Program.AppName
                : Program.AppName + " Setup (v" + Program.AppVersion + ")";
            ClientSize = new Size(620, 490);
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.FromArgb(11, 14, 23);
            ForeColor = Color.FromArgb(241, 245, 249);
            Font = new Font("Segoe UI", 9.5f, FontStyle.Regular);
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            BuildUi();
        }

        private void BuildUi()
        {
            var header = new Panel
            {
                Dock = DockStyle.Top,
                Height = 112,
                BackColor = Color.FromArgb(15, 23, 42)
            };
            header.Paint += (s, e) =>
            {
                using (var br = new LinearGradientBrush(
                    header.ClientRectangle,
                    Color.FromArgb(14, 23, 42),
                    Color.FromArgb(16, 36, 48),
                    25f))
                {
                    e.Graphics.FillRectangle(br, header.ClientRectangle);
                }
                using (var pen = new Pen(Color.FromArgb(40, 0, 245, 212), 1))
                {
                    e.Graphics.DrawLine(pen, 0, header.Height - 1, header.Width, header.Height - 1);
                }
            };

            var logoBox = new Panel
            {
                BackColor = Color.Transparent,
                Bounds = new Rectangle(22, 22, 66, 66)
            };
            logoBox.Paint += (s, e) =>
            {
                e.Graphics.SmoothingMode = SmoothingMode.HighQuality;
                var rect = new RectangleF(3, 3, 60, 60);
                using (var gp = new GraphicsPath())
                {
                    float d = 26f;
                    gp.AddArc(rect.X, rect.Y, d, d, 180, 90);
                    gp.AddArc(rect.Right - d, rect.Y, d, d, 270, 90);
                    gp.AddArc(rect.Right - d, rect.Bottom - d, d, d, 0, 90);
                    gp.AddArc(rect.X, rect.Bottom - d, d, d, 90, 90);
                    gp.CloseFigure();
                    using (var bg = new LinearGradientBrush(rect, Color.FromArgb(11, 16, 29), Color.FromArgb(19, 29, 52), 45f))
                    using (var rim = new LinearGradientBrush(rect, Color.FromArgb(0, 245, 212), Color.FromArgb(168, 85, 247), 45f))
                    using (var penRim = new Pen(rim, 2.2f))
                    {
                        e.Graphics.FillPath(bg, gp);
                        e.Graphics.DrawPath(penRim, gp);
                    }
                }
                using (var sp = new GraphicsPath())
                {
                    sp.AddLine(33, 13, 50, 20);
                    sp.AddLine(50, 20, 50, 34);
                    sp.AddBezier(50, 34, 49, 45, 40, 51, 33, 55);
                    sp.AddBezier(33, 55, 26, 51, 17, 45, 16, 34);
                    sp.AddLine(16, 34, 16, 20);
                    sp.CloseFigure();
                    using (var sPen = new Pen(Color.FromArgb(0, 245, 212), 2.5f))
                        e.Graphics.DrawPath(sPen, sp);
                }
                e.Graphics.FillPolygon(Brushes.White, new[]
                {
                    new PointF(35, 21),
                    new PointF(26, 35),
                    new PointF(33, 35),
                    new PointF(30, 47),
                    new PointF(40, 32),
                    new PointF(33, 32)
                });
                e.Graphics.FillEllipse(new SolidBrush(Color.FromArgb(16, 185, 129)), 49, 10, 7, 7);
            };

            var titleLbl = new Label
            {
                Text = _opts.Uninstall ? "Uninstall WFS-RustGuard" : "WFS-RustGuard",
                Font = new Font("Segoe UI", 17f, FontStyle.Bold),
                ForeColor = Color.White,
                BackColor = Color.Transparent,
                AutoSize = true,
                Location = new Point(102, 23)
            };

            var subLbl = new Label
            {
                Text = _opts.Uninstall
                    ? "Stops service/WFP sessions cleanly & removes program files."
                    : "Pure Rust Ad Shield  •  Encrypted DNS  •  ~22 MB Service  •  0 Bloat",
                Font = new Font("Segoe UI", 9.5f),
                ForeColor = Color.FromArgb(148, 163, 184),
                BackColor = Color.Transparent,
                AutoSize = true,
                Location = new Point(104, 58)
            };

            header.Controls.Add(logoBox);
            header.Controls.Add(titleLbl);
            header.Controls.Add(subLbl);
            Controls.Add(header);

            int y = 130;

            if (!_opts.Uninstall)
            {
                bool isAdmin = InstallerCore.IsAdministrator();
                var modeLbl = new Label
                {
                    Location = new Point(26, y),
                    AutoSize = true,
                    Font = new Font("Segoe UI", 9f, FontStyle.Bold),
                    Text = isAdmin
                        ? "✓ Elevated Administrator session — full RustGuardSvc + WFP service install ready"
                        : "• Per-user mode — installs Tray UI + CLI (run elevated to register system-wide RustGuardSvc)",
                    ForeColor = isAdmin ? Color.FromArgb(52, 211, 153) : Color.FromArgb(56, 189, 248)
                };
                Controls.Add(modeLbl);
                y += 32;

                var locLbl = new Label
                {
                    Text = "Install folder:",
                    ForeColor = Color.FromArgb(203, 213, 225),
                    AutoSize = true,
                    Location = new Point(26, y)
                };
                Controls.Add(locLbl);
                y += 24;

                _dirBox.Text = _opts.InstallDir;
                _dirBox.Bounds = new Rectangle(26, y, 476, 28);
                _dirBox.BackColor = Color.FromArgb(20, 25, 38);
                _dirBox.ForeColor = Color.White;
                _dirBox.BorderStyle = BorderStyle.FixedSingle;
                Controls.Add(_dirBox);

                _browseBtn.Text = "Browse...";
                _browseBtn.Bounds = new Rectangle(510, y - 1, 84, 28);
                StyleSecondaryButton(_browseBtn);
                _browseBtn.Click += (s, e) =>
                {
                    using (var fbd = new FolderBrowserDialog { SelectedPath = _dirBox.Text })
                    {
                        if (fbd.ShowDialog(this) == DialogResult.OK)
                        {
                            _dirBox.Text = Path.Combine(fbd.SelectedPath, "WFS-RustGuard");
                        }
                    }
                };
                Controls.Add(_browseBtn);
                y += 42;

                _chkService.Text = "Register & start RustGuardSvc Windows Service (system-wide WFP + DNS + HTTPS)";
                _chkService.Checked = _opts.InstallService;
                _chkService.Enabled = isAdmin;
                _chkService.AutoSize = true;
                _chkService.Location = new Point(26, y);
                _chkService.ForeColor = isAdmin ? Color.FromArgb(226, 232, 240) : Color.FromArgb(148, 163, 184);
                Controls.Add(_chkService);
                y += 28;

                _chkDesktop.Text = "Create Desktop shortcut (WFS-RustGuard)";
                _chkDesktop.Checked = _opts.CreateDesktopShortcut;
                _chkDesktop.AutoSize = true;
                _chkDesktop.Location = new Point(26, y);
                _chkDesktop.ForeColor = Color.FromArgb(226, 232, 240);
                Controls.Add(_chkDesktop);
                y += 28;

                _chkStartup.Text = "Start WFS-RustGuard Tray Control Center at Windows login";
                _chkStartup.Checked = _opts.EnableStartup;
                _chkStartup.AutoSize = true;
                _chkStartup.Location = new Point(26, y);
                _chkStartup.ForeColor = Color.FromArgb(226, 232, 240);
                Controls.Add(_chkStartup);
                y += 28;

                _chkLaunch.Text = "Launch WFS-RustGuard right after setup completes";
                _chkLaunch.Checked = _opts.LaunchAfterInstall;
                _chkLaunch.AutoSize = true;
                _chkLaunch.Location = new Point(26, y);
                _chkLaunch.ForeColor = Color.FromArgb(226, 232, 240);
                Controls.Add(_chkLaunch);
            }
            else
            {
                var infoLbl = new Label
                {
                    Text = "Install folder:\n" + _opts.InstallDir,
                    ForeColor = Color.FromArgb(203, 213, 225),
                    AutoSize = true,
                    Location = new Point(26, y)
                };
                Controls.Add(infoLbl);
                y += 56;

                _chkPurgeData.Text = "Also delete cached filter databases, Root CA, and saved configuration";
                _chkPurgeData.Checked = false;
                _chkPurgeData.AutoSize = true;
                _chkPurgeData.Location = new Point(26, y);
                _chkPurgeData.ForeColor = Color.FromArgb(226, 232, 240);
                Controls.Add(_chkPurgeData);
            }

            _statusLbl.Text = _opts.Uninstall
                ? "Click Uninstall to remove WFS-RustGuard cleanly from this PC."
                : "Ready to install native Rust service, Mica GPU UI, and rustguardctl CLI.";
            _statusLbl.ForeColor = Color.FromArgb(148, 163, 184);
            _statusLbl.Bounds = new Rectangle(26, 366, 568, 22);
            Controls.Add(_statusLbl);

            _progress.Bounds = new Rectangle(26, 394, 568, 18);
            _progress.Minimum = 0;
            _progress.Maximum = 100;
            _progress.Value = 0;
            Controls.Add(_progress);

            _actionBtn.Text = _opts.Uninstall ? "Uninstall" : "Install WFS-RustGuard";
            _actionBtn.Bounds = new Rectangle(354, 428, 240, 40);
            _actionBtn.FlatStyle = FlatStyle.Flat;
            _actionBtn.FlatAppearance.BorderSize = 0;
            _actionBtn.BackColor = _opts.Uninstall ? Color.FromArgb(220, 38, 38) : Color.FromArgb(0, 245, 212);
            _actionBtn.ForeColor = _opts.Uninstall ? Color.White : Color.FromArgb(9, 13, 22);
            _actionBtn.Font = new Font("Segoe UI", 10f, FontStyle.Bold);
            _actionBtn.Cursor = Cursors.Hand;
            _actionBtn.Click += async (s, e) => await OnActionClicked();
            Controls.Add(_actionBtn);

            _cancelBtn.Text = "Close";
            _cancelBtn.Bounds = new Rectangle(246, 428, 96, 40);
            StyleSecondaryButton(_cancelBtn);
            _cancelBtn.Click += (s, e) => Close();
            Controls.Add(_cancelBtn);
        }

        private static void StyleSecondaryButton(Button btn)
        {
            btn.FlatStyle = FlatStyle.Flat;
            btn.FlatAppearance.BorderColor = Color.FromArgb(51, 65, 85);
            btn.BackColor = Color.FromArgb(30, 41, 59);
            btn.ForeColor = Color.FromArgb(226, 232, 240);
            btn.Cursor = Cursors.Hand;
        }

        private async Task OnActionClicked()
        {
            if (_completed)
            {
                Close();
                return;
            }
            if (_busy) return;
            _busy = true;
            _actionBtn.Enabled = false;
            _cancelBtn.Enabled = false;
            _dirBox.Enabled = false;
            _browseBtn.Enabled = false;

            string dir = _opts.Uninstall ? _opts.InstallDir : _dirBox.Text.Trim();
            bool desktop = _chkDesktop.Checked;
            bool startup = _chkStartup.Checked;
            bool installSvc = _chkService.Checked;
            bool launch = _chkLaunch.Checked;
            bool purge = _chkPurgeData.Checked;

            try
            {
                await Task.Run(() =>
                {
                    Action<int, string> uiReport = (pct, msg) =>
                    {
                        if (IsDisposed) return;
                        BeginInvoke((Action)(() =>
                        {
                            _progress.Value = Math.Max(0, Math.Min(100, pct));
                            _statusLbl.Text = msg;
                        }));
                    };

                    if (_opts.Uninstall)
                    {
                        InstallerCore.PerformUninstall(dir, purge, _opts.SkipRegistry, _opts.SkipStop, uiReport);
                    }
                    else
                    {
                        InstallerCore.PerformInstall(dir, desktop, startup, installSvc, launch, _opts.SkipRegistry, _opts.SkipStop, uiReport);
                    }
                });

                _completed = true;
                _statusLbl.ForeColor = Color.FromArgb(52, 211, 153);
                _actionBtn.Text = "Finish";
                _actionBtn.BackColor = Color.FromArgb(16, 185, 129);
                _actionBtn.ForeColor = Color.FromArgb(9, 13, 22);
                _actionBtn.Enabled = true;
            }
            catch (Exception ex)
            {
                _statusLbl.ForeColor = Color.FromArgb(248, 113, 113);
                _statusLbl.Text = "Error: " + ex.Message;
                _actionBtn.Enabled = true;
                _cancelBtn.Enabled = true;
                _dirBox.Enabled = true;
                _browseBtn.Enabled = true;
            }
            finally
            {
                _busy = false;
            }
        }
    }
}
