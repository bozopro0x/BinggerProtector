using System;
using System.IO;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using BinggerProtector.Core.Pipeline;
using Microsoft.Win32;

namespace BinggerProtector.UI
{
    public partial class MainWindow : Window
    {
        private string _inputPath = string.Empty;
        private bool _isRunning;

        public MainWindow()
        {
            InitializeComponent();
            Loaded += (_, _) =>
            {
                UpdateSummary();
                AnimateViewIn(ViewProtect, ProtectShift);
            };
            AppendLog("BinggerProtector v1.0.0 initialized (BOZO).");
        }

        private void OuterShell_SizeChanged(object sender, SizeChangedEventArgs e)
        {
            OuterShell.Clip = new RectangleGeometry(new Rect(0, 0, e.NewSize.Width, e.NewSize.Height), 16, 16);
        }

        private void AppShell_SizeChanged(object sender, SizeChangedEventArgs e)
        {
            AppShell.Clip = new RectangleGeometry(new Rect(0, 0, e.NewSize.Width, e.NewSize.Height), 12, 12);
        }

        private void TitleBar_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
        {
            if (e.LeftButton == MouseButtonState.Pressed)
                DragMove();
        }

        private void Minimize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
        private void Close_Click(object sender, RoutedEventArgs e) => Close();

        private void NavChanged(object sender, RoutedEventArgs e)
        {
            if (!IsLoaded || ViewProtect == null || ViewLogs == null || ViewAbout == null) return;

            FrameworkElement active = ViewProtect;
            TranslateTransform shift = ProtectShift;
            if (sender == NavLogs)
            {
                active = ViewLogs;
                shift = LogsShift;
                TopSubText.Text = "· Build Logs";
            }
            else if (sender == NavAbout)
            {
                active = ViewAbout;
                shift = AboutShift;
                TopSubText.Text = "· About";
            }
            else
            {
                TopSubText.Text = string.Empty;
            }

            ViewProtect.Visibility = active == ViewProtect ? Visibility.Visible : Visibility.Collapsed;
            ViewLogs.Visibility = active == ViewLogs ? Visibility.Visible : Visibility.Collapsed;
            ViewAbout.Visibility = active == ViewAbout ? Visibility.Visible : Visibility.Collapsed;
            PresetBar.Visibility = active == ViewProtect ? Visibility.Visible : Visibility.Collapsed;

            AnimateViewIn(active, shift);
        }

        private static void AnimateViewIn(UIElement view, TranslateTransform shift)
        {
            var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
            var fade = new DoubleAnimation(0.0, 1.0, TimeSpan.FromMilliseconds(220)) { EasingFunction = ease };
            var slide = new DoubleAnimation(8.0, 0.0, TimeSpan.FromMilliseconds(220)) { EasingFunction = ease };
            view.BeginAnimation(OpacityProperty, fade);
            shift.BeginAnimation(TranslateTransform.YProperty, slide);
        }

        private void PresetChanged(object sender, RoutedEventArgs e)
        {
            if (!IsLoaded || ChkAntiDump == null) return;
            var preset = ProtectionPreset.Balanced;
            if (PresetStandard.IsChecked == true) preset = ProtectionPreset.Standard;
            else if (PresetMaximum.IsChecked == true) preset = ProtectionPreset.Maximum;

            ProtectionProfile p = ProtectionProfile.FromPreset(preset);
            ChkRenaming.IsChecked = p.EnableRenaming;
            ChkStringEncrypt.IsChecked = p.EnableStringEncryption;
            ChkControlFlow.IsChecked = p.EnableControlFlow;
            ChkRefProxy.IsChecked = p.EnableReferenceProxy;
            ChkAntiDebug.IsChecked = p.EnableAntiDebug;
            ChkAntiDump.IsChecked = p.EnableAntiDump;
            ChkAntiTamper.IsChecked = p.EnableAntiTamper;
            UpdateSummary();
        }

        private void PassToggled(object sender, RoutedEventArgs e)
        {
            if (!IsLoaded) return;
            UpdateSummary();
        }

        private void UpdateSummary()
        {
            if (ChkAntiDump == null || CoverageBigText == null) return;

            bool r = ChkRenaming.IsChecked == true;
            bool s = ChkStringEncrypt.IsChecked == true;
            bool c = ChkControlFlow.IsChecked == true;
            bool p = ChkRefProxy.IsChecked == true;
            bool d = ChkAntiDebug.IsChecked == true;
            bool t = ChkAntiTamper.IsChecked == true;
            bool dp = ChkAntiDump.IsChecked == true;

            int enabled = (r ? 1 : 0) + (s ? 1 : 0) + (c ? 1 : 0) + (p ? 1 : 0) + (d ? 1 : 0) + (t ? 1 : 0) + (dp ? 1 : 0);
            string presetName = PresetStandard.IsChecked == true ? "Standard" : (PresetMaximum.IsChecked == true ? "Maximum" : "Balanced");

            CoverageBigText.Text = $"{enabled} / 7";
            CoverageSubText.Text = $"Active protection passes · {presetName}";

            HighlightStage(StageBox1, r || s);
            HighlightStage(StageBox2, c || p);
            HighlightStage(StageBox3, d || t || dp);

            BuildCoverageBars(r, s, c, p, d || t || dp);
        }

        private static void HighlightStage(Border box, bool active)
        {
            if (box == null) return;
            box.BorderBrush = (Brush)new BrushConverter().ConvertFromString(active ? "#3A3A42" : "#1F1F23");
            box.Opacity = active ? 1.0 : 0.45;
        }

        private void BuildCoverageBars(bool renaming, bool strings, bool cfg, bool proxy, bool guards)
        {
            if (CoverageDotsHost == null) return;
            CoverageDotsHost.Children.Clear();

            (string name, string tag, double weight, bool active)[] rows =
            {
                ("Transform", "Rename + AEAD", (renaming ? 0.5 : 0.0) + (strings ? 0.5 : 0.0), renaming || strings),
                ("Obfuscation", "CFG + RefProxy", (cfg ? 0.55 : 0.0) + (proxy ? 0.45 : 0.0), cfg || proxy),
                ("Runtime", "Debug + Tamper + Dump", (guards ? 0.90 : 0.0), guards)
            };

            var onBrush = (Brush)new BrushConverter().ConvertFromString("#B4B4BB");
            var offBrush = (Brush)new BrushConverter().ConvertFromString("#242429");
            var titleBrush = (Brush)FindResource("TxPrimary");
            var subBrush = (Brush)FindResource("TxMuted");

            foreach (var row in rows)
            {
                var panel = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
                var header = new Grid { Margin = new Thickness(0, 0, 0, 5) };
                header.Children.Add(new TextBlock { Text = row.name, Foreground = titleBrush, FontSize = 12, FontWeight = FontWeights.Medium });
                header.Children.Add(new TextBlock { Text = row.tag, Foreground = subBrush, FontSize = 11, HorizontalAlignment = HorizontalAlignment.Right });
                panel.Children.Add(header);

                var grid = new UniformGrid { Columns = 28, Rows = 1, Height = 3 };
                int lit = row.active ? (int)Math.Round(row.weight * 28) : 0;
                for (int i = 0; i < 28; i++)
                {
                    grid.Children.Add(new Border
                    {
                        Background = i < lit ? onBrush : offBrush,
                        CornerRadius = new CornerRadius(1),
                        Margin = new Thickness(0.8, 0, 0.8, 0)
                    });
                }
                panel.Children.Add(grid);
                CoverageDotsHost.Children.Add(panel);
            }
        }

        private void SetProgress(int percent)
        {
            PercentText.Text = percent + "%";
            double maxW = Math.Max(0, ((FrameworkElement)AnimatedProgressBar.Parent).ActualWidth);
            double targetW = maxW * Math.Clamp(percent, 0, 100) / 100.0;
            var anim = new DoubleAnimation(targetW, TimeSpan.FromMilliseconds(220))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
            };
            AnimatedProgressBar.BeginAnimation(WidthProperty, anim);
        }

        private void BrowseInput_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog
            {
                Filter = ".NET Assemblies (*.exe;*.dll)|*.exe;*.dll|All Files (*.*)|*.*",
                Title = "Select Target .NET Assembly"
            };
            if (dlg.ShowDialog() == true)
                LoadTarget(dlg.FileName);
        }

        private void Assembly_DragOver(object sender, DragEventArgs e)
        {
            e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;
            e.Handled = true;
        }

        private void Assembly_Drop(object sender, DragEventArgs e)
        {
            if (e.Data.GetData(DataFormats.FileDrop) is string[] files && files.Length > 0)
                LoadTarget(files[0]);
        }

        private void LoadTarget(string path)
        {
            AssemblySummary summary = ProtectionPipeline.Inspect(path);
            if (!summary.IsValid)
            {
                StatusText.Text = "Invalid .NET assembly: " + summary.Error;
                StatusBadgeText.Text = "Invalid";
                AppendLog("[ERR] " + summary.Error);
                return;
            }

            _inputPath = summary.FilePath;
            TargetFileTitle.Text = summary.FileName;
            TargetFileSub.Text = summary.FilePath;
            ChipRuntime.Text = "Runtime: " + summary.RuntimeVersion;
            ChipArch.Text = "Arch: " + summary.Architecture;
            ChipMeta.Text = $"Methods: {summary.MethodCount:N0}";
            TileSizeText.Text = $"{summary.FileSizeBytes / 1024.0:F1} KB";
            TileOutSizeText.Text = "Pending";
            OutputMetaText.Text = "Output: " + System.IO.Path.GetFileName(ProtectionPipeline.DefaultOutputPath(summary.FilePath));
            StatusText.Text = "Loaded " + summary.FileName;
            StatusBadgeText.Text = "Loaded";
            HighlightStage(StageBox0, true);
            SetProgress(0);
            AppendLog($"[LOAD] {summary.FileName} ({summary.Architecture}, {summary.TypeCount} types, {summary.MethodCount} methods)");
        }

        private async void Protect_Click(object sender, RoutedEventArgs e)
        {
            if (_isRunning) return;
            if (string.IsNullOrWhiteSpace(_inputPath) || !File.Exists(_inputPath))
            {
                BrowseInput_Click(sender, e);
                if (string.IsNullOrWhiteSpace(_inputPath)) return;
            }

            var profile = new ProtectionProfile
            {
                EnableRenaming = ChkRenaming.IsChecked == true,
                EnableStringEncryption = ChkStringEncrypt.IsChecked == true,
                EnableControlFlow = ChkControlFlow.IsChecked == true,
                EnableReferenceProxy = ChkRefProxy.IsChecked == true,
                EnableAntiDebug = ChkAntiDebug.IsChecked == true,
                EnableAntiDump = ChkAntiDump.IsChecked == true,
                EnableAntiTamper = ChkAntiTamper.IsChecked == true
            };

            string outputPath = ProtectionPipeline.DefaultOutputPath(_inputPath);

            _isRunning = true;
            ProtectBtn.IsEnabled = false;
            SetProgress(0);
            StatusBadgeText.Text = "Running";

            var progress = new Progress<ProtectionEvent>(ev =>
            {
                SetProgress(ev.Percent);
                StatusText.Text = ev.Message;
                PipelineStageCaption.Text = ev.Stage;
                AppendLog($"[{ev.Stage}] {ev.Message}");
            });

            ProtectionResult res = await Task.Run(() => ProtectionPipeline.Run(_inputPath, outputPath, profile, progress));

            _isRunning = false;
            ProtectBtn.IsEnabled = true;

            if (res.Success)
            {
                StatusBadgeText.Text = "Protected";
                ElapsedText.Text = $"{res.Elapsed.TotalMilliseconds:F0} ms";
                TileOutSizeText.Text = $"{res.OutputBytes / 1024.0:F1} KB";
                PipelineStageCaption.Text = $"{res.PassesApplied} passes · Done";
                StatusText.Text = $"Saved: {System.IO.Path.GetFileName(res.OutputPath)}";
                AppendLog($"[OK] Output written to {res.OutputPath} ({res.OutputBytes:N0} bytes)");
            }
            else
            {
                StatusBadgeText.Text = "Failed";
                StatusText.Text = "Failed: " + res.Error;
                AppendLog("[FAIL] " + res.Error);
            }
        }

        private void AppendLog(string line)
        {
            if (LogTextBox == null) return;
            LogTextBox.AppendText($"[{DateTime.Now:HH:mm:ss}] {line}{Environment.NewLine}");
            LogTextBox.ScrollToEnd();
        }
    }
}
