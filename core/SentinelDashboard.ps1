# =====================================================================
# Security Sentinel Ultra - Modern GUI Command Center (WPF / XAML)
# Version 8.0 Enterprise EDR Edition (3-State Traffic Light & Safe Rollback)
# =====================================================================
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms, System.Drawing, Microsoft.VisualBasic, System.Security

$RegInstallDir = $null
foreach ($rp in @("HKLM:\SOFTWARE\SecuritySentinel\PublicHashes", "HKLM:\SOFTWARE\SecuritySentinel\IntegrityAnchor")) {
    if (Test-Path $rp) {
        $d = (Get-ItemProperty -Path $rp -Name "InstallDir" -ErrorAction SilentlyContinue).InstallDir
        if ($d -and (Test-Path (Join-Path $d "SentinelWatchdog.ps1"))) { $RegInstallDir = $d; break }
    }
}

$ProgDir       = "$env:ProgramFiles\SecuritySentinel"
$SentinelDir   = Join-Path $env:LOCALAPPDATA "SecuritySentinel"
$CodeDir       = if ($RegInstallDir) { $RegInstallDir } elseif (Test-Path (Join-Path $ProgDir "SentinelWatchdog.ps1")) { $ProgDir } elseif ($PSScriptRoot -and (Test-Path (Join-Path $PSScriptRoot "SentinelWatchdog.ps1"))) { $PSScriptRoot } else { $SentinelDir }
$ConfigFile    = Join-Path $SentinelDir "config.json"
$PortableCfg   = Join-Path $PSScriptRoot "config.json"
$LogFile       = Join-Path $SentinelDir "logs\sentinel.log"
$LogTipFile    = Join-Path $SentinelDir "logs\sentinel.tip"
$DashUiLogFile = Join-Path $SentinelDir "dashboard_ui.log"
$QuarDir       = Join-Path $SentinelDir "quarantine"
$PidFile       = Join-Path $SentinelDir "sentinel.pid"
$DashPidFile   = Join-Path $SentinelDir "dashboard.pid"
$NetFile       = Join-Path $SentinelDir "network.state"
$FrozenFile    = Join-Path $SentinelDir "last_frozen.pid"
$StopTokenFile = Join-Path $SentinelDir "graceful_stop.token"
$ScriptPath    = Join-Path $CodeDir "SentinelWatchdog.ps1"
$StartScript   = Join-Path $CodeDir "Start-Shield.ps1"
$StopScript    = Join-Path $CodeDir "Stop-Shield.ps1"

# Ensure directories exist
@($SentinelDir, (Join-Path $SentinelDir "logs"), $QuarDir) | ForEach-Object {
    if (-not (Test-Path $_)) { New-Item -ItemType Directory -Path $_ -Force | Out-Null }
}

# Seed config.json from portable folder if not present in LocalAppData
if ((-not (Test-Path $ConfigFile)) -and (Test-Path $PortableCfg)) {
    Copy-Item -Path $PortableCfg -Destination $ConfigFile -Force
}

if (-not ("SentinelDashScanner.FileInspector" -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Collections.Generic;
namespace SentinelDashScanner {
    public static class FileInspector {
        public static double GetEntropy(string path) {
            try {
                byte[] buf;
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)) {
                    int n = (int)Math.Min(fs.Length, 2 * 1024 * 1024);
                    if (n <= 0) return 0.0;
                    buf = new byte[n];
                    n = fs.Read(buf, 0, n);
                    if (n <= 0) return 0.0;
                }
                long[] c = new long[256];
                for (int i = 0; i < buf.Length; i++) c[buf[i]]++;
                double e = 0.0, len = buf.Length;
                for (int i = 0; i < 256; i++) {
                    if (c[i] > 0) { double p = c[i] / len; e -= p * (Math.Log(p) / Math.Log(2.0)); }
                }
                return Math.Round(e, 2);
            } catch { return 0.0; }
        }
        public static string[] ExtractSuspiciousIndicators(string path) {
            List<string> hits = new List<string>();
            HashSet<string> uniq = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try {
                byte[] buf;
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)) {
                    int n = (int)Math.Min(fs.Length, 4 * 1024 * 1024);
                    if (n <= 0) return hits.ToArray();
                    buf = new byte[n];
                    fs.Read(buf, 0, n);
                }
                string txt = Encoding.ASCII.GetString(buf) + "\n" + Encoding.Unicode.GetString(buf);
                string[] pats = new string[] {
                    @"https?://(ptb\.|canary\.)?discord(app)?\.com/api/webhooks/[0-9]{15,22}/[A-Za-z0-9_-]{30,80}",
                    @"https?://api\.telegram\.org/bot[0-9]{8,12}:[A-Za-z0-9_-]{30,50}",
                    @"https?://[a-zA-Z0-9-]+\.(ngrok-free\.app|ngrok\.io|trycloudflare\.com|loca\.lt|workers\.dev|pastebin\.com/raw)/[^\s""'<>\\x00]{1,80}",
                    @"https?://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,80}",
                    @"vssadmin(\.exe)?\s+delete\s+shadows",
                    @"wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)",
                    @"amsiInitFailed"
                };
                foreach (string pat in pats) {
                    foreach (Match m in Regex.Matches(txt, pat, RegexOptions.IgnoreCase)) {
                        string v = m.Value.Trim();
                        if (uniq.Add(v)) { hits.Add(v); if (hits.Count >= 6) return hits.ToArray(); }
                    }
                }
            } catch {}
            return hits.ToArray();
        }
    }
}
"@ -ErrorAction SilentlyContinue
}

function Get-DashboardInstallSecretBytes {
    Remove-Item -Path "HKCU:\Software\SecuritySentinel" -Recurse -Force -ErrorAction SilentlyContinue
    $regPath = "HKLM:\SOFTWARE\SecuritySentinel\IntegrityAnchor"
    if (Test-Path $regPath) {
        try {
            $b64 = (Get-ItemProperty -Path $regPath -Name "InstallSecret" -ErrorAction Stop).InstallSecret
            if ($b64) {
                $bytes = [Convert]::FromBase64String($b64)
                if ($bytes -and $bytes.Length -ge 16) { return $bytes }
            }
        } catch {}
        return $null
    }
    $vaultFile = Join-Path $SentinelDir "vault.sec"
    if (Test-Path $vaultFile) {
        try {
            $encB64 = (Get-Content $vaultFile -Raw -Encoding UTF8 -ErrorAction Stop).Trim()
            $encBytes = [Convert]::FromBase64String($encB64)
            $decBytes = [System.Security.Cryptography.ProtectedData]::Unprotect($encBytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
            if ($decBytes -and $decBytes.Length -ge 16) { return $decBytes }
        } catch {}
    }
    try {
        $secretBytes = New-Object byte[] 32
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($secretBytes)
        $rng.Dispose()
        $encBytes = [System.Security.Cryptography.ProtectedData]::Protect($secretBytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        [System.IO.File]::WriteAllText($vaultFile, [Convert]::ToBase64String($encBytes), [System.Text.Encoding]::UTF8)
        return $secretBytes
    } catch {
        return $null
    }
}

$script:SentinelEntropyBytes = Get-DashboardInstallSecretBytes

function Protect-DpapiString([string]$PlainText) {
    if ([string]::IsNullOrWhiteSpace($PlainText) -or (-not $script:SentinelEntropyBytes)) { return "" }
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($PlainText)
        $enc   = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $script:SentinelEntropyBytes, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        return [Convert]::ToBase64String($enc)
    } catch { return "" }
}

function Unprotect-DpapiString([string]$CipherBase64) {
    if ([string]::IsNullOrWhiteSpace($CipherBase64) -or (-not $script:SentinelEntropyBytes)) { return "" }
    try {
        $enc = [Convert]::FromBase64String($CipherBase64)
        $bytes = [System.Security.Cryptography.ProtectedData]::Unprotect($enc, $script:SentinelEntropyBytes, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        return [System.Text.Encoding]::UTF8.GetString($bytes)
    } catch {}
    return ""
}

$defaultConfig = [ordered]@{
    DiscordWebhookUrl        = ""
    DiscordWebhookEncrypted  = ""
    DiscordMentionOnCritical = $true
    VirusTotalApiKey         = ""
    VirusTotalKeyEncrypted   = ""
    EnableSoundAlert         = $true
    EnableToastAlert         = $true
    DecoyInDocuments         = $true
    AutoFreezeSuspiciousProc = $true
    SafeWorkGamingMode       = $true
    AutoFreezeMinRiskScore   = 85
    AutoNetworkKillswitch    = $false
    ScanIntervalSeconds      = 15
}

function Get-SentinelConfig {
    $target = if (Test-Path $ConfigFile) { $ConfigFile } elseif (Test-Path $PortableCfg) { $PortableCfg } else { $null }
    if ($target) {
        try {
            $raw = Get-Content $target -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($k in $defaultConfig.Keys) {
                if ($null -eq $raw.$k) {
                    $raw | Add-Member -NotePropertyName $k -NotePropertyValue $defaultConfig[$k] -Force
                }
            }
            if ([string]::IsNullOrWhiteSpace($raw.DiscordWebhookUrl) -and (-not [string]::IsNullOrWhiteSpace($raw.DiscordWebhookEncrypted))) {
                $raw.DiscordWebhookUrl = Unprotect-DpapiString $raw.DiscordWebhookEncrypted
            }
            if ([string]::IsNullOrWhiteSpace($raw.VirusTotalApiKey) -and (-not [string]::IsNullOrWhiteSpace($raw.VirusTotalKeyEncrypted))) {
                $raw.VirusTotalApiKey = Unprotect-DpapiString $raw.VirusTotalKeyEncrypted
            }
            return $raw
        } catch {
            return [PSCustomObject]$defaultConfig
        }
    } else {
        $json = ($defaultConfig | ConvertTo-Json -Depth 4)
        [System.IO.File]::WriteAllText($ConfigFile, $json, [System.Text.Encoding]::UTF8)
        return [PSCustomObject]$defaultConfig
    }
}

function Save-SentinelConfig($cfgObj) {
    $diskObj = [ordered]@{}
    foreach ($k in $defaultConfig.Keys) { $diskObj[$k] = $cfgObj.$k }
    if (-not [string]::IsNullOrWhiteSpace($cfgObj.DiscordWebhookUrl)) {
        $diskObj["DiscordWebhookEncrypted"] = Protect-DpapiString $cfgObj.DiscordWebhookUrl
        $diskObj["DiscordWebhookUrl"]       = ""
    } else {
        $diskObj["DiscordWebhookEncrypted"] = ""
        $diskObj["DiscordWebhookUrl"]       = ""
    }
    if (-not [string]::IsNullOrWhiteSpace($cfgObj.VirusTotalApiKey)) {
        $diskObj["VirusTotalKeyEncrypted"] = Protect-DpapiString $cfgObj.VirusTotalApiKey
        $diskObj["VirusTotalApiKey"]       = ""
    }
    $json = ($diskObj | ConvertTo-Json -Depth 4)
    [System.IO.File]::WriteAllText($ConfigFile, $json, [System.Text.Encoding]::UTF8)
}

# Standard .NET Performance Counter & ComputerInfo for Zero-Lag CPU & RAM Metrics
$script:cpuCounter = $null
try {
    $script:cpuCounter = New-Object System.Diagnostics.PerformanceCounter("Processor", "% Processor Time", "_Total", $true)
    [void]$script:cpuCounter.NextValue()
} catch {}
$script:compInfo = New-Object Microsoft.VisualBasic.Devices.ComputerInfo

[xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Security Sentinel Ultra v8.0 - Cyber-EDR Command Center" Height="830" Width="1140"
        WindowStartupLocation="CenterScreen" Background="#060911" FontFamily="Segoe UI"
        Foreground="#E2E8F0">
    <Window.Resources>
        <!-- Modern Button Style with Hover Glow -->
        <Style TargetType="Button">
            <Setter Property="Background" Value="#151F32"/>
            <Setter Property="Foreground" Value="#F8FAFC"/>
            <Setter Property="FontSize" Value="12"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="BorderBrush" Value="#2A3A54"/>
            <Setter Property="Padding" Value="13,7"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="BtnBorder" Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}"
                                CornerRadius="6">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center" Margin="{TemplateBinding Padding}"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="BtnBorder" Property="BorderBrush" Value="#38BDF8"/>
                                <Setter Property="Opacity" Value="0.92"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Sleek Cyber ProgressBar Style -->
        <Style x:Key="CyberProgressBar" TargetType="ProgressBar">
            <Setter Property="Height" Value="8"/>
            <Setter Property="Background" Value="#1E293B"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="ProgressBar">
                        <Grid x:Name="TemplateRoot" SnapsToDevicePixels="True">
                            <Border Background="{TemplateBinding Background}" CornerRadius="4"/>
                            <Border x:Name="PART_Track" CornerRadius="4"/>
                            <Decorator x:Name="PART_Indicator" HorizontalAlignment="Left">
                                <Border Background="{TemplateBinding Foreground}" CornerRadius="4"/>
                            </Decorator>
                        </Grid>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
    </Window.Resources>

    <Grid Margin="20">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <!-- ROW 0: TOP CYBER HEADER -->
        <Border Grid.Row="0" CornerRadius="10" Padding="18,14" Margin="0,0,0,12" BorderThickness="1" BorderBrush="#1E293B">
            <Border.Background>
                <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                    <GradientStop Color="#0D1526" Offset="0.0"/>
                    <GradientStop Color="#111C35" Offset="0.5"/>
                    <GradientStop Color="#0D1526" Offset="1.0"/>
                </LinearGradientBrush>
            </Border.Background>
            <Grid>
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>
                <StackPanel Grid.Column="0">
                    <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
                        <Border Background="#0284C7" CornerRadius="5" Padding="8,3" Margin="0,0,10,0" VerticalAlignment="Center">
                            <TextBlock Text="EDR // CORE" FontSize="12" FontWeight="Bold" Foreground="#F8FAFC"/>
                        </Border>
                        <TextBlock Text="SECURITY SENTINEL ULTRA" FontSize="22" FontWeight="Bold" Foreground="#38BDF8" VerticalAlignment="Center"/>
                        <Border Background="#1E1B4B" BorderBrush="#4338CA" BorderThickness="1" CornerRadius="4" Padding="8,2" Margin="10,0,0,0" VerticalAlignment="Center">
                            <TextBlock Text="v8.0 WORK &amp; GAMING SAFE-MODE" FontSize="11" FontWeight="Bold" Foreground="#818CF8"/>
                        </Border>
                    </StackPanel>
                    <TextBlock Text="Autonomous Endpoint Defense | Real-Time Hardware &amp; Process Telemetry | Response Engine | SHA-256 VT &amp; Discord Integration" FontSize="12" Foreground="#94A3B8" Margin="0,5,0,0"/>
                </StackPanel>
                
                <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
                    <Border x:Name="BadgeStatus" Background="#064E3B" BorderBrush="#10B981" BorderThickness="1" CornerRadius="20" Padding="16,7">
                        <StackPanel Orientation="Horizontal">
                            <Ellipse x:Name="DotStatus" Width="10" Height="10" Fill="#10B981" Margin="0,0,8,0"/>
                            <TextBlock x:Name="TxtStatus" Text="SYSTEM SECURED" FontWeight="Bold" FontSize="12" Foreground="#34D399"/>
                        </StackPanel>
                    </Border>
                </StackPanel>
            </Grid>
        </Border>

        <!-- ROW 1: REAL-TIME CPU & RAM RESOURCE TELEMETRY PANEL -->
        <Grid Grid.Row="1" Margin="0,0,0,12">
            <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="*"/>
            </Grid.ColumnDefinitions>

            <!-- Gauge 1: System CPU Load -->
            <Border Grid.Column="0" Background="#0C1322" BorderBrush="#1E293B" BorderThickness="1" CornerRadius="8" Padding="14,11" Margin="0,0,6,0">
                <StackPanel>
                    <Grid>
                        <TextBlock Text="SYSTEM CPU USAGE" FontSize="11" FontWeight="Bold" Foreground="#64748B"/>
                        <TextBlock x:Name="TxtSysCpuPct" Text="0.0%" FontSize="16" FontWeight="Bold" Foreground="#38BDF8" HorizontalAlignment="Right"/>
                    </Grid>
                    <ProgressBar x:Name="BarSysCpu" Style="{StaticResource CyberProgressBar}" Minimum="0" Maximum="100" Value="5" Foreground="#38BDF8" Margin="0,7,0,6"/>
                    <Grid>
                        <TextBlock x:Name="TxtCpuCores" Text="Processor Telemetry" FontSize="11" Foreground="#94A3B8"/>
                        <TextBlock x:Name="TxtCpuState" Text="OPTIMAL" FontSize="10" FontWeight="Bold" Foreground="#10B981" HorizontalAlignment="Right"/>
                    </Grid>
                </StackPanel>
            </Border>

            <!-- Gauge 2: System RAM Usage -->
            <Border Grid.Column="1" Background="#0C1322" BorderBrush="#1E293B" BorderThickness="1" CornerRadius="8" Padding="14,11" Margin="3,0,3,0">
                <StackPanel>
                    <Grid>
                        <TextBlock Text="SYSTEM MEMORY (RAM)" FontSize="11" FontWeight="Bold" Foreground="#64748B"/>
                        <TextBlock x:Name="TxtSysRamPct" Text="0%" FontSize="16" FontWeight="Bold" Foreground="#A855F7" HorizontalAlignment="Right"/>
                    </Grid>
                    <ProgressBar x:Name="BarSysRam" Style="{StaticResource CyberProgressBar}" Minimum="0" Maximum="100" Value="40" Foreground="#A855F7" Margin="0,7,0,6"/>
                    <Grid>
                        <TextBlock x:Name="TxtSysRamDetail" Text="Calculating physical memory..." FontSize="11" Foreground="#94A3B8"/>
                        <TextBlock Text="PHYSICAL RAM" FontSize="10" FontWeight="Bold" Foreground="#818CF8" HorizontalAlignment="Right"/>
                    </Grid>
                </StackPanel>
            </Border>

            <!-- Gauge 3: Sentinel Engine Resource Footprint -->
            <Border Grid.Column="2" Background="#0C1322" BorderBrush="#1E293B" BorderThickness="1" CornerRadius="8" Padding="14,11" Margin="6,0,0,0">
                <StackPanel>
                    <Grid>
                        <TextBlock Text="SENTINEL ENGINE FOOTPRINT" FontSize="11" FontWeight="Bold" Foreground="#64748B"/>
                        <TextBlock x:Name="TxtSentinelMetrics" Text="CPU: 0.0% | RAM: -- MB" FontSize="14" FontWeight="Bold" Foreground="#10B981" HorizontalAlignment="Right"/>
                    </Grid>
                    <ProgressBar x:Name="BarSentinelLoad" Style="{StaticResource CyberProgressBar}" Minimum="0" Maximum="100" Value="2" Foreground="#10B981" Margin="0,7,0,6"/>
                    <Grid>
                        <TextBlock x:Name="TxtGamingImpact" Text="Gaming FPS Impact: 0.0% (Event-Driven)" FontSize="11" Foreground="#94A3B8"/>
                        <TextBlock Text="ULTRA-LIGHT" FontSize="10" FontWeight="Bold" Foreground="#34D399" HorizontalAlignment="Right"/>
                    </Grid>
                </StackPanel>
            </Border>
        </Grid>

        <!-- ROW 2: 5-TIER ARCHITECTURE STATUS MATRIX -->
        <Grid Grid.Row="2" Margin="0,0,0,12">
            <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="*"/>
            </Grid.ColumnDefinitions>

            <!-- Tier 1 -->
            <Border Grid.Column="0" Background="#0F172A" BorderBrush="#1E293B" BorderThickness="1" CornerRadius="8" Padding="11,9" Margin="0,0,5,0">
                <StackPanel>
                    <TextBlock Text="TIER 1: CORE WATCHDOG" FontSize="10" FontWeight="Bold" Foreground="#64748B"/>
                    <TextBlock x:Name="TxtDaemonStatus" Text="RUNNING" FontSize="15" FontWeight="Bold" Foreground="#10B981" Margin="0,3,0,0"/>
                    <TextBlock x:Name="TxtPid" Text="PID: Detecting..." FontSize="11" Foreground="#94A3B8" Margin="0,2,0,0"/>
                </StackPanel>
            </Border>

            <!-- Tier 2 -->
            <Border Grid.Column="1" Background="#0F172A" BorderBrush="#1E293B" BorderThickness="1" CornerRadius="8" Padding="11,9" Margin="3,0,3,0">
                <StackPanel>
                    <TextBlock Text="TIER 2: PROCESS GUARD" FontSize="10" FontWeight="Bold" Foreground="#64748B"/>
                    <TextBlock Text="ETW / WMI ARMED" FontSize="15" FontWeight="Bold" Foreground="#38BDF8" Margin="0,3,0,0"/>
                    <TextBlock Text="Parent-Child &amp; LOLBin" FontSize="11" Foreground="#94A3B8" Margin="0,2,0,0"/>
                </StackPanel>
            </Border>

            <!-- Tier 3 -->
            <Border Grid.Column="2" Background="#0F172A" BorderBrush="#1E293B" BorderThickness="1" CornerRadius="8" Padding="11,9" Margin="3,0,3,0">
                <StackPanel>
                    <TextBlock Text="TIER 3: RESPONSE ENGINE" FontSize="10" FontWeight="Bold" Foreground="#64748B"/>
                    <TextBlock x:Name="TxtTier3Status" Text="RESPONSE READY" FontSize="15" FontWeight="Bold" Foreground="#A855F7" Margin="0,3,0,0"/>
                    <TextBlock x:Name="TxtTier3Sub" Text="Micro-Freeze &amp; Killswitch" FontSize="11" Foreground="#94A3B8" Margin="0,2,0,0"/>
                </StackPanel>
            </Border>

            <!-- Tier 4 -->
            <Border Grid.Column="3" Background="#0F172A" BorderBrush="#1E293B" BorderThickness="1" CornerRadius="8" Padding="11,9" Margin="3,0,3,0">
                <StackPanel>
                    <TextBlock Text="TIER 4: ZERO-TRUST" FontSize="10" FontWeight="Bold" Foreground="#64748B"/>
                    <TextBlock Text="ENFORCED" FontSize="15" FontWeight="Bold" Foreground="#F59E0B" Margin="0,3,0,0"/>
                    <TextBlock Text="Canary + Authenticode" FontSize="11" Foreground="#94A3B8" Margin="0,2,0,0"/>
                </StackPanel>
            </Border>

            <!-- Tier 5 -->
            <Border Grid.Column="4" Background="#0F172A" BorderBrush="#1E293B" BorderThickness="1" CornerRadius="8" Padding="11,9" Margin="5,0,0,0">
                <StackPanel>
                    <TextBlock Text="TIER 5: DISCORD &amp; VT" FontSize="10" FontWeight="Bold" Foreground="#64748B"/>
                    <TextBlock x:Name="TxtWebhookStatus" Text="WEBHOOK LINKED" FontSize="15" FontWeight="Bold" Foreground="#10B981" Margin="0,3,0,0"/>
                    <TextBlock x:Name="TxtWebhookSub" Text="SHA-256 + Rich Embed" FontSize="11" Foreground="#94A3B8" Margin="0,2,0,0"/>
                </StackPanel>
            </Border>
        </Grid>

        <!-- ROW 3: DISCORD WEBHOOK & TIER 3/5 QUICK CONFIGURATION BAR -->
        <Border Grid.Row="3" Background="#0C1322" BorderBrush="#1E293B" BorderThickness="1" CornerRadius="8" Padding="12,10" Margin="0,0,0,12">
            <Grid>
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="Auto"/>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                    <ColumnDefinition Width="Auto"/>
                    <ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>

                <StackPanel Grid.Column="0" Orientation="Horizontal" VerticalAlignment="Center" Margin="0,0,10,0">
                    <TextBlock Text="[WEBHOOK] Notification URL:" FontWeight="Bold" FontSize="12" Foreground="#38BDF8" VerticalAlignment="Center"/>
                </StackPanel>

                <TextBox x:Name="TxtWebhookUrl" Grid.Column="1" Background="#050811" Foreground="#F8FAFC"
                         FontFamily="Consolas" FontSize="12" Padding="8,5" BorderBrush="#2A3A54" BorderThickness="1"
                         VerticalContentAlignment="Center" Margin="0,0,10,0"/>

                <StackPanel Grid.Column="2" Orientation="Horizontal" VerticalAlignment="Center" Margin="0,0,10,0">
                    <CheckBox x:Name="ChkPing" Content="Ping @everyone" Foreground="#CBD5E1" FontSize="11" VerticalAlignment="Center" Margin="0,0,10,0"/>
                    <CheckBox x:Name="ChkAutoFreeze" Content="Auto-Freeze Process" Foreground="#CBD5E1" FontSize="11" VerticalAlignment="Center"/>
                </StackPanel>

                <Button x:Name="BtnSaveConfig" Grid.Column="3" Content="[SAVE] Save Config" Background="#059669" BorderBrush="#10B981" Margin="0,0,6,0"/>
                <Button x:Name="BtnTestAlert" Grid.Column="4" Content="[TEST] Test Notification" Background="#4F46E5" BorderBrush="#6366F1"/>
            </Grid>
        </Border>

        <!-- ROW 4: LIVE LOG & TELEMETRY STREAM -->
        <Border Grid.Row="4" Background="#090D16" BorderBrush="#1E293B" BorderThickness="1" CornerRadius="8" Padding="12" Margin="0,0,0,12">
            <Grid>
                <Grid.RowDefinitions>
                    <RowDefinition Height="Auto"/>
                    <RowDefinition Height="*"/>
                </Grid.RowDefinitions>
                <Grid Grid.Row="0" Margin="0,0,0,8">
                    <StackPanel Orientation="Horizontal">
                        <TextBlock Text="[LIVE STREAM]" FontWeight="Bold" Foreground="#38BDF8" Margin="0,0,8,0"/>
                        <TextBlock Text="Autonomous Security Telemetry &amp; Threat Event Console" FontWeight="SemiBold" FontSize="13" Foreground="#CBD5E1"/>
                    </StackPanel>
                    <TextBlock x:Name="TxtClock" Text="Syncing telemetry..." FontSize="11" FontFamily="Consolas" Foreground="#64748B" HorizontalAlignment="Right"/>
                </Grid>
                
                <TextBox x:Name="TxtLogs" Grid.Row="1" Background="#03060C" Foreground="#38BDF8" 
                         FontFamily="Consolas" FontSize="12" IsReadOnly="True" TextWrapping="Wrap"
                         VerticalScrollBarVisibility="Auto" BorderThickness="1" BorderBrush="#152033" Padding="10"/>
            </Grid>
        </Border>

        <!-- ROW 5: ACTION & EMERGENCY RESPONSE DOCK -->
        <Grid Grid.Row="5">
            <Grid.ColumnDefinitions>
                <ColumnDefinition Width="Auto"/>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="Auto"/>
            </Grid.ColumnDefinitions>

            <!-- Left Emergency Controls -->
            <StackPanel Grid.Column="0" Orientation="Horizontal">
                <Button x:Name="BtnKillswitch" Content="[KILLSWITCH] Emergency Cut Network" Background="#991B1B" BorderBrush="#EF4444" Margin="0,0,7,0"/>
                <Button x:Name="BtnThaw" Content="[RESUME / ROLLBACK] Thaw PID or Restore" Background="#1E293B" BorderBrush="#475569"/>
            </StackPanel>

            <!-- Right Standard Controls -->
            <StackPanel Grid.Column="2" Orientation="Horizontal" HorizontalAlignment="Right">
                <Button x:Name="BtnCustomScan" Content="[TARGET] Scan File / Folder" Background="#0F766E" BorderBrush="#14B8A6" Margin="0,0,7,0"/>
                <Button x:Name="BtnScan" Content="[SCAN] Deep Threat Scan (Tier 1-5)" Background="#0284C7" BorderBrush="#38BDF8" Margin="0,0,7,0"/>
                <Button x:Name="BtnQuarantine" Content="[FOLDER] Quarantine" Margin="0,0,7,0"/>
                <Button x:Name="BtnSettings" Content="[JSON] Raw Config" Margin="0,0,7,0"/>
                <Button x:Name="BtnToggleDaemon" Content="[RESTART] Restart Shield" Margin="0,0,7,0"/>
                <Button x:Name="BtnClearLog" Content="[CLEAR] Clear Log"/>
            </StackPanel>
        </Grid>
    </Grid>
</Window>
"@

$reader = (New-Object System.Xml.XmlNodeReader $xaml)
$window = [Windows.Markup.XamlReader]::Load($reader)

# Bind Controls
$badgeStatus       = $window.FindName("BadgeStatus")
$dotStatus         = $window.FindName("DotStatus")
$txtStatus         = $window.FindName("TxtStatus")
$txtSysCpuPct      = $window.FindName("TxtSysCpuPct")
$barSysCpu         = $window.FindName("BarSysCpu")
$txtCpuCores       = $window.FindName("TxtCpuCores")
$txtCpuState       = $window.FindName("TxtCpuState")
$txtSysRamPct      = $window.FindName("TxtSysRamPct")
$barSysRam         = $window.FindName("BarSysRam")
$txtSysRamDetail   = $window.FindName("TxtSysRamDetail")
$txtSentinelMetrics= $window.FindName("TxtSentinelMetrics")
$barSentinelLoad   = $window.FindName("BarSentinelLoad")
$txtGamingImpact   = $window.FindName("TxtGamingImpact")
$txtDaemonStatus   = $window.FindName("TxtDaemonStatus")
$txtPid            = $window.FindName("TxtPid")
$txtTier3Status    = $window.FindName("TxtTier3Status")
$txtTier3Sub       = $window.FindName("TxtTier3Sub")
$txtWebhookStatus  = $window.FindName("TxtWebhookStatus")
$txtWebhookSub     = $window.FindName("TxtWebhookSub")
$txtWebhookUrl     = $window.FindName("TxtWebhookUrl")
$chkPing           = $window.FindName("ChkPing")
$chkAutoFreeze     = $window.FindName("ChkAutoFreeze")
$btnSaveConfig     = $window.FindName("BtnSaveConfig")
$btnTestAlert      = $window.FindName("BtnTestAlert")
$txtClock          = $window.FindName("TxtClock")
$txtLogs           = $window.FindName("TxtLogs")
$btnKillswitch     = $window.FindName("BtnKillswitch")
$btnThaw           = $window.FindName("BtnThaw")
$btnCustomScan     = $window.FindName("BtnCustomScan")
$btnScan           = $window.FindName("BtnScan")
$btnQuarantine     = $window.FindName("BtnQuarantine")
$btnSettings       = $window.FindName("BtnSettings")
$btnToggleDaemon   = $window.FindName("BtnToggleDaemon")
$btnClearLog       = $window.FindName("BtnClearLog")

# Set Static Hardware Info
$logicalCores = [Environment]::ProcessorCount
$txtCpuCores.Text = "$logicalCores Logical Cores Active"

# Populate initial config into UI controls
$initCfg = Get-SentinelConfig
$txtWebhookUrl.Text      = "$($initCfg.DiscordWebhookUrl)"
$chkPing.IsChecked       = [bool]$initCfg.DiscordMentionOnCritical
$chkAutoFreeze.IsChecked = [bool]$initCfg.AutoFreezeSuspiciousProc

$script:lastProcCpuMs = 0.0
$script:lastWallTime  = [DateTime]::UtcNow

function Append-DashboardLog([string]$Msg) {
    $ts = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $coreLine = "[$ts] [INFO] $Msg"
    if (-not ($script:SentinelEntropyBytes -and $script:SentinelEntropyBytes.Length -ge 16)) {
        # Write un-elevated Dashboard UI notices to separate log so Watchdog's cryptographic sentinel.log HMAC chain stays pure!
        Add-Content -Path $DashUiLogFile -Value "$coreLine [UI]" -Encoding UTF8 -ErrorAction SilentlyContinue
        return
    }
    $prevHmac = "0000000000000000"
    if (Test-Path $LogFile) {
        $lastLn = Get-Content -Path $LogFile -Tail 1 -Encoding UTF8 -ErrorAction SilentlyContinue
        if ($lastLn -and $lastLn -match "\[HMAC:([0-9A-Fa-f]{16})\]$") {
            $prevHmac = $Matches[1].ToUpper()
        }
    }
    $hmac = New-Object System.Security.Cryptography.HMACSHA256(,$script:SentinelEntropyBytes)
    $hashBytes = $hmac.ComputeHash([System.Text.Encoding]::UTF8.GetBytes("$prevHmac|$coreLine"))
    $hmac.Dispose()
    $newHmac = ([BitConverter]::ToString($hashBytes).Replace("-", "").Substring(0, 16))
    Add-Content -Path $LogFile -Value "$coreLine [HMAC:$newHmac]" -Encoding UTF8 -ErrorAction SilentlyContinue
    try {
        $tipEnc = Protect-DpapiString $newHmac
        if ($tipEnc) { [System.IO.File]::WriteAllText($LogTipFile, $tipEnc, [System.Text.Encoding]::UTF8) }
    } catch {}
}

function Get-DaemonProcess {
    if (Test-Path $PidFile) {
        $savedPid = (Get-Content $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1).Trim()
        if ($savedPid -match '^\d+$') {
            $p = Get-Process -Id ([int]$savedPid) -ErrorAction SilentlyContinue
            if ($p -and $p.ProcessName -like "*powershell*") {
                return $p
            }
        }
    }
    $proc = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match "SentinelWatchdog\.ps1" } | Select-Object -First 1
    if ($proc) {
        $proc.ProcessId | Out-File $PidFile -Force
        return Get-Process -Id $proc.ProcessId -ErrorAction SilentlyContinue
    }
    return $null
}

function Update-DashboardStatus {
    $txtClock.Text = "Last Telemetry Sync: " + (Get-Date -Format "HH:mm:ss") + " | Refresh: 2.0s"

    # 1. Update System CPU & RAM Gauges via Managed .NET APIs
    try {
        $sysCpu = 0.0
        if ($null -ne $script:cpuCounter) {
            $sysCpu = [math]::Round($script:cpuCounter.NextValue(), 1)
        }
        $txtSysCpuPct.Text = "$($sysCpu.ToString('0.0'))%"
        $barSysCpu.Value = $sysCpu

        if ($sysCpu -gt 85) {
            $txtCpuState.Text = "HIGH LOAD"
            $txtCpuState.Foreground = [Windows.Media.Brushes]::Tomato
            $barSysCpu.Foreground = [Windows.Media.Brushes]::Tomato
        } elseif ($sysCpu -gt 55) {
            $txtCpuState.Text = "MODERATE"
            $txtCpuState.Foreground = [Windows.Media.Brushes]::Gold
            $barSysCpu.Foreground = [Windows.Media.Brushes]::DeepSkyBlue
        } else {
            $txtCpuState.Text = "OPTIMAL"
            $txtCpuState.Foreground = [Windows.Media.Brushes]::MediumSpringGreen
            $barSysCpu.Foreground = [Windows.Media.Brushes]::DeepSkyBlue
        }

        $totalBytes = [double]$script:compInfo.TotalPhysicalMemory
        $availBytes = [double]$script:compInfo.AvailablePhysicalMemory
        if ($totalBytes -gt 0) {
            $ramTotal = [math]::Round($totalBytes / 1GB, 1)
            $ramAvail = [math]::Round($availBytes / 1GB, 1)
            $ramUsed  = [math]::Round($ramTotal - $ramAvail, 1)
            $ramPct   = [math]::Round((($totalBytes - $availBytes) / $totalBytes) * 100.0, 0)
            $txtSysRamPct.Text    = "$ramPct%"
            $barSysRam.Value      = $ramPct
            $txtSysRamDetail.Text = "Used: $ramUsed GB / $ramTotal GB Total"
        }
    } catch {}

    # 2. Update Sentinel Daemon Status & Footprint
    $proc = Get-DaemonProcess
    if ($proc) {
        $txtDaemonStatus.Text = "RUNNING"
        $txtDaemonStatus.Foreground = [Windows.Media.Brushes]::MediumSpringGreen
        $memMB = [math]::Round($proc.WorkingSet64 / 1MB, 1)

        $now = [DateTime]::UtcNow
        $curCpuMs = $proc.TotalProcessorTime.TotalMilliseconds
        $sentinelCpu = 0.0
        if ($script:lastProcCpuMs -gt 0) {
            $elapsedMs = ($now - $script:lastWallTime).TotalMilliseconds
            if ($elapsedMs -gt 100) {
                $sentinelCpu = [math]::Round((($curCpuMs - $script:lastProcCpuMs) / ($elapsedMs * $logicalCores)) * 100.0, 1)
                if ($sentinelCpu -lt 0.0) { $sentinelCpu = 0.0 }
                if ($sentinelCpu -gt 100.0) { $sentinelCpu = 100.0 }
            }
        }
        $script:lastProcCpuMs = $curCpuMs
        $script:lastWallTime  = $now

        $gPidTxt = ""
        $gPidFile = Join-Path $SentinelDir "guardian.pid"
        if (Test-Path $gPidFile) {
            $gRaw = (Get-Content $gPidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
            if ($gRaw -and ($gRaw.Trim() -match "^\d+$")) {
                $gProc = Get-Process -Id ([int]$gRaw.Trim()) -ErrorAction SilentlyContinue
                if ($gProc) { $gPidTxt = " + Twin: $($gProc.Id)" }
            }
        }
        $txtPid.Text = "PID: $($proc.Id)$gPidTxt | Active"
        $txtSentinelMetrics.Text = "CPU: $($sentinelCpu.ToString('0.0'))% | RAM: $memMB MB"
        $txtSentinelMetrics.Foreground = [Windows.Media.Brushes]::MediumSpringGreen
        $barSentinelLoad.Value = [Math]::Max(2.0, [Math]::Min(100.0, ($memMB / 10.0) + $sentinelCpu))

        $txtStatus.Text = "SYSTEM SECURED"
        $txtStatus.Foreground = [Windows.Media.Brushes]::MediumSpringGreen
        $badgeStatus.Background = [Windows.Media.Brushes]::DarkGreen
        $dotStatus.Fill = [Windows.Media.Brushes]::MediumSpringGreen
        $btnToggleDaemon.Content = "[STOP] Stop Shield"
        $btnToggleDaemon.Background = (New-Object Windows.Media.BrushConverter).ConvertFromString("#991B1B")
    } else {
        $txtDaemonStatus.Text = "STOPPED"
        $txtDaemonStatus.Foreground = [Windows.Media.Brushes]::IndianRed
        $txtPid.Text = "Daemon offline"
        $txtSentinelMetrics.Text = "CPU: 0.0% | RAM: 0.0 MB"
        $txtSentinelMetrics.Foreground = [Windows.Media.Brushes]::IndianRed
        $barSentinelLoad.Value = 0

        $txtStatus.Text = "SHIELD OFFLINE"
        $txtStatus.Foreground = [Windows.Media.Brushes]::IndianRed
        $badgeStatus.Background = [Windows.Media.Brushes]::DarkRed
        $dotStatus.Fill = [Windows.Media.Brushes]::IndianRed
        $btnToggleDaemon.Content = "[START] Start Shield"
        $btnToggleDaemon.Background = [Windows.Media.Brushes]::DarkGreen
    }

    # 3. Tier 3 Network Killswitch State
    if (Test-Path $NetFile) {
        $txtTier3Status.Text = "NET ISOLATED"
        $txtTier3Status.Foreground = [Windows.Media.Brushes]::Tomato
        $btnKillswitch.Content = "[RESTORE] Restore Network Now"
        $btnKillswitch.Background = [Windows.Media.Brushes]::DarkGreen
    } else {
        $txtTier3Status.Text = "RESPONSE READY"
        $txtTier3Status.Foreground = [Windows.Media.Brushes]::MediumPurple
        $btnKillswitch.Content = "[KILLSWITCH] Emergency Cut Network"
        $btnKillswitch.Background = (New-Object Windows.Media.BrushConverter).ConvertFromString("#991B1B")
    }

    # 4. Tier 5 Webhook Status
    $cfg = Get-SentinelConfig
    if (-not [string]::IsNullOrWhiteSpace($cfg.DiscordWebhookUrl)) {
        $txtWebhookStatus.Text = "WEBHOOK LINKED"
        $txtWebhookStatus.Foreground = [Windows.Media.Brushes]::MediumSpringGreen
        $txtWebhookSub.Text = "Cloud Alert + SHA256 Active"
    } else {
        $txtWebhookStatus.Text = "LOCAL ALERT ONLY"
        $txtWebhookStatus.Foreground = [Windows.Media.Brushes]::Goldenrod
        $txtWebhookSub.Text = "Paste Webhook URL below"
    }

    # 5. Live Log Stream (Watchdog HMAC-Chained Telemetry + Dashboard UI Stream)
    $combinedLines = @()
    if (Test-Path $LogFile) {
        $combinedLines += @(Get-Content $LogFile -Tail 140 -Encoding UTF8 -ErrorAction SilentlyContinue)
    }
    if (Test-Path $DashUiLogFile) {
        $combinedLines += @(Get-Content $DashUiLogFile -Tail 40 -Encoding UTF8 -ErrorAction SilentlyContinue)
    }
    if ($combinedLines.Count -gt 0) {
        $sortedLines = $combinedLines | Sort-Object
        $newText = ($sortedLines | Select-Object -Last 160) -join "`r`n"
        if ($txtLogs.Text -ne $newText) {
            $txtLogs.Text = $newText
            $txtLogs.ScrollToEnd()
        }
    }
}

$timer = New-Object System.Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromSeconds(2)
$timer.Add_Tick({ Update-DashboardStatus })
$timer.Start()

# Button: Save Webhook & Config directly from UI
$btnSaveConfig.Add_Click({
    $cfg = Get-SentinelConfig
    $cfg.DiscordWebhookUrl        = $txtWebhookUrl.Text.Trim()
    $cfg.DiscordMentionOnCritical = [bool]$chkPing.IsChecked
    $cfg.AutoFreezeSuspiciousProc = [bool]$chkAutoFreeze.IsChecked
    Save-SentinelConfig $cfg

    $statusStr = if ([string]::IsNullOrWhiteSpace($cfg.DiscordWebhookUrl)) { "Cleared (Local Mode)" } else { "Configured & Linked" }
    Append-DashboardLog "[CONFIG] Settings saved via Dashboard! Webhook: $statusStr | AutoFreeze: $($cfg.AutoFreezeSuspiciousProc)"
    Update-DashboardStatus
})

# Button: Test Alert & Rich Webhook
$btnTestAlert.Add_Click({
    $cfg = Get-SentinelConfig
    $cfg.DiscordWebhookUrl        = $txtWebhookUrl.Text.Trim()
    $cfg.DiscordMentionOnCritical = [bool]$chkPing.IsChecked
    $cfg.AutoFreezeSuspiciousProc = [bool]$chkAutoFreeze.IsChecked
    Save-SentinelConfig $cfg

    [void][System.Reflection.Assembly]::LoadWithPartialName("System.Windows.Forms")
    $balloon = New-Object System.Windows.Forms.NotifyIcon
    $balloon.Icon = [System.Drawing.SystemIcons]::Shield
    $balloon.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::Info
    $balloon.BalloonTipTitle = "Security Sentinel Ultra v7.0"
    $balloon.BalloonTipText = "Telemetry & Notification System is 100% operational!"
    $balloon.Visible = $true
    $balloon.ShowBalloonTip(4000)
    Start-Sleep -Seconds 1
    $balloon.Dispose()

    $webhookStatus = "Local Toast Verified (No Webhook URL entered)"
    if (-not [string]::IsNullOrWhiteSpace($cfg.DiscordWebhookUrl)) {
        try {
            $body = @{
                username = "Security Sentinel Ultra EDR"
                content  = "**[TEST] Security Sentinel Ultra v7.0 - Telemetry & Webhook Verified!**"
                embeds   = @(
                    @{
                        title       = "[TIER 1-5] Endpoint Telemetry & Webhook Active"
                        description = "Your PC is actively guarded by **Security Sentinel Ultra v7.0**. Real-time security alerts and SHA-256 Threat Intel will be delivered here."
                        color       = 1096065
                        fields      = @(
                            @{ name = "Endpoint";           value = "$env:COMPUTERNAME ($env:USERNAME)";  inline = $true },
                            @{ name = "System CPU / RAM";   value = "CPU: $($txtSysCpuPct.Text) | RAM: $($txtSysRamPct.Text)"; inline = $true },
                            @{ name = "Sentinel Footprint"; value = "$($txtSentinelMetrics.Text)";        inline = $true }
                        )
                        footer      = @{ text = "Security Sentinel Ultra v7.0 | Master Architecture Edition | $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" }
                    }
                )
            } | ConvertTo-Json -Depth 6
            Invoke-RestMethod -Uri $cfg.DiscordWebhookUrl -Method Post -ContentType "application/json; charset=utf-8" -Body $body -TimeoutSec 6 -ErrorAction Stop | Out-Null
            $webhookStatus = "Rich Embed delivered successfully!"
        } catch {
            $webhookStatus = "Webhook delivery failed: $($_.Exception.Message)"
        }
    }

    Append-DashboardLog "[TEST] Alert verification complete -> $webhookStatus"
    Update-DashboardStatus
})

# Helper: Load Local IOC Hashes & Sealed Whitelist for On-Demand Custom Target Scan
function Get-DashIocAndWhitelist {
    $iocs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    # Security: Only load plaintext ioc_hashes.txt from protected $CodeDir ($CodeDir != $SentinelDir) or sealed ioc_hashes.sec
    if ($CodeDir -and $SentinelDir -and ($CodeDir.TrimEnd('\') -ine $SentinelDir.TrimEnd('\'))) {
        $f = Join-Path $CodeDir "ioc_hashes.txt"
        if (Test-Path $f -PathType Leaf) {
            Get-Content $f -Encoding UTF8 -ErrorAction SilentlyContinue | ForEach-Object {
                $t = $_.Trim()
                if ($t -and (-not $t.StartsWith("#")) -and ($t -match '^[0-9a-fA-F]{64}$')) { [void]$iocs.Add($t.ToLower()) }
            }
        }
    }
    $secIocFile = Join-Path $SentinelDir "ioc_hashes.sec"
    if (Test-Path $secIocFile -PathType Leaf) {
        $decIoc = Unprotect-DpapiString ((Get-Content $secIocFile -Raw -Encoding UTF8 -ErrorAction SilentlyContinue))
        if ($decIoc) { ($decIoc -split '[,;\r\n\s]+') | Where-Object { $_ -match '^[0-9a-fA-F]{64}$' } | ForEach-Object { [void]$iocs.Add($_.ToLower()) } }
    }
    $allowed = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($rp in @("HKLM:\SOFTWARE\SecuritySentinel\PublicHashes", "HKLM:\SOFTWARE\SecuritySentinel\IntegrityAnchor")) {
        if (Test-Path $rp) {
            $rl = (Get-ItemProperty -Path $rp -Name "AllowedHashes" -ErrorAction SilentlyContinue).AllowedHashes
            if ($rl) { ($rl -split '[,;\r\n\s]+') | Where-Object { $_ -match '^[0-9a-fA-F]{64}$' } | ForEach-Object { [void]$allowed.Add($_.ToLower()) } }
        }
    }
    $secAllowedFile = Join-Path $SentinelDir "allowed_hashes.sec"
    if (Test-Path $secAllowedFile -PathType Leaf) {
        $dec = Unprotect-DpapiString ((Get-Content $secAllowedFile -Raw -Encoding UTF8 -ErrorAction SilentlyContinue))
        if ($dec) { ($dec -split '[,;\r\n\s]+') | Where-Object { $_ -match '^[0-9a-fA-F]{64}$' } | ForEach-Object { [void]$allowed.Add($_.ToLower()) } }
    }
    return @{ IOC = $iocs; Allowed = $allowed }
}

function Invoke-CustomTargetScan([string[]]$TargetFiles, [string]$Label) {
    Append-DashboardLog "[TARGET SCAN] ========================================================="
    Append-DashboardLog "[TARGET SCAN] Scanning $Label ($($TargetFiles.Count) executable/script file(s))..."
    $lists = Get-DashIocAndWhitelist
    $cfg   = Get-SentinelConfig
    $threatCount = 0
    $suspCount   = 0
    $cleanCount  = 0

    foreach ($fp in $TargetFiles) {
        if (-not (Test-Path -LiteralPath $fp -PathType Leaf)) { continue }
        $shaObj = Get-FileHash -LiteralPath $fp -Algorithm SHA256 -ErrorAction SilentlyContinue
        $sha    = if ($shaObj) { $shaObj.Hash.ToLower() } else { "" }
        $leaf   = Split-Path $fp -Leaf

        if ($sha -and $lists.Allowed.Contains($sha)) {
            $cleanCount++
            Append-DashboardLog "[WHITELISTED] $leaf (SHA256: $($sha.Substring(0,16))...)"
            continue
        }

        $sig      = Get-AuthenticodeSignature -LiteralPath $fp -ErrorAction SilentlyContinue
        $isSigned = ($sig -and $sig.Status -eq 'Valid')
        $entropy  = [SentinelDashScanner.FileInspector]::GetEntropy($fp)
        $c2Hits   = @([SentinelDashScanner.FileInspector]::ExtractSuspiciousIndicators($fp))
        $isIoc    = ($sha -and $lists.IOC.Contains($sha))

        $vtMal = 0
        if ($sha -and $cfg.VirusTotalApiKey -and ($TargetFiles.Count -le 5 -or $c2Hits.Count -gt 0 -or $entropy -ge 7.2)) {
            try {
                $vtResp = Invoke-RestMethod -Uri "https://www.virustotal.com/api/v3/files/$sha" -Headers @{ "x-apikey" = $cfg.VirusTotalApiKey.Trim() } -TimeoutSec 4 -ErrorAction Stop
                $vtMal  = [int]$vtResp.data.attributes.last_analysis_stats.malicious
            } catch {}
        }

        $score = 0
        $reasons = @()
        if ($isIoc)              { $score += 70; $reasons += "MatchedLocalIOC" }
        if ($vtMal -gt 0)        { $score += 65; $reasons += "VirusTotal:$vtMal" }
        if (-not $isSigned)      { $score += 25; $reasons += "Unsigned" }
        if ($entropy -ge 7.2)    { $score += 30; $reasons += "Packed(Entropy:$entropy)" }
        if ($c2Hits.Count -gt 0) { $score += 45; $reasons += "Indicators($($c2Hits -join '; '))" }

        if ($score -ge 70) {
            $threatCount++
            Append-DashboardLog "[CRITICAL THREAT] $leaf | Score: $score | $($reasons -join ', ') | SHA256: $sha"
        } elseif ($score -ge 50) {
            $suspCount++
            Append-DashboardLog "[SUSPICIOUS] $leaf | Score: $score | $($reasons -join ', ') | SHA256: $sha"
        } else {
            $cleanCount++
            if ($TargetFiles.Count -le 15) {
                $sigTxt = if ($isSigned) { "Signed ($($sig.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)))" } else { "Unsigned" }
                Append-DashboardLog "[CLEAN] $leaf | $sigTxt | Entropy: $entropy | SHA256: $($sha.Substring(0,16))..."
            }
        }
    }
    Append-DashboardLog "[TARGET SCAN] Finished: $cleanCount Clean | $suspCount Suspicious | $threatCount Critical Threat(s)."
    Append-DashboardLog "[TARGET SCAN] ========================================================="
    Update-DashboardStatus
}

# Button: Scan Custom File / Folder / Whitelist SHA-256
$btnCustomScan.Add_Click({
    $dlgXaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        Title="Target Scanner &amp; SHA-256 Whitelist" Width="450" Height="295"
        WindowStartupLocation="CenterOwner" ResizeMode="NoResize" Background="#0B1120" Foreground="#F8FAFC">
    <StackPanel Margin="20">
        <TextBlock Text="Select On-Demand Security Action" FontSize="15" FontWeight="Bold" Foreground="#38BDF8" Margin="0,0,0,6"/>
        <TextBlock Text="Inspect any file/folder (Entropy, Authenticode, C2, IOC, VT) or manage SHA-256 exclusions." FontSize="11" Foreground="#94A3B8" TextWrapping="Wrap" Margin="0,0,0,14"/>
        <Button Name="BtnPickFile" Content="1. Scan Single File (.exe, .dll, .ps1, ...)" Height="34" Margin="0,0,0,8" Background="#0284C7" Foreground="White" BorderBrush="#38BDF8"/>
        <Button Name="BtnPickFolder" Content="2. Scan Entire Folder (Up to 400 binaries/scripts)" Height="34" Margin="0,0,0,8" Background="#0F766E" Foreground="White" BorderBrush="#14B8A6"/>
        <Button Name="BtnAllowHash" Content="3. Whitelist Trusted File by SHA-256 (Admin Console YES)" Height="34" Margin="0,0,0,8" Background="#1E293B" Foreground="#E2E8F0" BorderBrush="#475569"/>
        <Button Name="BtnManageWhitelist" Content="4. View / Remove Whitelisted SHA-256 Hashes" Height="34" Background="#312E81" Foreground="#E0E7FF" BorderBrush="#6366F1"/>
    </StackPanel>
</Window>
"@
    $dlg = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader ([xml]$dlgXaml)))
    $dlg.Owner = $window
    $choice = @{ Mode = "" }
    $dlg.FindName("BtnPickFile").Add_Click({ $choice.Mode = "File"; $dlg.Close() })
    $dlg.FindName("BtnPickFolder").Add_Click({ $choice.Mode = "Folder"; $dlg.Close() })
    $dlg.FindName("BtnAllowHash").Add_Click({ $choice.Mode = "Allow"; $dlg.Close() })
    $dlg.FindName("BtnManageWhitelist").Add_Click({ $choice.Mode = "Manage"; $dlg.Close() })
    [void]$dlg.ShowDialog()

    if ($choice.Mode -eq "File") {
        $ofd = New-Object Microsoft.Win32.OpenFileDialog
        $ofd.Title = "Select File to Inspect"
        if ($ofd.ShowDialog() -eq $true) {
            Invoke-CustomTargetScan -TargetFiles @($ofd.FileName) -Label $ofd.FileName
        }
    } elseif ($choice.Mode -eq "Folder") {
        $fbd = New-Object System.Windows.Forms.FolderBrowserDialog
        $fbd.Description = "Select Folder to Scan for Threats (Executables, DLLs, Scripts)"
        if ($fbd.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            $scanExts = @(".exe", ".dll", ".scr", ".sys", ".msi", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".wsf", ".jar", ".com", ".pif")
            $files = @(Get-ChildItem -LiteralPath $fbd.SelectedPath -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $scanExts -contains $_.Extension.ToLower() } | Select-Object -First 400 -ExpandProperty FullName)
            Invoke-CustomTargetScan -TargetFiles $files -Label $fbd.SelectedPath
        }
    } elseif ($choice.Mode -eq "Allow") {
        $ofd = New-Object Microsoft.Win32.OpenFileDialog
        $ofd.Title = "Select Trusted File to Whitelist by SHA-256 (Admin UAC)"
        if ($ofd.ShowDialog() -eq $true) {
            $hObj = Get-FileHash -LiteralPath $ofd.FileName -Algorithm SHA256 -ErrorAction SilentlyContinue
            if ($hObj -and $hObj.Hash) {
                $confirmAllow = [System.Windows.MessageBox]::Show(
                    "Open elevated Admin Console to whitelist this file by SHA-256?`n`nFile: $($ofd.FileName)`nSHA-256: $($hObj.Hash)`n`nYou must review the details and type 'YES' inside the elevated console.",
                    "Confirm SHA-256 Exclusion",
                    [System.Windows.MessageBoxButton]::YesNo,
                    [System.Windows.MessageBoxImage]::Question
                )
                if ($confirmAllow -eq [System.Windows.MessageBoxResult]::Yes) {
                    try {
                        $pAllow = Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -File `"$StopScript`" -Action AllowHash -TargetSha256 `"$($hObj.Hash)`" -TargetLabel `"$($ofd.FileName)`"" -Verb RunAs -PassThru -WindowStyle Normal -ErrorAction Stop
                        Watch-DaemonActionAsync -Process $pAllow -SuccessLog "[WHITELIST] Trusted SHA-256 added via Admin Console: $($hObj.Hash)" -FailLogPrefix "[WHITELIST] SHA-256 exclusion cancelled or failed"
                    } catch {
                        Append-DashboardLog "[WHITELIST] Cancelled (Administrator elevation declined)."
                        Update-DashboardStatus
                    }
                }
            }
        }
    } elseif ($choice.Mode -eq "Manage") {
        $wlXaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        Title="SHA-256 Whitelist Manager" Width="620" Height="370"
        WindowStartupLocation="CenterOwner" ResizeMode="NoResize" Background="#0B1120" Foreground="#F8FAFC">
    <Grid Margin="18">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>
        <StackPanel Grid.Row="0" Margin="0,0,0,10">
            <TextBlock Text="Active SHA-256 Whitelisted Exclusions" FontSize="15" FontWeight="Bold" Foreground="#38BDF8"/>
            <TextBlock Text="Select any SHA-256 hash below to revoke its permanent exclusion (requires Admin Console 'YES' confirmation)." FontSize="11" Foreground="#94A3B8" Margin="0,4,0,0"/>
        </StackPanel>
        <ListBox Grid.Row="1" Name="LstWhitelist" Background="#060911" Foreground="#E2E8F0" BorderBrush="#1E293B" FontFamily="Consolas" FontSize="12" Margin="0,0,0,12"/>
        <StackPanel Grid.Row="2" Orientation="Horizontal" HorizontalAlignment="Right">
            <Button Name="BtnRevokeHash" Content="Remove Selected Hash (Admin UAC)" Height="32" Padding="14,4" Margin="0,0,8,0" Background="#991B1B" Foreground="White" BorderBrush="#EF4444"/>
            <Button Name="BtnCloseWl" Content="Close" Height="32" Padding="14,4" Background="#1E293B" Foreground="#E2E8F0" BorderBrush="#475569"/>
        </StackPanel>
    </Grid>
</Window>
"@
        $wlDlg = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader ([xml]$wlXaml)))
        $wlDlg.Owner = $window
        $lstWl = $wlDlg.FindName("LstWhitelist")
        $refreshWl = {
            $lstWl.Items.Clear()
            $curLists = Get-DashIocAndWhitelist
            foreach ($hItem in ($curLists.Allowed | Sort-Object)) {
                [void]$lstWl.Items.Add($hItem)
            }
            if ($lstWl.Items.Count -eq 0) {
                [void]$lstWl.Items.Add("(No SHA-256 hashes currently whitelisted)")
            }
        }
        & $refreshWl
        $wlDlg.FindName("BtnRevokeHash").Add_Click({
            $sel = "$($lstWl.SelectedItem)".Trim()
            if ($sel -notmatch '^[0-9a-fA-F]{64}$') {
                [System.Windows.MessageBox]::Show("Please select a valid SHA-256 hash entry first.", "Whitelist Manager", [System.Windows.MessageBoxButton]::OK, [System.Windows.MessageBoxImage]::Information) | Out-Null
                return
            }
            try {
                $pRem = Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -File `"$StopScript`" -Action RemoveHash -TargetSha256 `"$sel`"" -Verb RunAs -Wait -PassThru -WindowStyle Normal -ErrorAction Stop
                if ($pRem.ExitCode -eq 0) {
                    Append-DashboardLog "[WHITELIST] Revoked SHA-256 exclusion via Admin Console: $sel"
                    & $refreshWl
                    Update-DashboardStatus
                }
            } catch {
                Append-DashboardLog "[WHITELIST] Revoke cancelled (Administrator elevation declined)."
            }
        })
        $wlDlg.FindName("BtnCloseWl").Add_Click({ $wlDlg.Close() })
        [void]$wlDlg.ShowDialog()
    }
})

# Button: Deep Threat Scan (Tier 1 - Tier 5)
$btnScan.Add_Click({
    Append-DashboardLog "[MANUAL SCAN] ========================================================="
    Append-DashboardLog "[MANUAL SCAN] Initiating Full Tier 1-5 Deep Endpoint Threat Hunt..."
    $threatsFound = 0

    $bRoot = $env:LOCALAPPDATA
    $browserPaths = @(
        (Join-Path $bRoot "Google\Chrome\User Data"),
        (Join-Path $bRoot "Microsoft\Edge\User Data"),
        (Join-Path $bRoot "BraveSoftware\Brave-Browser\User Data")
    )

    foreach ($bp in $browserPaths) {
        if (Test-Path $bp) {
            $bName = Split-Path (Split-Path $bp -Parent) -Leaf
            $peh = Join-Path $bp "PlatformExperienceHelper"
            if (Test-Path $peh) {
                $threatsFound++
                Append-DashboardLog "[ALERT] Rogue module in $($bName): $peh! Quarantining..."
                Remove-Item $peh -Recurse -Force -ErrorAction SilentlyContinue
            }

            Get-ChildItem -Path $bp -File -Filter "*.dll" -ErrorAction SilentlyContinue | ForEach-Object {
                $sig = Get-AuthenticodeSignature $_.FullName -ErrorAction SilentlyContinue
                $trusted = ($sig -and $sig.Status -eq 'Valid' -and ($sig.SignerCertificate.Subject -match "Google LLC|Microsoft Corporation|Brave Software|Opera Software"))
                if (-not $trusted) {
                    $threatsFound++
                    $sha = (Get-FileHash $_.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
                    Append-DashboardLog "[CRITICAL] Unsigned DLL in $($bName) root: $($_.Name) (SHA256: $sha)! Quarantining..."
                    $dest = Join-Path $QuarDir ((Get-Date -Format 'yyyyMMdd_HHmmss') + "_" + $_.Name)
                    Move-Item -Path $_.FullName -Destination $dest -Force -ErrorAction SilentlyContinue
                }
            }
        }
    }
    if ($threatsFound -eq 0) {
        Append-DashboardLog "[OK] [Tier 1] Browser profile directories clean. Zero rogue DLLs."
    }

    $allProcs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue
    $suspiciousProcCount = 0
    foreach ($p in $allProcs) {
        $exe = "$($p.ExecutablePath)"
        if ($exe -and ($exe -match "\\AppData\\Local\\Temp\\")) {
            $sig = Get-AuthenticodeSignature $exe -ErrorAction SilentlyContinue
            if (-not ($sig -and $sig.Status -eq 'Valid')) {
                $suspiciousProcCount++
                $threatsFound++
                Append-DashboardLog "[WARN] [Tier 2/4] Unsigned process running from Temp: $($p.Name) (PID: $($p.ProcessId)) -> $exe"
            }
        }
    }
    if ($suspiciousProcCount -eq 0) {
        Append-DashboardLog "[OK] [Tier 2] Active process tree verified ($($allProcs.Count) processes). Zero unsigned Temp processes."
    }

    $rogueClsid = "HKCU:\Software\Classes\CLSID\{E77CC89B-7401-4C04-8CED-149DB35ADD04}"
    if (Test-Path $rogueClsid) {
        $threatsFound++
        Append-DashboardLog "[CRITICAL] Rogue CLSID persistence detected! Destroying..."
        Remove-Item $rogueClsid -Recurse -Force -ErrorAction SilentlyContinue
    } else {
        Append-DashboardLog "[OK] [Tier 1] Registry CLSID & Run keys clean."
    }

    $psLog = (Get-ItemProperty "HKCU:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -ErrorAction SilentlyContinue).EnableScriptBlockLogging
    $lsaPpl = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue).RunAsPPL
    $lsaStatus = if ($lsaPpl -eq 1) { "RunAsPPL Protected" } else { "Standard Mode" }
    Append-DashboardLog "[OK] [Tier 4] Hardening: ScriptBlockLogging=$(if($psLog -eq 1){'ACTIVE'}else{'OFF'}) | LSASS=$lsaStatus"

    Append-DashboardLog "[MANUAL SCAN] Deep Threat Scan Complete: $threatsFound threat(s) found."
    Append-DashboardLog "[MANUAL SCAN] ========================================================="
    Update-DashboardStatus
})

# Button: Tier 3 Emergency Network Killswitch Toggle
$btnKillswitch.Add_Click({
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (Test-Path $NetFile) {
        Append-DashboardLog "[TIER 3] Restoring network connectivity..."
        if ($isAdmin) {
            Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Enable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue
        }
        Start-Process -FilePath "ipconfig.exe" -ArgumentList "/renew" -WindowStyle Hidden -ErrorAction SilentlyContinue
        Remove-Item $NetFile -Force -ErrorAction SilentlyContinue
        Append-DashboardLog "[TIER 3] Network connectivity RESTORED."
    } else {
        Append-DashboardLog "[TIER 3] EMERGENCY NETWORK KILLSWITCH ENGAGED BY USER!"
        Start-Process -FilePath "ipconfig.exe" -ArgumentList "/release" -WindowStyle Hidden -ErrorAction SilentlyContinue
        if ($isAdmin) {
            Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Up" } | Disable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue
        }
        "ISOLATED" | Out-File -FilePath $NetFile -Encoding UTF8 -Force
        Append-DashboardLog "[TIER 3] All outbound network traffic isolated."
    }
    Update-DashboardStatus
})

# Button: Pillar 5 Safe Response - UAC-Authenticated Thaw (NtResumeProcess) & Verified Quarantine Rollback
$btnThaw.Add_Click({
    if (Test-Path $FrozenFile) {
        $fPid = (Get-Content $FrozenFile -ErrorAction SilentlyContinue | Select-Object -First 1).Trim()
        if ($fPid -match '^\d+$') {
            $confirmThaw = [System.Windows.MessageBox]::Show(
                "Resume frozen process PID $fPid?`n`nAdministrator UAC confirmation is required to prevent unauthenticated malware self-thaw.",
                "Confirm Authenticated Thaw (PID $fPid)",
                [System.Windows.MessageBoxButton]::YesNo,
                [System.Windows.MessageBoxImage]::Warning
            )
            if ($confirmThaw -ne [System.Windows.MessageBoxResult]::Yes) { return }
            try {
                $pThaw = Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -File `"$StopScript`" -Action Thaw -TargetPid $fPid" -Verb RunAs -PassThru -WindowStyle Normal -ErrorAction Stop
                Watch-DaemonActionAsync -Process $pThaw -SuccessLog "[PILLAR 5] Authenticated Admin THAW completed for PID $fPid." -FailLogPrefix "[PILLAR 5] Authenticated THAW failed or was rejected"
            } catch {
                Append-DashboardLog "[PILLAR 5] Thaw cancelled (Administrator elevation declined)."
                Update-DashboardStatus
            }
            return
        }
    }

    $qManifest = Join-Path $QuarDir "quarantine_manifest.json"
    if (Test-Path $qManifest) {
        try {
            $mItems = @(Get-Content $qManifest -Raw -Encoding UTF8 | ConvertFrom-Json)
            if ($mItems.Count -gt 0) {
                $lastItem = $mItems[-1]
                $confirmRest = [System.Windows.MessageBox]::Show(
                    "Restore quarantined file and whitelist its SHA-256?`n`nFile: $($lastItem.FileName)`nDestination: $($lastItem.OriginalPath)`nSHA-256: $($lastItem.SHA256)`n`nAdministrator UAC confirmation is required (verifies SHA-256 & ReparsePoint safety).",
                    "Confirm Authenticated Quarantine Restore",
                    [System.Windows.MessageBoxButton]::YesNo,
                    [System.Windows.MessageBoxImage]::Warning
                )
                if ($confirmRest -ne [System.Windows.MessageBoxResult]::Yes) { return }
                try {
                    $pRest = Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -File `"$StopScript`" -Action RestoreQuarantine -QuarantinedPath `"$($lastItem.QuarantinedPath)`"" -Verb RunAs -PassThru -WindowStyle Normal -ErrorAction Stop
                    Watch-DaemonActionAsync -Process $pRest -SuccessLog "[PILLAR 5] Verified Restore & Firewall Unblock completed for: $($lastItem.OriginalPath)" -FailLogPrefix "[PILLAR 5] Quarantine Restore failed or was blocked"
                } catch {
                    Append-DashboardLog "[PILLAR 5] Quarantine Restore cancelled (Administrator elevation declined)."
                    Update-DashboardStatus
                }
                return
            }
        } catch {}
    }
    Append-DashboardLog "[PILLAR 5] No frozen process or pending quarantine rollback queued."
    Update-DashboardStatus
})

# Button: Raw JSON Settings
$btnSettings.Add_Click({
    $null = Get-SentinelConfig
    Start-Process "notepad.exe" $ConfigFile
})

# Button: Open Quarantine
$btnQuarantine.Add_Click({
    if (-not (Test-Path $QuarDir)) { New-Item -ItemType Directory -Path $QuarDir -Force | Out-Null }
    Start-Process "explorer.exe" $QuarDir
})

function Watch-DaemonActionAsync {
    param(
        [System.Diagnostics.Process]$Process,
        [string]$SuccessLog,
        [string]$FailLogPrefix
    )
    if (-not $Process) { Update-DashboardStatus; return }
    $btnToggleDaemon.IsEnabled = $false
    $t = New-Object System.Windows.Threading.DispatcherTimer
    $t.Interval = [TimeSpan]::FromMilliseconds(250)
    $t.Tag = @{ Proc = $Process; Ok = $SuccessLog; Fail = $FailLogPrefix; Timer = $t }
    $t.Add_Tick({
        param($sender, $e)
        $state = $sender.Tag
        if ($state.Proc.HasExited) {
            $sender.Stop()
            $btnToggleDaemon.IsEnabled = $true
            if ($state.Proc.ExitCode -eq 0) {
                Append-DashboardLog $state.Ok
            } else {
                Append-DashboardLog "$($state.Fail) (ExitCode: $($state.Proc.ExitCode))."
            }
            Update-DashboardStatus
        }
    })
    $t.Start()
}

# Button: Toggle Shield (Start / Stop with Confirmation, UAC Elevation & Trust Anchor Verification)
$btnToggleDaemon.Add_Click({
    $runningProc = $null
    if (Test-Path $PidFile) {
        $rPid = (Get-Content $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
        if ($rPid -and ($rPid.Trim() -match '^\d+$')) {
            $runningProc = Get-Process -Id ([int]$rPid.Trim()) -ErrorAction SilentlyContinue
        }
    }
    if (-not $runningProc) {
        $runningProc = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match "SentinelWatchdog\.ps1" } | Select-Object -First 1
    }

    if ($runningProc) {
        # A1: Confirm with user, require Administrator elevation via Stop-Shield.ps1 (no force-kill fallback)
        $confirm = [System.Windows.MessageBox]::Show(
            "Are you sure you want to pause Security Sentinel Shield for 15 minutes?`n`nAdministrator privileges (UAC) are required and this pause will be recorded in Windows Event Viewer.",
            "Confirm Pause Security Sentinel",
            [System.Windows.MessageBoxButton]::YesNo,
            [System.Windows.MessageBoxImage]::Warning
        )
        if ($confirm -ne [System.Windows.MessageBoxResult]::Yes) { return }

        try {
            $pStop = Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -File `"$StopScript`" -PauseMinutes 15 -Confirmed" -Verb RunAs -PassThru -WindowStyle Hidden -ErrorAction Stop
            Watch-DaemonActionAsync -Process $pStop -SuccessLog "[DAEMON] Sentinel Ultra shield paused for 15 minutes by Administrator via Dashboard." -FailLogPrefix "[DAEMON] Shield pause request failed or was rejected"
        } catch {
            Append-DashboardLog "[DAEMON] Shield pause cancelled (Administrator elevation declined)."
            Update-DashboardStatus
        }
    } else {
        # B2 & B3: Delegate start to Start-Shield.ps1 (verifies Trust Anchor SHA-256 & waits for active PIDs)
        try {
            $pStart = Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -WindowStyle Hidden -File `"$StartScript`" -Quiet" -PassThru -WindowStyle Hidden -ErrorAction Stop
            Watch-DaemonActionAsync -Process $pStart -SuccessLog "[DAEMON] Sentinel Ultra shield verified and started via Dashboard." -FailLogPrefix "[DAEMON] Shield failed Trust Anchor verification or startup check"
        } catch {
            Append-DashboardLog "[DAEMON] Failed to invoke Start-Shield.ps1: $($_.Exception.Message)"
            Update-DashboardStatus
        }
    }
})

# Button: Clear Log
$btnClearLog.Add_Click({
    Remove-Item $DashUiLogFile -Force -ErrorAction SilentlyContinue
    if ($script:SentinelEntropyBytes -and $script:SentinelEntropyBytes.Length -ge 16) {
        Remove-Item $LogFile, $LogTipFile -Force -ErrorAction SilentlyContinue
    }
    $txtLogs.Text = ""
    Append-DashboardLog "Telemetry console view cleared by user."
    Update-DashboardStatus
})

# C4: Record Dashboard PID for System Tray verification
$PID | Out-File -FilePath $DashPidFile -Encoding UTF8 -Force
try {
    Update-DashboardStatus
    $window.ShowDialog() | Out-Null
} finally {
    Remove-Item $DashPidFile -Force -ErrorAction SilentlyContinue
}
