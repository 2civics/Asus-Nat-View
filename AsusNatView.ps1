<#PSScriptInfo

.VERSION 1.0.3

.GUID 8d9d0938-28c8-4452-aa33-da63453870d0

.AUTHOR waresoft

.COMPANYNAME waresoft

.COPYRIGHT Licensed under the MIT License — Copyright (c) 2026 Danny Wareham (waresoft / 2civics)

.TAGS ASUS Asuswrt Merlin iptables NAT Firewall SSH WPF GUI Router

.LICENSEURI https://opensource.org/licenses/MIT

.PROJECTURI https://github.com/2civics/Asus-Nat-View

.RELEASENOTES
v1.0.3: Now signed with Microsoft Azure Artifact Signing (Authenticode). No functional changes from the previous version.
Initial public release of **AsusNatView** (`AsusNatView.ps1`), a compact Windows WPF utility for inspecting live `iptables` NAT chains on ASUS routers over SSH.

### Highlights
* **Read-Only NAT Inspection:** Queries `iptables -t nat -L <CHAIN> -v -n -x` over OpenSSH key authentication without modifying router state.
* **Chain Switching:** Built-in selector for `PREROUTING`, `POSTROUTING`, and `VSERVER` (configurable via parameters).
* **Live Search Filtering:** Filters displayed rules in real time across targets, protocols, interfaces, IP addresses, ports, and rule details.
* **Exact Packet & Byte Counters:** Right-aligned unrounded packet and byte totals with `F5` refresh and `Esc` to close.
* **Native Windows Theme Support:** Automatically matches your Windows 10/11 dark or light app theme (including DWM title bars) or accepts manual `Dark` / `Light` overrides.

### Requirements
* Windows 10 / 11 with PowerShell 5.1 or PowerShell 7+
* Built-in Windows OpenSSH Client (`ssh.exe`)
* ASUS router (Asuswrt or Asuswrt-Merlin) with SSH key authentication configured

#>

<#
.SYNOPSIS
    Displays live iptables NAT rules from an ASUS (Asuswrt) router in a compact WPF window.

.DESCRIPTION
    Connects to an ASUS router over SSH using key-based authentication, queries the
    specified iptables NAT chain, and renders packet/byte counters and rule details
    in a dark-mode-aware WPF DataGrid with real-time search filtering.





.PARAMETER RouterIP
    IP address or hostname of the ASUS router. Defaults to 192.168.50.1.

.PARAMETER User
    SSH username on the router. Defaults to admin.

.PARAMETER KeyPath
    Path to the OpenSSH private key used for authentication. Defaults to $env:USERPROFILE\.ssh\id_ed25519.

.PARAMETER DeviceLabel
    Friendly router label displayed in the window title and error dialogs.

.PARAMETER Chains
    List of iptables NAT chains available in the dropdown selector.

.PARAMETER DefaultChain
    Initial NAT chain loaded on startup. Defaults to PREROUTING.

.PARAMETER Theme
    UI color theme: Auto (matches Windows app theme), Dark, or Light.

.EXAMPLE
    .\AsusNatView.ps1

.EXAMPLE
    .\AsusNatView.ps1 -RouterIP 192.168.1.1 -KeyPath "$env:USERPROFILE\.ssh\asus_ed25519" -DeviceLabel "RT-AX86U"
#>

param(
    [string]$RouterIP     = "192.168.50.1",
    [string]$User         = "admin",
    [string]$KeyPath      = "$env:USERPROFILE\.ssh\id_ed25519",
    [string]$DeviceLabel  = "ASUS Router",
    [string[]]$Chains     = @("PREROUTING", "POSTROUTING", "VSERVER"),
    [string]$DefaultChain = "PREROUTING",
    [ValidateSet("Auto", "Dark", "Light")]
    [string]$Theme        = "Auto"
)

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

# Enable native Windows 10/11 dark title bar support
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class DwmTheme {
    [DllImport("dwmapi.dll")]
    public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
}
"@ -ErrorAction SilentlyContinue

# --- Detect Windows Theme ---
if ($Theme -eq "Auto") {
    $AppsLight = (Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" -Name "AppsUseLightTheme" -ErrorAction SilentlyContinue).AppsUseLightTheme
    $IsDark = ($AppsLight -eq 0)
} else {
    $IsDark = ($Theme -eq "Dark")
}

$Palette = if ($IsDark) {
    @{
        WindowBg  = "#1E1E1E"
        SurfaceBg = "#252526"
        HeaderBg  = "#2D2D30"
        HoverBg   = "#37373D"
        SelectBg  = "#264F78"
        Border    = "#3F3F46"
        GridLine  = "#2D2D30"
        Text      = "#F0F0F0"
        MutedText = "#A0A0A0"
    }
} else {
    @{
        WindowBg  = "#F3F3F3"
        SurfaceBg = "#FFFFFF"
        HeaderBg  = "#EAEAEA"
        HoverBg   = "#E2E2E2"
        SelectBg  = "#CCE8FF"
        Border    = "#CCCCCC"
        GridLine  = "#E5E5E5"
        Text      = "#1A1A1A"
        MutedText = "#666666"
    }
}

# --- Fetch & Parse NAT Rules ---
function Get-NatRules {
    param([string]$Chain)
    if ($Chain -notmatch '^[A-Za-z0-9_-]+$') {
        throw "Invalid chain name: $Chain"
    }
    $RawOutput = ssh -o BatchMode=yes -o LogLevel=ERROR -o ConnectTimeout=5 -i $KeyPath "$User@$RouterIP" "iptables -t nat -L $Chain -v -n -x" 2>&1
    if ($LASTEXITCODE -ne 0 -or -not $RawOutput) {
        $ErrDetail = ($RawOutput | Out-String).Trim()
        if (-not $ErrDetail) { $ErrDetail = "Router unreachable or SSH authentication failed." }
        throw "Unable to retrieve $Chain rules from $RouterIP.`n`n$ErrDetail"
    }
    $Lines  = @($RawOutput) -split "\r?\n"
    $Header = ($Lines | Where-Object { $_ -match '^Chain\s+' } | Select-Object -First 1) -replace '^Chain\s+', ''
    if (-not $Header) { $Header = $Chain }
    $Rules = @(
        $Lines | Where-Object {
            $_.Trim() -ne "" -and $_ -notmatch '^Chain\s+' -and $_ -notmatch '^\s*pkts\s+bytes'
        } | ForEach-Object {
            $Cols = $_.Trim() -split '\s+'
            if ($Cols.Count -ge 9) {
                [PSCustomObject]@{
                    Packets     = if ($Cols[0] -match '^\d+$') { [int64]$Cols[0] } else { $Cols[0] }
                    Bytes       = if ($Cols[1] -match '^\d+$') { [int64]$Cols[1] } else { $Cols[1] }
                    Target      = $Cols[2]
                    Protocol    = $Cols[3]
                    Opt         = $Cols[4]
                    In          = $Cols[5]
                    Out         = $Cols[6]
                    Source      = $Cols[7]
                    Destination = $Cols[8]
                    RuleDetails = if ($Cols.Count -gt 9) { $Cols[9..($Cols.Count - 1)] -join ' ' } else { "-" }
                }
            }
        }
    )
    return @{ Header = $Header; Rules = $Rules }
}

# Initial fetch before building the window
try {
    $InitialData = Get-NatRules -Chain $DefaultChain
}
catch {
    [System.Windows.MessageBox]::Show($_.Exception.Message, "$DeviceLabel Firewall", "OK", "Error") | Out-Null
    exit 1
}

$SafeTitle = [System.Security.SecurityElement]::Escape("$DeviceLabel NAT - $($InitialData.Header)")

# --- Build Compact WPF UI ---
[xml]$Xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="$SafeTitle"
        SizeToContent="WidthAndHeight"
        MinWidth="680" MaxWidth="1150"
        MinHeight="210" MaxHeight="620"
        WindowStartupLocation="CenterScreen"
        Background="$($Palette.WindowBg)"
        Foreground="$($Palette.Text)"
        FontFamily="Segoe UI" FontSize="12.5">
    <Window.Resources>
        <Style TargetType="DataGridColumnHeader">
            <Setter Property="Background" Value="$($Palette.HeaderBg)"/>
            <Setter Property="Foreground" Value="$($Palette.Text)"/>
            <Setter Property="BorderBrush" Value="$($Palette.Border)"/>
            <Setter Property="BorderThickness" Value="0,0,1,1"/>
            <Setter Property="Padding" Value="10,6"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
        </Style>

        <Style TargetType="DataGridCell">
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="DataGridCell">
                        <Border Background="{TemplateBinding Background}" Padding="10,5">
                            <ContentPresenter VerticalAlignment="Center"/>
                        </Border>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
            <Style.Triggers>
                <Trigger Property="IsSelected" Value="True">
                    <Setter Property="Background" Value="$($Palette.SelectBg)"/>
                    <Setter Property="Foreground" Value="$($Palette.Text)"/>
                </Trigger>
            </Style.Triggers>
        </Style>

        <Style TargetType="ComboBoxItem">
            <Setter Property="Background" Value="$($Palette.SurfaceBg)"/>
            <Setter Property="Foreground" Value="$($Palette.Text)"/>
            <Setter Property="Padding" Value="8,5"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Style.Triggers>
                <Trigger Property="IsHighlighted" Value="True">
                    <Setter Property="Background" Value="$($Palette.SelectBg)"/>
                    <Setter Property="Foreground" Value="$($Palette.Text)"/>
                </Trigger>
            </Style.Triggers>
        </Style>

        <Style TargetType="ComboBox">
            <Setter Property="Foreground" Value="$($Palette.Text)"/>
            <Setter Property="Background" Value="$($Palette.SurfaceBg)"/>
            <Setter Property="BorderBrush" Value="$($Palette.Border)"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="SnapsToDevicePixels" Value="True"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="ComboBox">
                        <Grid>
                            <ToggleButton Background="{TemplateBinding Background}"
                                          BorderBrush="{TemplateBinding BorderBrush}"
                                          BorderThickness="{TemplateBinding BorderThickness}"
                                          Focusable="False"
                                          IsChecked="{Binding Path=IsDropDownOpen, Mode=TwoWay, RelativeSource={RelativeSource TemplatedParent}}"
                                          ClickMode="Press">
                                <ToggleButton.Template>
                                    <ControlTemplate TargetType="ToggleButton">
                                        <Border Background="{TemplateBinding Background}"
                                                BorderBrush="{TemplateBinding BorderBrush}"
                                                BorderThickness="{TemplateBinding BorderThickness}">
                                            <Grid>
                                                <Grid.ColumnDefinitions>
                                                    <ColumnDefinition Width="*"/>
                                                    <ColumnDefinition Width="22"/>
                                                </Grid.ColumnDefinitions>
                                                <Path Grid.Column="1" HorizontalAlignment="Center" VerticalAlignment="Center"
                                                      Data="M 0 0 L 4 4 L 8 0 Z" Fill="$($Palette.MutedText)"/>
                                            </Grid>
                                        </Border>
                                    </ControlTemplate>
                                </ToggleButton.Template>
                            </ToggleButton>
                            <ContentPresenter IsHitTestVisible="False"
                                              Content="{TemplateBinding SelectionBoxItem}"
                                              ContentTemplate="{TemplateBinding SelectionBoxItemTemplate}"
                                              ContentTemplateSelector="{TemplateBinding ItemTemplateSelector}"
                                              Margin="8,4,24,4"
                                              VerticalAlignment="Center"
                                              HorizontalAlignment="Left"/>
                            <Popup Placement="Bottom"
                                   IsOpen="{TemplateBinding IsDropDownOpen}"
                                   AllowsTransparency="True"
                                   Focusable="False"
                                   PopupAnimation="Slide">
                                <Grid SnapsToDevicePixels="True"
                                      MinWidth="{TemplateBinding ActualWidth}"
                                      MaxHeight="{TemplateBinding MaxDropDownHeight}">
                                    <Border Background="$($Palette.SurfaceBg)"
                                            BorderThickness="1"
                                            BorderBrush="$($Palette.Border)"/>
                                    <ScrollViewer Margin="1" SnapsToDevicePixels="True">
                                        <StackPanel IsItemsHost="True" KeyboardNavigation.DirectionalNavigation="Contained"/>
                                    </ScrollViewer>
                                </Grid>
                            </Popup>
                        </Grid>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="FlatButton" TargetType="Button">
            <Setter Property="Background" Value="$($Palette.HeaderBg)"/>
            <Setter Property="Foreground" Value="$($Palette.Text)"/>
            <Setter Property="BorderBrush" Value="$($Palette.Border)"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Padding" Value="10,4"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="BtnBorder"
                                Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}"
                                Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="BtnBorder" Property="Background" Value="$($Palette.HoverBg)"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
    </Window.Resources>

    <Grid Margin="12">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <!-- Top Chain Selector, Filter & Refresh Bar -->
        <Grid Grid.Row="0" Margin="0,0,0,10">
            <Grid.ColumnDefinitions>
                <ColumnDefinition Width="Auto"/>
                <ColumnDefinition Width="135"/>
                <ColumnDefinition Width="Auto"/>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="Auto"/>
            </Grid.ColumnDefinitions>

            <TextBlock Grid.Column="0" Text="Chain:" VerticalAlignment="Center" Margin="0,0,6,0" Foreground="$($Palette.MutedText)"/>
            <ComboBox x:Name="ChainBox" Grid.Column="1" Margin="0,0,14,0" VerticalContentAlignment="Center"/>

            <TextBlock Grid.Column="2" Text="Filter:" VerticalAlignment="Center" Margin="0,0,6,0" Foreground="$($Palette.MutedText)"/>
            <TextBox x:Name="SearchBox" Grid.Column="3"
                     Background="$($Palette.SurfaceBg)" Foreground="$($Palette.Text)"
                     BorderBrush="$($Palette.Border)" CaretBrush="$($Palette.Text)"
                     Padding="6,4" VerticalContentAlignment="Center"/>

            <Button x:Name="RefreshBtn" Grid.Column="4" Content="Refresh (F5)"
                    Style="{StaticResource FlatButton}" Margin="8,0,0,0"/>
        </Grid>

        <!-- NAT Rules Table -->
        <DataGrid x:Name="RulesGrid" Grid.Row="1"
                  AutoGenerateColumns="True" IsReadOnly="True"
                  HeadersVisibility="Column" GridLinesVisibility="Horizontal"
                  HorizontalGridLinesBrush="$($Palette.GridLine)"
                  Background="$($Palette.SurfaceBg)" Foreground="$($Palette.Text)"
                  RowBackground="$($Palette.SurfaceBg)"
                  AlternatingRowBackground="$($Palette.WindowBg)"
                  BorderBrush="$($Palette.Border)" BorderThickness="1"
                  CanUserAddRows="False" CanUserDeleteRows="False" CanUserResizeRows="False"
                  SelectionMode="Extended" SelectionUnit="FullRow"/>

        <!-- Compact Status Footer -->
        <DockPanel Grid.Row="2" Margin="0,8,0,0">
            <TextBlock x:Name="StatusText" DockPanel.Dock="Left" Foreground="$($Palette.MutedText)" FontSize="11.5"/>
            <TextBlock Text="Esc to close" DockPanel.Dock="Right" HorizontalAlignment="Right" Foreground="$($Palette.MutedText)" FontSize="11.5"/>
        </DockPanel>
    </Grid>
</Window>
"@

$Reader     = New-Object System.Xml.XmlNodeReader $Xaml
$Window     = [Windows.Markup.XamlReader]::Load($Reader)
$ChainBox   = $Window.FindName("ChainBox")
$SearchBox  = $Window.FindName("SearchBox")
$RefreshBtn = $Window.FindName("RefreshBtn")
$RulesGrid  = $Window.FindName("RulesGrid")
$StatusText = $Window.FindName("StatusText")

# Populate Chain dropdown before attaching SelectionChanged
foreach ($C in $Chains) { [void]$ChainBox.Items.Add($C) }
$ChainBox.SelectedItem = $DefaultChain

# Apply Windows 10/11 Dark Title Bar
$Window.Add_SourceInitialized({
    $Hwnd = (New-Object System.Windows.Interop.WindowInteropHelper($Window)).Handle
    $UseDark = if ($IsDark) { 1 } else { 0 }
    [void][DwmTheme]::DwmSetWindowAttribute($Hwnd, 20, [ref]$UseDark, 4)
    [void][DwmTheme]::DwmSetWindowAttribute($Hwnd, 19, [ref]$UseDark, 4)
})

# Lock initial compact size once rendered so live filtering doesn't resize the window
$Window.Add_ContentRendered({
    $Window.SizeToContent = 'Manual'
    $SearchBox.Focus() | Out-Null
})

# Right-align numeric columns
$RulesGrid.Add_AutoGeneratingColumn({
    param($Sender, $EventArgs)
    if ($EventArgs.PropertyName -in @("Packets", "Bytes")) {
        $RightStyle = New-Object System.Windows.Style([System.Windows.Controls.TextBlock])
        $RightStyle.Setters.Add((New-Object System.Windows.Setter([System.Windows.Controls.TextBlock]::TextAlignmentProperty, [System.Windows.TextAlignment]::Right)))
        $EventArgs.Column.ElementStyle = $RightStyle
    }
})

# Bind data & live filter
$Items = New-Object System.Collections.ObjectModel.ObservableCollection[object]
foreach ($Rule in $InitialData.Rules) { $Items.Add($Rule) }
$RulesGrid.ItemsSource = $Items

$View = [System.Windows.Data.CollectionViewSource]::GetDefaultView($RulesGrid.ItemsSource)
$View.Filter = {
    param($Item)
    if ([string]::IsNullOrWhiteSpace($SearchBox.Text)) { return $true }
    $Query = $SearchBox.Text.Trim()
    foreach ($Prop in $Item.PSObject.Properties) {
        if ($null -ne $Prop.Value -and $Prop.Value.ToString().IndexOf($Query, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            return $true
        }
    }
    return $false
}

$UpdateStatus = {
    $SelectedChain = $ChainBox.SelectedItem
    if ($Items.Count -eq 0) {
        $StatusText.Text = "No rules in $SelectedChain chain  |  $RouterIP"
    } else {
        $StatusText.Text = "Showing $($View.Count) of $($Items.Count) rules ($SelectedChain)  |  $RouterIP"
    }
}
& $UpdateStatus

$SearchBox.Add_TextChanged({
    $View.Refresh()
    & $UpdateStatus
})

# Load/Refresh selected chain
$LoadSelectedChain = {
    $TargetChain = $ChainBox.SelectedItem
    $StatusText.Text = "Loading $TargetChain from $RouterIP..."
    $Window.Dispatcher.Invoke([Action]{}, [System.Windows.Threading.DispatcherPriority]::Background)
    try {
        $Fresh = Get-NatRules -Chain $TargetChain
        $Items.Clear()
        foreach ($Rule in $Fresh.Rules) { $Items.Add($Rule) }
        $Window.Title = "$DeviceLabel NAT - $($Fresh.Header)"
        & $UpdateStatus
    }
    catch {
        [System.Windows.MessageBox]::Show($_.Exception.Message, "$DeviceLabel Firewall", "OK", "Error") | Out-Null
        & $UpdateStatus
    }
}

$ChainBox.Add_SelectionChanged($LoadSelectedChain)
$RefreshBtn.Add_Click($LoadSelectedChain)

$Window.Add_KeyDown({
    param($Sender, $EventArgs)
    if ($EventArgs.Key -eq 'Escape') { $Window.Close() }
    elseif ($EventArgs.Key -eq 'F5') { & $LoadSelectedChain }
})

[void]$Window.ShowDialog()

# SIG # Begin signature block
# MII9GwYJKoZIhvcNAQcCoII9DDCCPQgCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCgq0BDOun0/c1w
# Hhu0is39N+HJB+vNgU5GBEBE+CX6h6CCId4wggXMMIIDtKADAgECAhBUmNLR1FsZ
# lUgTecgRwIeZMA0GCSqGSIb3DQEBDAUAMHcxCzAJBgNVBAYTAlVTMR4wHAYDVQQK
# ExVNaWNyb3NvZnQgQ29ycG9yYXRpb24xSDBGBgNVBAMTP01pY3Jvc29mdCBJZGVu
# dGl0eSBWZXJpZmljYXRpb24gUm9vdCBDZXJ0aWZpY2F0ZSBBdXRob3JpdHkgMjAy
# MDAeFw0yMDA0MTYxODM2MTZaFw00NTA0MTYxODQ0NDBaMHcxCzAJBgNVBAYTAlVT
# MR4wHAYDVQQKExVNaWNyb3NvZnQgQ29ycG9yYXRpb24xSDBGBgNVBAMTP01pY3Jv
# c29mdCBJZGVudGl0eSBWZXJpZmljYXRpb24gUm9vdCBDZXJ0aWZpY2F0ZSBBdXRo
# b3JpdHkgMjAyMDCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBALORKgeD
# Bmf9np3gx8C3pOZCBH8Ppttf+9Va10Wg+3cL8IDzpm1aTXlT2KCGhFdFIMeiVPvH
# or+Kx24186IVxC9O40qFlkkN/76Z2BT2vCcH7kKbK/ULkgbk/WkTZaiRcvKYhOuD
# PQ7k13ESSCHLDe32R0m3m/nJxxe2hE//uKya13NnSYXjhr03QNAlhtTetcJtYmrV
# qXi8LW9J+eVsFBT9FMfTZRY33stuvF4pjf1imxUs1gXmuYkyM6Nix9fWUmcIxC70
# ViueC4fM7Ke0pqrrBc0ZV6U6CwQnHJFnni1iLS8evtrAIMsEGcoz+4m+mOJyoHI1
# vnnhnINv5G0Xb5DzPQCGdTiO0OBJmrvb0/gwytVXiGhNctO/bX9x2P29Da6SZEi3
# W295JrXNm5UhhNHvDzI9e1eM80UHTHzgXhgONXaLbZ7LNnSrBfjgc10yVpRnlyUK
# xjU9lJfnwUSLgP3B+PR0GeUw9gb7IVc+BhyLaxWGJ0l7gpPKWeh1R+g/OPTHU3mg
# trTiXFHvvV84wRPmeAyVWi7FQFkozA8kwOy6CXcjmTimthzax7ogttc32H83rwjj
# O3HbbnMbfZlysOSGM1l0tRYAe1BtxoYT2v3EOYI9JACaYNq6lMAFUSw0rFCZE4e7
# swWAsk0wAly4JoNdtGNz764jlU9gKL431VulAgMBAAGjVDBSMA4GA1UdDwEB/wQE
# AwIBhjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBTIftJqhSobyhmYBAcnz1AQ
# T2ioojAQBgkrBgEEAYI3FQEEAwIBADANBgkqhkiG9w0BAQwFAAOCAgEAr2rd5hnn
# LZRDGU7L6VCVZKUDkQKL4jaAOxWiUsIWGbZqWl10QzD0m/9gdAmxIR6QFm3FJI9c
# Zohj9E/MffISTEAQiwGf2qnIrvKVG8+dBetJPnSgaFvlVixlHIJ+U9pW2UYXeZJF
# xBA2CFIpF8svpvJ+1Gkkih6PsHMNzBxKq7Kq7aeRYwFkIqgyuH4yKLNncy2RtNwx
# AQv3Rwqm8ddK7VZgxCwIo3tAsLx0J1KH1r6I3TeKiW5niB31yV2g/rarOoDXGpc8
# FzYiQR6sTdWD5jw4vU8w6VSp07YEwzJ2YbuwGMUrGLPAgNW3lbBeUU0i/OxYqujY
# lLSlLu2S3ucYfCFX3VVj979tzR/SpncocMfiWzpbCNJbTsgAlrPhgzavhgplXHT2
# 6ux6anSg8Evu75SjrFDyh+3XOjCDyft9V77l4/hByuVkrrOj7FjshZrM77nq81YY
# uVxzmq/FdxeDWds3GhhyVKVB0rYjdaNDmuV3fJZ5t0GNv+zcgKCf0Xd1WF81E+Al
# GmcLfc4l+gcK5GEh2NQc5QfGNpn0ltDGFf5Ozdeui53bFv0ExpK91IjmqaOqu/dk
# ODtfzAzQNb50GQOmxapMomE2gj4d8yu8l13bS3g7LfU772Aj6PXsCyM2la+YZr9T
# 03u4aUoqlmZpxJTG9F9urJh4iIAGXKKy7aIwggacMIIEhKADAgECAhMzAA5QoBzA
# 6RqoUzgTAAAADlCgMA0GCSqGSIb3DQEBDAUAMFoxCzAJBgNVBAYTAlVTMR4wHAYD
# VQQKExVNaWNyb3NvZnQgQ29ycG9yYXRpb24xKzApBgNVBAMTIk1pY3Jvc29mdCBJ
# RCBWZXJpZmllZCBDUyBFT0MgQ0EgMDMwHhcNMjYxMjIzMDA0NTU1WhcNMjYxMjI2
# MDA0NTU1WjBdMQswCQYDVQQGEwJVUzELMAkGA1UECBMCcGExETAPBgNVBAcTCEFu
# bnZpbGxlMRYwFAYDVQQKEw1EYW5ueSBXYXJlaGFtMRYwFAYDVQQDEw1EYW5ueSBX
# YXJlaGFtMIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAiTAUMp6jgfJZ
# t2Obo1DtszAzjKqmTTOAUBiJdsKbK7j9/Ke3Li4xUsdYWAvYZJqHvZvd70caa1pY
# Fnk/4t4mVFeEhLrFSkLA3y9t/tiwFHsvaChOSsIEKo/u888ELANwjYVb24NMh2n5
# NR+zqrz3z91axyZiB0MBnRhM+Q2LegC9mzVTmyhKOMbQQTkObM/0sLxqeK+668xz
# H7FCepttVPUIBVYlo1G9EXzz0LeX9u0PhJLwQsLcshjBzP+Lw8+0jhvCCJAHXLnL
# Of21IGsDIqtgxLf0Nhj++QFGRcj601PbXzUhFINxS8GaUjxPZc7Nd0wwmVu6voe5
# Q9KotGxQkz3Amg93bL4qDwDfGQFF60z8ZuxXrLaC4t9D/OkCppisVSAAFgQfpR2N
# KfHzVzHHTwN7dqhyDACcsMIB67DBFq3q4ymAXBD75yF5bhGmZWZVVXuraRUrVJxU
# uq2mDExwiedKbVQysvoDVLlo3xLr/+3qYDNJertIjGZEaqX1YGe1AgMBAAGjggHW
# MIIB0jAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDA9BgNVHSUENjA0Bgor
# BgEEAYI3YQEABggrBgEFBQcDAwYcKwYBBAGCN2GCzMacVYPZpoJ1g5y2qSaCwfeU
# ZjAdBgNVHQ4EFgQU2wDWOZDbuEbBZaIuOqdy9w88onUwHwYDVR0jBBgwFoAUa16l
# NMMFxWJKIVqOq3NgYtSsY4UwZwYDVR0fBGAwXjBcoFqgWIZWaHR0cDovL3d3dy5t
# aWNyb3NvZnQuY29tL3BraW9wcy9jcmwvTWljcm9zb2Z0JTIwSUQlMjBWZXJpZmll
# ZCUyMENTJTIwRU9DJTIwQ0ElMjAwMy5jcmwwdAYIKwYBBQUHAQEEaDBmMGQGCCsG
# AQUFBzAChlhodHRwOi8vd3d3Lm1pY3Jvc29mdC5jb20vcGtpb3BzL2NlcnRzL01p
# Y3Jvc29mdCUyMElEJTIwVmVyaWZpZWQlMjBDUyUyMEVPQyUyMENBJTIwMDMuY3J0
# MFQGA1UdIARNMEswSQYEVR0gADBBMD8GCCsGAQUFBwIBFjNodHRwOi8vd3d3Lm1p
# Y3Jvc29mdC5jb20vcGtpb3BzL0RvY3MvUmVwb3NpdG9yeS5odG0wDQYJKoZIhvcN
# AQEMBQADggIBAC1kWY+lIQpI/hIsKkaJzsOqKLeXlASV3k0M48MwgzmSh5/vGU09
# RYMtqQI+t2mmcJr9166c4MOUD8IwHIxSGh+lvsT4K+eap81ExdG+Y/z/y2N33aAO
# C3s1rI2rSydMBjwDjF92uG/bDB1gYfXgQxWKosjfH14on3shIHZ14hB7+7+1+xTS
# Jevda7AmaVDpzwSyn9oeBw0wWj+7TibguPG2Ug5Zoy15/H2x3v3lIiuIz0SpFUaR
# YLKSID1ywn7FlPUP7rUrjoJkn3SI3RvBieZRgvgYIW29dSeWCOiDhiYyef35NSrU
# J28o15bfSXYDMd1stp3z2CjbfsuoJ4YyZTqd/Se/sazINYlIncVsj81uRgrpAMn8
# joNmPAXlPC+fV57wMLanoqssN+V8JMUougxZ4O2yqfsjBBwXF1IULm4Eg4B2V8DU
# WSrKlnVdHMHZFPgbFEo/7372AqjfU37/L0uvEZThEPbe5m1d/Hnz2C1g5oLf8pUx
# cpyMd57cN4v5XcyMQDxtbujlVr2lCXm2CUFydhWJjBsnK8dHtOy9zS+oL+66UKZt
# 8mvTafxOwrQ605P1C3jmkoqUbqFWOgb/ooUAP22nDnD1us9z6F/GWrNKQk/D/D5+
# fznpMk10LnIN076UhamQdPL8eLKtOwoFL5bboMuTGCU2nxkpMvNM3hR6MIIGnDCC
# BISgAwIBAgITMwAOUKAcwOkaqFM4EwAAAA5QoDANBgkqhkiG9w0BAQwFADBaMQsw
# CQYDVQQGEwJVUzEeMBwGA1UEChMVTWljcm9zb2Z0IENvcnBvcmF0aW9uMSswKQYD
# VQQDEyJNaWNyb3NvZnQgSUQgVmVyaWZpZWQgQ1MgRU9DIENBIDAzMB4XDTI2MTIy
# MzAwNDU1NVoXDTI2MTIyNjAwNDU1NVowXTELMAkGA1UEBhMCVVMxCzAJBgNVBAgT
# AnBhMREwDwYDVQQHEwhBbm52aWxsZTEWMBQGA1UEChMNRGFubnkgV2FyZWhhbTEW
# MBQGA1UEAxMNRGFubnkgV2FyZWhhbTCCAaIwDQYJKoZIhvcNAQEBBQADggGPADCC
# AYoCggGBAIkwFDKeo4HyWbdjm6NQ7bMwM4yqpk0zgFAYiXbCmyu4/fynty4uMVLH
# WFgL2GSah72b3e9HGmtaWBZ5P+LeJlRXhIS6xUpCwN8vbf7YsBR7L2goTkrCBCqP
# 7vPPBCwDcI2FW9uDTIdp+TUfs6q898/dWscmYgdDAZ0YTPkNi3oAvZs1U5soSjjG
# 0EE5DmzP9LC8anivuuvMcx+xQnqbbVT1CAVWJaNRvRF889C3l/btD4SS8ELC3LIY
# wcz/i8PPtI4bwgiQB1y5yzn9tSBrAyKrYMS39DYY/vkBRkXI+tNT2181IRSDcUvB
# mlI8T2XOzXdMMJlbur6HuUPSqLRsUJM9wJoPd2y+Kg8A3xkBRetM/GbsV6y2guLf
# Q/zpAqaYrFUgABYEH6UdjSnx81cxx08De3aocgwAnLDCAeuwwRat6uMpgFwQ++ch
# eW4RpmVmVVV7q2kVK1ScVLqtpgxMcInnSm1UMrL6A1S5aN8S6//t6mAzSXq7SIxm
# RGql9WBntQIDAQABo4IB1jCCAdIwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMC
# B4AwPQYDVR0lBDYwNAYKKwYBBAGCN2EBAAYIKwYBBQUHAwMGHCsGAQQBgjdhgszG
# nFWD2aaCdYOctqkmgsH3lGYwHQYDVR0OBBYEFNsA1jmQ27hGwWWiLjqncvcPPKJ1
# MB8GA1UdIwQYMBaAFGtepTTDBcViSiFajqtzYGLUrGOFMGcGA1UdHwRgMF4wXKBa
# oFiGVmh0dHA6Ly93d3cubWljcm9zb2Z0LmNvbS9wa2lvcHMvY3JsL01pY3Jvc29m
# dCUyMElEJTIwVmVyaWZpZWQlMjBDUyUyMEVPQyUyMENBJTIwMDMuY3JsMHQGCCsG
# AQUFBwEBBGgwZjBkBggrBgEFBQcwAoZYaHR0cDovL3d3dy5taWNyb3NvZnQuY29t
# L3BraW9wcy9jZXJ0cy9NaWNyb3NvZnQlMjBJRCUyMFZlcmlmaWVkJTIwQ1MlMjBF
# T0MlMjBDQSUyMDAzLmNydDBUBgNVHSAETTBLMEkGBFUdIAAwQTA/BggrBgEFBQcC
# ARYzaHR0cDovL3d3dy5taWNyb3NvZnQuY29tL3BraW9wcy9Eb2NzL1JlcG9zaXRv
# cnkuaHRtMA0GCSqGSIb3DQEBDAUAA4ICAQAtZFmPpSEKSP4SLCpGic7Dqii3l5QE
# ld5NDOPDMIM5koef7xlNPUWDLakCPrdppnCa/deunODDlA/CMByMUhofpb7E+Cvn
# mqfNRMXRvmP8/8tjd92gDgt7NayNq0snTAY8A4xfdrhv2wwdYGH14EMViqLI3x9e
# KJ97ISB2deIQe/u/tfsU0iXr3WuwJmlQ6c8Esp/aHgcNMFo/u04m4LjxtlIOWaMt
# efx9sd795SIriM9EqRVGkWCykiA9csJ+xZT1D+61K46CZJ90iN0bwYnmUYL4GCFt
# vXUnlgjog4YmMnn9+TUq1CdvKNeW30l2AzHdbLad89go237LqCeGMmU6nf0nv7Gs
# yDWJSJ3FbI/NbkYK6QDJ/I6DZjwF5Twvn1ee8DC2p6KrLDflfCTFKLoMWeDtsqn7
# IwQcFxdSFC5uBIOAdlfA1FkqypZ1XRzB2RT4GxRKP+9+9gKo31N+/y9LrxGU4RD2
# 3uZtXfx589gtYOaC3/KVMXKcjHee3DeL+V3MjEA8bW7o5Va9pQl5tglBcnYViYwb
# JyvHR7Tsvc0vqC/uulCmbfJr02n8TsK0OtOT9Qt45pKKlG6hVjoG/6KFAD9tpw5w
# 9brPc+hfxlqzSkJPw/w+fn856TJNdC5yDdO+lIWpkHTy/HiyrTsKBS+W26DLkxgl
# Np8ZKTLzTN4UejCCBygwggUQoAMCAQICEzMAAAAVBT5uGY6TKdkAAAAAABUwDQYJ
# KoZIhvcNAQEMBQAwYzELMAkGA1UEBhMCVVMxHjAcBgNVBAoTFU1pY3Jvc29mdCBD
# b3Jwb3JhdGlvbjE0MDIGA1UEAxMrTWljcm9zb2Z0IElEIFZlcmlmaWVkIENvZGUg
# U2lnbmluZyBQQ0EgMjAyMTAeFw0yNjAzMjYxODExMjhaFw0zMTAzMjYxODExMjha
# MFoxCzAJBgNVBAYTAlVTMR4wHAYDVQQKExVNaWNyb3NvZnQgQ29ycG9yYXRpb24x
# KzApBgNVBAMTIk1pY3Jvc29mdCBJRCBWZXJpZmllZCBDUyBFT0MgQ0EgMDMwggIi
# MA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQDg9Ms9AqovDnMePvMOe+KybhCd
# 8+lokzYORlS3kBVXseecbyGwBcsenlm5bLtMGPjiIFLzBQF+ghlVV/U29q5GcdeE
# EBCHTTGhL2koIrLc4UrliMRcbv9mOMtR/l7/xAmv0Fx4BJHn1dHt37fvrBqXmKjK
# fGf5DpyO/+hnV7TEreMtS19iO+bjZ/9Hnpg3PCk0e7YSbRTFkx97FZwRWpC4s3Ne
# pRfRXQh/WMAj7JmsYeVZohi4TF5yW2JMrJZqwHcyzJZYtD2Hlno5ZEJkdiZcEaxH
# OobmwO06Z1J9c23ps9PGIhGaq1sKLEAz9Doc5rLkYWGteDrscKhAp2kIc/oYlH9I
# j6BkOqqgWINEkEtC8ZNG1Mak+h3o65aj0iQKmdxW7IZaHO5cuyoMi+KtYfXeIIg3
# sVIbS2EL8kUtsDGdEqNqAq/isqTi1jXqLe6iKp1ni1SPdvPW9G03CTsYF68b/yuI
# QRwbdoBCXemMNJCS0dorCRY4b2WAAy4ng7SANcEgrBgZf535+QfLU5hGzrKjIpbM
# abauWb5FKWUKkMsPcXFkXRWO4noKPm4KWlFypqOpbJ/KONVReIlxHQRegAOBzIhR
# B7gr9IDQ1sc2MgOgQ+xVGW4oq4HD0mfAiwiyLskZrkaQ7JoanYjBNcR9RS26YxAV
# bcBtLitFTzCIEg5ZdQIDAQABo4IB3DCCAdgwDgYDVR0PAQH/BAQDAgGGMBAGCSsG
# AQQBgjcVAQQDAgEAMB0GA1UdDgQWBBRrXqU0wwXFYkohWo6rc2Bi1KxjhTBUBgNV
# HSAETTBLMEkGBFUdIAAwQTA/BggrBgEFBQcCARYzaHR0cDovL3d3dy5taWNyb3Nv
# ZnQuY29tL3BraW9wcy9Eb2NzL1JlcG9zaXRvcnkuaHRtMBkGCSsGAQQBgjcUAgQM
# HgoAUwB1AGIAQwBBMBIGA1UdEwEB/wQIMAYBAf8CAQAwHwYDVR0jBBgwFoAU2UEp
# sA8PY2zvadf1zSmepEhqMOYwcAYDVR0fBGkwZzBloGOgYYZfaHR0cDovL3d3dy5t
# aWNyb3NvZnQuY29tL3BraW9wcy9jcmwvTWljcm9zb2Z0JTIwSUQlMjBWZXJpZmll
# ZCUyMENvZGUlMjBTaWduaW5nJTIwUENBJTIwMjAyMS5jcmwwfQYIKwYBBQUHAQEE
# cTBvMG0GCCsGAQUFBzAChmFodHRwOi8vd3d3Lm1pY3Jvc29mdC5jb20vcGtpb3Bz
# L2NlcnRzL01pY3Jvc29mdCUyMElEJTIwVmVyaWZpZWQlMjBDb2RlJTIwU2lnbmlu
# ZyUyMFBDQSUyMDIwMjEuY3J0MA0GCSqGSIb3DQEBDAUAA4ICAQBdbiI8zwXLX8gl
# JEh/8Q22UMCUhWBO46Z9FPhwOR3mdlqRVLkYOon/MczUwrjDhx3X99SPH5PSflkG
# oTvnO9ZWHM5YFVYpO7NYuB+mfVSGAGZwiGOASWk0i2B7vn9nElJJmoiXxugfH5Yd
# BsrUgTt0AFNXkzmqTgk+S1Hxb1u/0HCqEHVZPk2A/6eJXYbtpRM5Fcz00jisUl9B
# RZgSebODV85bBzOveqyC3f0PnHCxRJNhMb8xP/sB/VI7pf2rheSV7zqUSv8vn/fI
# MblXeaVIlpqoq8SP9BJMjE/CoVXJxnkZQRM1Fa7kN9yztvReOhxSgPgpZx/Xl/jk
# wyEFVJTBfBp3sTgfIc/pmqv2ehtakL2AEj78EmOPQohxJT3wyX+P78GA25tLpAvz
# j3RMMHd8z18ZuuVi+60MAzGpOASH1L8Nlr3fZRZnQO+pyye2DCvYmHaIfdUgYJqn
# 7noxxGVv89+RaETh1tgCDvwNpFCSG7vl5A4ako+2fx409r9TWjXC7Oif1IQ5ZJzB
# 4Rf8GvBiHYjvMmHpledp1FGRLdSRFVpC3/OKpZY6avIqZp7+8pP/WQP903DdgrvA
# T6W4xPOBxXPa4tGksN3SuqJaiFYHSNyeBufn8iseujW4IbBSbHD4BPqbF3qZ+7nG
# 9d/d/G2/Lx4kH9cCmBfmsZdSkHmukDCCB54wggWGoAMCAQICEzMAAAAHh6M0o3ul
# jhwAAAAAAAcwDQYJKoZIhvcNAQEMBQAwdzELMAkGA1UEBhMCVVMxHjAcBgNVBAoT
# FU1pY3Jvc29mdCBDb3Jwb3JhdGlvbjFIMEYGA1UEAxM/TWljcm9zb2Z0IElkZW50
# aXR5IFZlcmlmaWNhdGlvbiBSb290IENlcnRpZmljYXRlIEF1dGhvcml0eSAyMDIw
# MB4XDTIxMDQwMTIwMDUyMFoXDTM2MDQwMTIwMTUyMFowYzELMAkGA1UEBhMCVVMx
# HjAcBgNVBAoTFU1pY3Jvc29mdCBDb3Jwb3JhdGlvbjE0MDIGA1UEAxMrTWljcm9z
# b2Z0IElEIFZlcmlmaWVkIENvZGUgU2lnbmluZyBQQ0EgMjAyMTCCAiIwDQYJKoZI
# hvcNAQEBBQADggIPADCCAgoCggIBALLwwK8ZiCji3VR6TElsaQhVCbRS/3pK+MHr
# JSj3Zxd3KU3rlfL3qrZilYKJNqztA9OQacr1AwoNcHbKBLbsQAhBnIB34zxf52bD
# pIO3NJlfIaTE/xrweLoQ71lzCHkD7A4As1Bs076Iu+mA6cQzsYYH/Cbl1icwQ6C6
# 5rU4V9NQhNUwgrx9rGQ//h890Q8JdjLLw0nV+ayQ2Fbkd242o9kH82RZsH3HEyqj
# AB5a8+Ae2nPIPc8sZU6ZE7iRrRZywRmrKDp5+TcmJX9MRff241UaOBs4NmHOyke8
# oU1TYrkxh+YeHgfWo5tTgkoSMoayqoDpHOLJs+qG8Tvh8SnifW2Jj3+ii11TS8/F
# GngEaNAWrbyfNrC69oKpRQXY9bGH6jn9NEJv9weFxhTwyvx9OJLXmRGbAUXN1U9n
# f4lXezky6Uh/cgjkVd6CGUAf0K+Jw+GE/5VpIVbcNr9rNE50Sbmy/4RTCEGvOq3G
# hjITbCa4crCzTTHgYYjHs1NbOc6brH+eKpWLtr+bGecy9CrwQyx7S/BfYJ+ozst7
# +yZtG2wR461uckFu0t+gCwLdN0A6cFtSRtR8bvxVFyWwTtgMMFRuBa3vmUOTnfKL
# sLefRaQcVTgRnzeLzdpt32cdYKp+dhr2ogc+qM6K4CBI5/j4VFyC4QFeUP2YAidL
# tvpXRRo3AgMBAAGjggI1MIICMTAOBgNVHQ8BAf8EBAMCAYYwEAYJKwYBBAGCNxUB
# BAMCAQAwHQYDVR0OBBYEFNlBKbAPD2Ns72nX9c0pnqRIajDmMFQGA1UdIARNMEsw
# SQYEVR0gADBBMD8GCCsGAQUFBwIBFjNodHRwOi8vd3d3Lm1pY3Jvc29mdC5jb20v
# cGtpb3BzL0RvY3MvUmVwb3NpdG9yeS5odG0wGQYJKwYBBAGCNxQCBAweCgBTAHUA
# YgBDAEEwDwYDVR0TAQH/BAUwAwEB/zAfBgNVHSMEGDAWgBTIftJqhSobyhmYBAcn
# z1AQT2ioojCBhAYDVR0fBH0wezB5oHegdYZzaHR0cDovL3d3dy5taWNyb3NvZnQu
# Y29tL3BraW9wcy9jcmwvTWljcm9zb2Z0JTIwSWRlbnRpdHklMjBWZXJpZmljYXRp
# b24lMjBSb290JTIwQ2VydGlmaWNhdGUlMjBBdXRob3JpdHklMjAyMDIwLmNybDCB
# wwYIKwYBBQUHAQEEgbYwgbMwgYEGCCsGAQUFBzAChnVodHRwOi8vd3d3Lm1pY3Jv
# c29mdC5jb20vcGtpb3BzL2NlcnRzL01pY3Jvc29mdCUyMElkZW50aXR5JTIwVmVy
# aWZpY2F0aW9uJTIwUm9vdCUyMENlcnRpZmljYXRlJTIwQXV0aG9yaXR5JTIwMjAy
# MC5jcnQwLQYIKwYBBQUHMAGGIWh0dHA6Ly9vbmVvY3NwLm1pY3Jvc29mdC5jb20v
# b2NzcDANBgkqhkiG9w0BAQwFAAOCAgEAfyUqnv7Uq+rdZgrbVyNMul5skONbhls5
# fccPlmIbzi+OwVdPQ4H55v7VOInnmezQEeW4LqK0wja+fBznANbXLB0KrdMCbHQp
# bLvG6UA/Xv2pfpVIE1CRFfNF4XKO8XYEa3oW8oVH+KZHgIQRIwAbyFKQ9iyj4aOW
# eAzwk+f9E5StNp5T8FG7/VEURIVWArbAzPt9ThVN3w1fAZkF7+YU9kbq1bCR2YD+
# MtunSQ1Rft6XG7b4e0ejRA7mB2IoX5hNh3UEauY0byxNRG+fT2MCEhQl9g2i2fs6
# VOG19CNep7SquKaBjhWmirYyANb0RJSLWjinMLXNOAga10n8i9jqeprzSMU5ODmr
# MCJE12xS/NWShg/tuLjAsKP6SzYZ+1Ry358ZTFcx0FS/mx2vSoU8s8HRvy+rnXqy
# UJ9HBqS0DErVLjQwK8VtsBdekBmdTbQVoCgPCqr+PDPB3xajYnzevs7eidBsM71P
# INK2BoE2UfMwxCCX3mccFgx6UsQeRSdVVVNSyALQe6PT12418xon2iDGE81OGCre
# LzDcMAZnrUAx4XQLUz6ZTl65yPUiOh3k7Yww94lDf+8oG2oZmDh5O1Qe38E+M3vh
# KwmzIeoB1dVLlz4i3IpaDcR+iuGjH2TdaC1ZOmBXiCRKJLj4DT2uhJ04ji+tHD6n
# 58vhavFIrmcxghqTMIIajwIBATBxMFoxCzAJBgNVBAYTAlVTMR4wHAYDVQQKExVN
# aWNyb3NvZnQgQ29ycG9yYXRpb24xKzApBgNVBAMTIk1pY3Jvc29mdCBJRCBWZXJp
# ZmllZCBDUyBFT0MgQ0EgMDMCEzMADlCgHMDpGqhTOBMAAAAOUKAwDQYJYIZIAWUD
# BAIBBQCgXjAQBgorBgEEAYI3AgEMMQIwADAZBgkqhkiG9w0BCQMxDAYKKwYBBAGC
# NwIBBDAvBgkqhkiG9w0BCQQxIgQgWAvt8TKUlM2bHy6eKxIX9KADeAw9N+BxBJ5i
# YcDsyqswDQYJKoZIhvcNAQEBBQAEggGAayWd+KMRpbcQarBV68xz2e34GUz2P+uN
# EznC57vpYK9WRSEVU9z/ybu+ihn5sL8MQlG5hbmTYWwQA7cKvVahsJK52ntwUuTd
# lt/lPeuk2AP5nHrixiGbTGYr7uqxTG3Cxj4PsyMnvG62YHs45aokxoO/nFQImgbY
# kn85P4joPx1cfafTTl3oNXmoC8XtTJ+QqwQMFn5PO818bEbm57jgqo2JSiJ2w4QU
# JxQbXaY5exmZXzpBISGaZ5ZJ+RUOty45oVbjzgzQz70CXiQ8R5stD3zRztgNQxT6
# YIABNsRX9I98gpMsm49BGnkHviYTGpt7TqXF/dKogR4uBNJIgv8hzmQDn/qlJ6EG
# H8t6cjVFtGb5PDAFpfh2ZybkRsZ/ZdOEt23IBbjNwT4Ia/tokIK/LDwdhadKjPyk
# Sx0t0xS/qcR/XvIBWFrcR3jdyv9v8NTQ4in5mmE70qIU01mkBSUU6obeEjWIAuMK
# N8+uOWwBoJhbA7hAMt6WOGisdAwkZ24soYIYEzCCGA8GCisGAQQBgjcDAwExghf/
# MIIX+wYJKoZIhvcNAQcCoIIX7DCCF+gCAQMxDzANBglghkgBZQMEAgEFADCCAWEG
# CyqGSIb3DQEJEAEEoIIBUASCAUwwggFIAgEBBgorBgEEAYRZCgMBMDEwDQYJYIZI
# AWUDBAIBBQAEIIFzsA1wwxan8M6BonpW05GNvyM61KtSKxJvPxzn8nvBAgZrJPFe
# 2wsYEjIwMjYxMjIzMTQxNjM1LjU3WjAEgAIB9KCB4aSB3jCB2zELMAkGA1UEBhMC
# VVMxEzARBgNVBAgTCldhc2hpbmd0b24xEDAOBgNVBAcTB1JlZG1vbmQxHjAcBgNV
# BAoTFU1pY3Jvc29mdCBDb3Jwb3JhdGlvbjElMCMGA1UECxMcTWljcm9zb2Z0IEFt
# ZXJpY2EgT3BlcmF0aW9uczEnMCUGA1UECxMeblNoaWVsZCBUU1MgRVNOOjc4MDAt
# MDVFMC1EOTQ3MTUwMwYDVQQDEyxNaWNyb3NvZnQgUHVibGljIFJTQSBUaW1lIFN0
# YW1waW5nIEF1dGhvcml0eaCCDyEwggeCMIIFaqADAgECAhMzAAAABeXPD/9mLsmH
# AAAAAAAFMA0GCSqGSIb3DQEBDAUAMHcxCzAJBgNVBAYTAlVTMR4wHAYDVQQKExVN
# aWNyb3NvZnQgQ29ycG9yYXRpb24xSDBGBgNVBAMTP01pY3Jvc29mdCBJZGVudGl0
# eSBWZXJpZmljYXRpb24gUm9vdCBDZXJ0aWZpY2F0ZSBBdXRob3JpdHkgMjAyMDAe
# Fw0yMDExMTkyMDMyMzFaFw0zNTExMTkyMDQyMzFaMGExCzAJBgNVBAYTAlVTMR4w
# HAYDVQQKExVNaWNyb3NvZnQgQ29ycG9yYXRpb24xMjAwBgNVBAMTKU1pY3Jvc29m
# dCBQdWJsaWMgUlNBIFRpbWVzdGFtcGluZyBDQSAyMDIwMIICIjANBgkqhkiG9w0B
# AQEFAAOCAg8AMIICCgKCAgEAnnznUmP94MWfBX1jtQYioxwe1+eXM9ETBb1lRkd3
# kcFdcG9/sqtDlwxKoVIcaqDb+omFio5DHC4RBcbyQHjXCwMk/l3TOYtgoBjxnG/e
# ViS4sOx8y4gSq8Zg49REAf5huXhIkQRKe3Qxs8Sgp02KHAznEa/Ssah8nWo5hJM1
# xznkRsFPu6rfDHeZeG1Wa1wISvlkpOQooTULFm809Z0ZYlQ8Lp7i5F9YciFlyAKw
# n6yjN/kR4fkquUWfGmMopNq/B8U/pdoZkZZQbxNlqJOiBGgCWpx69uKqKhTPVi3g
# VErnc/qi+dR8A2MiAz0kN0nh7SqINGbmw5OIRC0EsZ31WF3Uxp3GgZwetEKxLms7
# 3KG/Z+MkeuaVDQQheangOEMGJ4pQZH55ngI0Tdy1bi69INBV5Kn2HVJo9XxRYR/J
# PGAaM6xGl57Ei95HUw9NV/uC3yFjrhc087qLJQawSC3xzY/EXzsT4I7sDbxOmM2r
# l4uKK6eEpurRduOQ2hTkmG1hSuWYBunFGNv21Kt4N20AKmbeuSnGnsBCd2cjRKG7
# 9+TX+sTehawOoxfeOO/jR7wo3liwkGdzPJYHgnJ54UxbckF914AqHOiEV7xTnD1a
# 69w/UTxwjEugpIPMIIE67SFZ2PMo27xjlLAHWW3l1CEAFjLNHd3EQ79PUr8FUXet
# Xr0CAwEAAaOCAhswggIXMA4GA1UdDwEB/wQEAwIBhjAQBgkrBgEEAYI3FQEEAwIB
# ADAdBgNVHQ4EFgQUa2koOjUvSGNAz3vYr0npPtk92yEwVAYDVR0gBE0wSzBJBgRV
# HSAAMEEwPwYIKwYBBQUHAgEWM2h0dHA6Ly93d3cubWljcm9zb2Z0LmNvbS9wa2lv
# cHMvRG9jcy9SZXBvc2l0b3J5Lmh0bTATBgNVHSUEDDAKBggrBgEFBQcDCDAZBgkr
# BgEEAYI3FAIEDB4KAFMAdQBiAEMAQTAPBgNVHRMBAf8EBTADAQH/MB8GA1UdIwQY
# MBaAFMh+0mqFKhvKGZgEByfPUBBPaKiiMIGEBgNVHR8EfTB7MHmgd6B1hnNodHRw
# Oi8vd3d3Lm1pY3Jvc29mdC5jb20vcGtpb3BzL2NybC9NaWNyb3NvZnQlMjBJZGVu
# dGl0eSUyMFZlcmlmaWNhdGlvbiUyMFJvb3QlMjBDZXJ0aWZpY2F0ZSUyMEF1dGhv
# cml0eSUyMDIwMjAuY3JsMIGUBggrBgEFBQcBAQSBhzCBhDCBgQYIKwYBBQUHMAKG
# dWh0dHA6Ly93d3cubWljcm9zb2Z0LmNvbS9wa2lvcHMvY2VydHMvTWljcm9zb2Z0
# JTIwSWRlbnRpdHklMjBWZXJpZmljYXRpb24lMjBSb290JTIwQ2VydGlmaWNhdGUl
# MjBBdXRob3JpdHklMjAyMDIwLmNydDANBgkqhkiG9w0BAQwFAAOCAgEAX4h2x35t
# tVoVdedMeGj6TuHYRJklFaW4sTQ5r+k77iB79cSLNe+GzRjv4pVjJviceW6AF6yc
# WoEYR0LYhaa0ozJLU5Yi+LCmcrdovkl53DNt4EXs87KDogYb9eGEndSpZ5ZM74LN
# vVzY0/nPISHz0Xva71QjD4h+8z2XMOZzY7YQ0Psw+etyNZ1CesufU211rLslLKsO
# 8F2aBs2cIo1k+aHOhrw9xw6JCWONNboZ497mwYW5EfN0W3zL5s3ad4Xtm7yFM7Uj
# rhc0aqy3xL7D5FR2J7x9cLWMq7eb0oYioXhqV2tgFqbKHeDick+P8tHYIFovIP7Y
# G4ZkJWag1H91KlELGWi3SLv10o4KGag42pswjybTi4toQcC/irAodDW8HNtX+cbz
# 0sMptFJK+KObAnDFHEsukxD+7jFfEV9Hh/+CSxKRsmnuiovCWIOb+H7DRon9Tlxy
# diFhvu88o0w35JkNbJxTk4MhF/KgaXn0GxdH8elEa2Imq45gaa8D+mTm8LWVydt4
# ytxYP/bqjN49D9NZ81coE6aQWm88TwIf4R4YZbOpMKN0CyejaPNN41LGXHeCUMYm
# Bx3PkP8ADHD1J2Cr/6tjuOOCztfp+o9Nc+ZoIAkpUcA/X2gSMkgHAPUvIdtoSAHE
# UKiBhI6JQivRepyvWcl+JYbYbBh7pmgAXVswggeXMIIFf6ADAgECAhMzAAAAXi4R
# bhx2nO8FAAAAAABeMA0GCSqGSIb3DQEBDAUAMGExCzAJBgNVBAYTAlVTMR4wHAYD
# VQQKExVNaWNyb3NvZnQgQ29ycG9yYXRpb24xMjAwBgNVBAMTKU1pY3Jvc29mdCBQ
# dWJsaWMgUlNBIFRpbWVzdGFtcGluZyBDQSAyMDIwMB4XDTI2MDkxNzE4NTcyM1oX
# DTI3MDkxNDE4NTcyM1owgdsxCzAJBgNVBAYTAlVTMRMwEQYDVQQIEwpXYXNoaW5n
# dG9uMRAwDgYDVQQHEwdSZWRtb25kMR4wHAYDVQQKExVNaWNyb3NvZnQgQ29ycG9y
# YXRpb24xJTAjBgNVBAsTHE1pY3Jvc29mdCBBbWVyaWNhIE9wZXJhdGlvbnMxJzAl
# BgNVBAsTHm5TaGllbGQgVFNTIEVTTjo3ODAwLTA1RTAtRDk0NzE1MDMGA1UEAxMs
# TWljcm9zb2Z0IFB1YmxpYyBSU0EgVGltZSBTdGFtcGluZyBBdXRob3JpdHkwggIi
# MA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQDWC85/kYk63q2CIIiaxqXSqxM2
# llnF09nQGBuhN9WkZfhyJF4/WWs6oa/dHpeIqAerFySnamqc1Enr96Z8g1feJ3GK
# 56605hExroZ7LB/5eEh+4Nss4G9aK9UDAmCper17GOmjg+eNoXRKsBoq74QJ/mQv
# +LSHmk5YhAgcIjdclV/zflkKGSYu+4C8hDg5qUAdoVisoXw82aqZzgt+voxjS3UF
# woK1OS5UiUo/pUyMnx3a+5VmchPcVpMslCLNwAELU4BvdlHww9AAINh+BQ65X7lX
# v3oMw7vJKkvg5Wgx1VwfuYY/ktT5xjhvQ5cFSVZFFAPDoXUO4uMUiSvCA62dSrAu
# ZV49+Z31fJWvck0CvHZhQ5WGDnXBnQomaXV+yex8WSGWqj+HHY0J/O87/afsh+W6
# J4xVOaUCIifWYUtnRGB2DD1iScrvM915Yi/w3QYGYrx3jKfTleinMycB9K3vFdV6
# OTZq1xd0a1UGLQigkc2v9onrkbdD2JJaGjGp8zBumtHfWocYQ7YhNdWkIV65Zf3W
# mZh4QYnknDPe3mE+HvpNCt6wFfeh31OrFbRl4qeS7yd3O/jwQzJCWH0Jf8v6WjOZ
# 4VvcEhCAE/IGHRj0ais6JWHWpvRr7LfF5h15EG5erlGzAscAN1NgnjfbyIeSr2pf
# u3QWbEOOi7OI4aZAZQIDAQABo4IByzCCAccwHQYDVR0OBBYEFJCfjv3tXJBWSFsq
# +/rasBXrKUbuMB8GA1UdIwQYMBaAFGtpKDo1L0hjQM972K9J6T7ZPdshMGwGA1Ud
# HwRlMGMwYaBfoF2GW2h0dHA6Ly93d3cubWljcm9zb2Z0LmNvbS9wa2lvcHMvY3Js
# L01pY3Jvc29mdCUyMFB1YmxpYyUyMFJTQSUyMFRpbWVzdGFtcGluZyUyMENBJTIw
# MjAyMC5jcmwweQYIKwYBBQUHAQEEbTBrMGkGCCsGAQUFBzAChl1odHRwOi8vd3d3
# Lm1pY3Jvc29mdC5jb20vcGtpb3BzL2NlcnRzL01pY3Jvc29mdCUyMFB1YmxpYyUy
# MFJTQSUyMFRpbWVzdGFtcGluZyUyMENBJTIwMjAyMC5jcnQwDAYDVR0TAQH/BAIw
# ADAWBgNVHSUBAf8EDDAKBggrBgEFBQcDCDAOBgNVHQ8BAf8EBAMCB4AwZgYDVR0g
# BF8wXTBRBgwrBgEEAYI3TIN9AQEwQTA/BggrBgEFBQcCARYzaHR0cDovL3d3dy5t
# aWNyb3NvZnQuY29tL3BraW9wcy9Eb2NzL1JlcG9zaXRvcnkuaHRtMAgGBmeBDAEE
# AjANBgkqhkiG9w0BAQwFAAOCAgEARbv2U+HL4+JTNop2W4hv5mcsJZD6HQCgJN6H
# 6f7gXvwM+oJggCuUt63qTY7R7fnCaRhk9VgyCZKwtB4c3IE1EcQVoh7sC63QK8D5
# SKkIBxjVdCrumNVI7KrlwTLk+X01Wr6cKoQzoA3TQ6cYm77DeCLmOgEtgYbSUKOc
# ttzorOkVM83clGxHQ6pfEPLhvio5Dx1/ZgYHXLMx9hgo7zuRjjRPkqVRQ1Av0Iko
# 9C2j3dZhDwQWEj6Goersb3L03AX/sGOLNm7tuFsmhfgL3Jt8D+wiN8JIGG6VZiDT
# OwR9HO6DkzJZv+VmVzX5XoW4Dw+J9YOpTXkyLXxRFX+4+2lv5HqMxu86AbzvUdxF
# mOmyWfnZqZMt/9TnbpxELGnkx7KODDTUNDg1gTXih3fDxFhHooTeFsbnzk5bvSeZ
# blEPBztRZlXQpS9O/ummA1mfkTk7LIM7+EDXoNyd8a9UnUezqLt5egghS+AB+ok5
# IzdRcEfauuyRX5qud4mohFiewaN1wqaEzPlmkDzI4sSQOF8dfhurtOhHqUzYumSY
# 4tzlvSgdqEGXVqKmk3r2UaejqMg29sT4ULSkfSA67bbAx+ltBNJVu59bIobL0QCM
# N88r+n8PA+xsZpD9FVrZEgss1wW2kdEWFxxIFIJ1WMF1MAGvmHLnV8cCfteiZa55
# wu70gwMxggdGMIIHQgIBATB4MGExCzAJBgNVBAYTAlVTMR4wHAYDVQQKExVNaWNy
# b3NvZnQgQ29ycG9yYXRpb24xMjAwBgNVBAMTKU1pY3Jvc29mdCBQdWJsaWMgUlNB
# IFRpbWVzdGFtcGluZyBDQSAyMDIwAhMzAAAAXi4Rbhx2nO8FAAAAAABeMA0GCWCG
# SAFlAwQCAQUAoIIEnzARBgsqhkiG9w0BCRACDzECBQAwGgYJKoZIhvcNAQkDMQ0G
# CyqGSIb3DQEJEAEEMBwGCSqGSIb3DQEJBTEPFw0yNjEyMjMxNDE2MzVaMC8GCSqG
# SIb3DQEJBDEiBCBbseXFWrOQFIDwxReCUTgbLUxNnFTxEKJ/P8rQHfOboDCBuQYL
# KoZIhvcNAQkQAi8xgakwgaYwgaMwgaAEINn1Zsw7h0YMrZl0eW1S+zMIdAhqqqLP
# t5A25l5QV+6jMHwwZaRjMGExCzAJBgNVBAYTAlVTMR4wHAYDVQQKExVNaWNyb3Nv
# ZnQgQ29ycG9yYXRpb24xMjAwBgNVBAMTKU1pY3Jvc29mdCBQdWJsaWMgUlNBIFRp
# bWVzdGFtcGluZyBDQSAyMDIwAhMzAAAAXi4Rbhx2nO8FAAAAAABeMIIDYQYLKoZI
# hvcNAQkQAhIxggNQMIIDTKGCA0gwggNEMIICLAIBATCCAQmhgeGkgd4wgdsxCzAJ
# BgNVBAYTAlVTMRMwEQYDVQQIEwpXYXNoaW5ndG9uMRAwDgYDVQQHEwdSZWRtb25k
# MR4wHAYDVQQKExVNaWNyb3NvZnQgQ29ycG9yYXRpb24xJTAjBgNVBAsTHE1pY3Jv
# c29mdCBBbWVyaWNhIE9wZXJhdGlvbnMxJzAlBgNVBAsTHm5TaGllbGQgVFNTIEVT
# Tjo3ODAwLTA1RTAtRDk0NzE1MDMGA1UEAxMsTWljcm9zb2Z0IFB1YmxpYyBSU0Eg
# VGltZSBTdGFtcGluZyBBdXRob3JpdHmiIwoBATAHBgUrDgMCGgMVAN6uHdmwPHxw
# 2I12Pwvmrjbx/+gFoGcwZaRjMGExCzAJBgNVBAYTAlVTMR4wHAYDVQQKExVNaWNy
# b3NvZnQgQ29ycG9yYXRpb24xMjAwBgNVBAMTKU1pY3Jvc29mdCBQdWJsaWMgUlNB
# IFRpbWVzdGFtcGluZyBDQSAyMDIwMA0GCSqGSIb3DQEBCwUAAgUA7tYHTjAiGA8y
# MDI2MTIyMzA4Mzk0MloYDzIwMjYxMjI0MDgzOTQyWjB3MD0GCisGAQQBhFkKBAEx
# LzAtMAoCBQDu1gdOAgEAMAoCAQACAhTnAgH/MAcCAQACAhI7MAoCBQDu11jOAgEA
# MDYGCisGAQQBhFkKBAIxKDAmMAwGCisGAQQBhFkKAwKgCjAIAgEAAgMHoSChCjAI
# AgEAAgMBhqAwDQYJKoZIhvcNAQELBQADggEBABZ6mLak9HUP4tVYiPZ8sn5eKZBS
# ZQpTDNpZgbjg8DLPQuFo/EMDwzIyUN38UvjkG7eB1QbcDwiCFlS0ViEM6GKh/wp9
# lmx9JpysgeClopn5xJdWTsEt+gSKBeKvH7eH+i3qdnrXpUHZyU+p4ZUwIo48SjqR
# yJeyyRsWWttWHD0MqLDVqdJDPJWWE7T/dbvQbQW6TbPr3IZPN0I+CxMrImqPmT0g
# Ic5RZ3yCeYek/8xZTLTGTzQrPT1hYVgGscKCNHL/F7zh5Bv+RKzrZgWxG3+ZOoqL
# vIRD2vK+XXhoF4+AFlaEGD06pDvLgMAeKl0ZACKNnZ3glzO94m1vxNZtDuAwDQYJ
# KoZIhvcNAQEBBQAEggIAPJMhbYRI4LOEZxzFDCTCzzQqKrFaJIg5YSE5h9AnOzpz
# qOsTmT/qvwHTIY2OwjnL3UG5le8pIdU3XdFvwYfK24Flc8GqtvILlssWNzvbgX1t
# TtLfnAuv3iIN8410PSaQVYk97Jp9LWjgroOk5ZJ84qPnyim5nXESMj7s0AAjn6Xh
# /t7iVkAUG+ixC9F97ozFT2f0dvPKCgmYore1gRvDSa1JYn+cDslCpnIB1XgcGa2x
# 6chiYQxp4RUIk/LK6mjsmC8ue4qhHyId5Poe4rGlfUAcHzPU/YLFI9508rHx8QMn
# JSaWJcDo+c9eRMljxTkybtZ5WBiA0bFvCRV3T51aUJdBe1+4gIX2A1nknomosLv/
# ah5KgeFXC3JRcDURD+zIz92ZcZQPFRm6dfYM1CA8zP5X/Dgn6LJ6QDT4JMVmbppx
# B0TGJ+fKFBkvopoWWG32PWqezuOh3Pe45SfjVJh/wEI64yRAjffnq8HDJoeHQSyo
# gqJhzPL2Ak+Oftu0tf2cf/ljKwCOJ4lml3o01VlMQccCvN71Wpmv+4oyUj7TFxsN
# SZxlUfB1sgQOiE1ZR5yLDrZKYnaFZalTYsBdqWHrkXz863+UfA1vq5lUGakdpoO/
# Vi+xlQCb6E8jZPCYqNs2ol+Zy5+LZnd4kD1sxcye979LNnQU1JCUUyCjdzeqk6Y=
# SIG # End signature block
