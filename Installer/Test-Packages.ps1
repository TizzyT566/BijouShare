#requires -Version 7.6
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][string]$PublishDirectory,
    [Parameter(Mandatory)][ValidateSet('win10','win11')][string]$WindowsEdition
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (-not $IsWindows -or -not [Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell on Windows.' }
$PackageDirectory = (Resolve-Path -LiteralPath $PackageDirectory).Path
$PublishDirectory = (Resolve-Path -LiteralPath $PublishDirectory).Path

function Confirm-Check([bool]$Condition, [string]$Description) {
    if (-not $Condition) { throw "Failed: $Description" }
}

function Invoke-MsiMember($Object, [string]$Name, [object[]]$Values, [string]$Kind = 'InvokeMethod') {
    # IDispatch expects native VARIANTs, and PowerShell providers can wrap their string results.
    if ($null -ne $Values) {
        for ($i = 0; $i -lt $Values.Length; $i++) { $Values[$i] = $Values[$i].PSObject.BaseObject }
    }
    $Object.GetType().InvokeMember($Name, $Kind, $null, $Object, $Values)
}

function Read-MsiTable($Database, [string]$Table, [string[]]$Columns) {
    $fields = ($Columns | ForEach-Object { '`' + $_ + '`' }) -join ','
    $view = Invoke-MsiMember $Database OpenView @('SELECT ' + $fields + ' FROM `' + $Table + '`')
    try {
        $null = Invoke-MsiMember $view Execute $null
        while ($record = Invoke-MsiMember $view Fetch $null) {
            try {
                $values = [ordered]@{}
                for ($i = 0; $i -lt $Columns.Length; $i++) {
                    $values[$Columns[$i]] = Invoke-MsiMember $record StringData @($i + 1) GetProperty
                }
                [pscustomobject]$values
            } finally { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($record) }
        }
    } finally {
        $null = Invoke-MsiMember $view Close $null
        $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
    }
}

function Expand-MsiCabinet($Database, [string]$Cabinet, [string]$Destination) {
    Confirm-Check ($Cabinet -match '^#[a-zA-Z0-9_.-]+$') "MSI contains its cabinet ($Cabinet)"
    $name = $Cabinet.Substring(1)
    $path = Join-Path $Destination 'payload.cab'
    $view = Invoke-MsiMember $Database OpenView @("SELECT ``Data`` FROM ``_Streams`` WHERE ``Name``='$name'")
    try {
        $null = Invoke-MsiMember $view Execute $null
        $record = Invoke-MsiMember $view Fetch $null
        if ($null -eq $record) { throw "No embedded cabinet $name" }
        try {
            $output = [IO.File]::Create($path)
            try {
                while ($chunk = Invoke-MsiMember $record ReadStream @(1, 524288, 1)) {
                    # msiReadStreamBytes returns one byte per character, including embedded nulls.
                    $bytes = [Text.Encoding]::Latin1.GetBytes($chunk)
                    $output.Write($bytes, 0, $bytes.Length)
                }
            } finally { $output.Dispose() }
        } finally { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($record) }
    } finally {
        $null = Invoke-MsiMember $view Close $null
        $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
    }
    & "$env:SystemRoot\System32\expand.exe" '-F:*' $path $Destination | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not extract $name from the MSI" }
}

function Get-InstallDirectoryPath([hashtable]$Rows, [string]$Id) {
    $parts = [Collections.Generic.List[string]]::new()
    while ($Id -ne 'ProgramFiles64Folder') {
        if (-not $Rows.ContainsKey($Id) -or $parts.Count -gt 100) { throw "Unexpected installation directory $Id" }
        $row = $Rows[$Id]
        $name = ($row.DefaultDir.Split(':')[0].Split('|'))[-1]
        if ($name -ne '.') { $parts.Insert(0, $name) }
        $Id = $row.Directory_Parent
    }
    $parts -join '\'
}

function Test-InitialServerSetup($Assembly) {
    Add-Type -AssemblyName System.Windows.Forms
    $launcher = $Assembly.GetType('BijouShare.Installer.ServerInitialSetup', $true)
    $needed = $launcher.GetMethod('Needed', [Reflection.BindingFlags]'NonPublic, Static')
    $empty = [Func[bool]]{ return $false }
    $configured = [Func[bool]]{ return $true }
    Confirm-Check ($needed.Invoke($null, @($null, $false, $empty)) -and
        !$needed.Invoke($null, @($null, $false, $configured)) -and !$needed.Invoke($null, @($null, $true, $empty)) -and
        !$needed.Invoke($null, @('/repair', $false, $empty)) -and !$needed.Invoke($null, @('/uninstall', $false, $empty))) 'Only interactive first installs prompt for console setup'
    $type = $Assembly.GetType('BijouShare.Installer.ServerInitialSetup+InitialDialog', $true)
    $flags = [Reflection.BindingFlags]'NonPublic, Instance'
    $form = [Activator]::CreateInstance($type, $flags, $null, @(), $null)
    try {
        $fields = @{}
        foreach ($name in 'server','host','admin','password','confirmation') {
            $fields[$name] = $type.GetField($name,$flags).GetValue($form)
            Confirm-Check (!$fields[$name].TextLength) "No preset value for $name"
        }
        Confirm-Check ($fields.password.UseSystemPasswordChar -and $fields.confirmation.UseSystemPasswordChar) 'Masked console credentials'
        $fields.server.Text = 'LabServer'
        $fields.admin.Text = 'LabAdmin'
        $fields.password.Text = $fields.confirmation.Text = 'Synthetic-only-42!'
        $submit = $type.GetMethod('Submit', $flags)
        foreach ($bad in '', 'https://test.lan', 'test.lan:7443') {
            $fields.host.Text = $bad
            $null = $submit.Invoke($form, $null)
            Confirm-Check ($form.DialogResult -ne 'OK') 'Setup rejects incomplete or malformed addresses'
        }
        $fields.host.Text = 'files.example.org'
        $fields.confirmation.Text = 'WrongPassword'
        $null = $submit.Invoke($form, $null)
        Confirm-Check ($form.DialogResult -ne 'OK') 'Mismatched passwords rejected'
        $fields.confirmation.Text = $fields.password.Text
        $null = $submit.Invoke($form, $null)
        Confirm-Check ($form.DialogResult -eq 'OK') 'Server setup accepts valid console settings'
    } finally { $form.Dispose() }
}

function Test-ServerAccountDialog($Assembly) {
    # Exercise the actual controls without displaying a window, attempting a
    # Windows logon, or changing any service or account policy.
    Add-Type -AssemblyName System.Windows.Forms
    $type = $Assembly.GetType('BijouShare.Installer.ServerInstallAccount+AccountDialog', $true)
    $flags = [Reflection.BindingFlags]'NonPublic, Instance'
    $sid = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-1-2-3-500')
    $local = 'NT AUTHORITY\LocalService'
    foreach ($previous in $null, $local, 'PC\OldAdmin', 'DOMAIN\Service') {
        foreach ($choice in 'Keep','Local') {
            if (($previous -eq $local -and $choice -eq 'Local') -or (!$previous -and $choice -eq 'Keep')) { continue }
            $form = [Activator]::CreateInstance($type, $flags, $null, @($previous,$false,'Admin',$sid,$null), $null)
            try {
                $keep = $type.GetField('keep', $flags).GetValue($form)
                $service = $type.GetField('localService', $flags).GetValue($form)
                $change = $type.GetField('administrator', $flags).GetValue($form)
                $user = $type.GetField('username', $flags).GetValue($form)
                $password = $type.GetField('password', $flags).GetValue($form)
                if ($previous) {
                    Confirm-Check (!$keep.Checked -and !$change.Checked -and (!$service -or !$service.Checked) -and
                        !$form.AcceptButton.Enabled) 'Upgrade requires a deliberate choice'
                    Confirm-Check ($form.Controls[0].Controls.Text -contains $previous) 'The current Windows identity is displayed'
                } else {
                    Confirm-Check (!$keep -and $service.Checked -and $form.AcceptButton.Enabled) 'Fresh setup defaults to Local Service'
                }
                $change.Checked = $true
                Confirm-Check ($password.Enabled -and $user.Enabled -and $password.UseSystemPasswordChar -and
                    !$form.AcceptButton.Enabled) 'New credentials require a username and masked password'
                $null = $password.Handle
                $password.Text = 'synthetic test input'
                Confirm-Check ($form.AcceptButton.Enabled) 'Complete credentials enable the next step'
                $user.Text = 'OtherAdmin'
                Confirm-Check (!$password.TextLength -and !$form.AcceptButton.Enabled) 'Changing usernames clears the password'
                $password.Text = 'synthetic test input'
                if ($choice -eq 'Keep') { $keep.Checked = $true } else { $service.Checked = $true }
                Confirm-Check (!$password.TextLength -and !$password.Enabled -and !$user.Enabled -and
                    $form.AcceptButton.Enabled) 'Leaving new credentials clears the entry and disables credential fields'
                $null = $type.GetMethod('Submit', $flags).Invoke($form, $null)
                $selected = $type.GetProperty('Selection', $flags).GetValue($form)
                Confirm-Check ($form.DialogResult -eq 'OK' -and (($choice -eq 'Keep') -eq ($null -eq $selected))) 'Reusing credentials is distinct from changing to Local Service'
                if ($selected) {
                    Confirm-Check ($selected.GetType().GetProperty('AccountName', $flags).GetValue($selected) -eq $local) 'Explicit Local Service account'
                    $selected.Dispose()
                }
            } finally { $form.Dispose() }
        }
    }
}

function Test-ServerServiceActions($Installer, [string]$Package, [hashtable]$Conditions) {
    # Let Windows Installer evaluate the actual compiled conditions without running
    # any actions. Ignore this PC's installed products and use synthetic properties.
    $level = Invoke-MsiMember $Installer UILevel $null GetProperty
    $session = $null
    try {
        $null = Invoke-MsiMember $Installer UILevel @(2) SetProperty
        $session = Invoke-MsiMember $Installer OpenPackage @($Package, 1)
        foreach ($mode in 'New','Upgrade','ChangeLogon','Repair','RepairMissing','RetireOldVersion','Uninstall') {
            $existing = $mode -notin 'New','RepairMissing'
            $remove = $mode -in 'Uninstall','RetireOldVersion'
            $values = @{
                EXISTING_SERVICE = $(if ($existing) { '"C:\Program Files\BijouShare\Server\BijouShare.Server.exe"' } else { '' })
                WIX_UPGRADE_DETECTED = $(if ($mode -in 'Upgrade','ChangeLogon') { '1' } else { '' })
                BIJOUCHANGELOGON = $(if ($mode -eq 'ChangeLogon') { '1' } else { '' })
                Installed = $(if ($mode -in 'New','Upgrade','ChangeLogon') { '' } else { '1' })
                REINSTALL = $(if ($mode -like 'Repair*') { 'ALL' } else { '' })
                REMOVE = $(if ($remove) { 'ALL' } else { '' })
                UPGRADINGPRODUCTCODE = $(if ($mode -eq 'RetireOldVersion') { '1' } else { '' })
            }
            foreach ($item in $values.GetEnumerator()) {
                $null = Invoke-MsiMember $session Property @($item.Key, $item.Value) SetProperty
            }
            $expected = @{
                InstallServices = !$existing
                DeleteServices = $mode -eq 'Uninstall'
                StopServices = $mode -ne 'RetireOldVersion'
                StartServices = $mode -ne 'ChangeLogon'
            }
            foreach ($action in $expected.Keys) {
                $result = Invoke-MsiMember $session EvaluateCondition @($Conditions[$action])
                Confirm-Check ($result -eq [int]$expected[$action]) "Server $mode condition for $action"
            }
        }
    } finally {
        if ($null -ne $session) { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($session) }
        $null = Invoke-MsiMember $Installer UILevel @($level) SetProperty
    }
}

function Test-WindowsGuard($Installer, [string]$Package, [string]$Condition) {
    # Ask Windows Installer itself to evaluate the compiled guard. OpenPackage
    # ignores the local installation state and never executes an install action.
    $level = Invoke-MsiMember $Installer UILevel $null GetProperty
    $session = $null
    try {
        $null = Invoke-MsiMember $Installer UILevel @(2) SetProperty
        $session = Invoke-MsiMember $Installer OpenPackage @($Package, 1)
        foreach ($mode in 'New','Upgrade','Repair','Remove','Retire') {
            $remove = $mode -in 'Remove','Retire'
            $values = @{
                Installed = $(if ($mode -in 'New','Upgrade') { '' } else { '1' })
                WIX_UPGRADE_DETECTED = $(if ($mode -eq 'Upgrade') { '1' } else { '' })
                REMOVE = $(if ($mode -eq 'Remove') { 'ALL' } else { '' })
                REINSTALL = $(if ($mode -eq 'Repair') { 'ALL' } else { '' })
                UPGRADINGPRODUCTCODE = $(if ($mode -eq 'Retire') { '1' } else { '' })
            }
            foreach ($item in $values.GetEnumerator()) {
                $null = Invoke-MsiMember $session Property @($item.Key, $item.Value) SetProperty
            }
            foreach ($arch in 'AMD64','ARM64','x86','') {
                $null = Invoke-MsiMember $session Property @('BIJOU_WINDOWS_ARCH', $arch) SetProperty
                foreach ($build in '','10240','17762','17763','19045','20348','22000','22631','26100','26200') {
                    $null = Invoke-MsiMember $session Property @('BIJOU_WINDOWS_BUILD', $build) SetProperty
                    $editionMatches = if ($WindowsEdition -eq 'win10') { $build -in '17763','19045','20348' }
                                      else { $build -in '26100','26200' }
                    $expected = $remove -or ($arch -eq 'AMD64' -and $editionMatches)
                    $result = Invoke-MsiMember $session EvaluateCondition @($Condition)
                    Confirm-Check ($result -eq [int]$expected) "$WindowsEdition MSI $mode build $build architecture $arch"
                }
            }
        }
    } finally {
        if ($null -ne $session) { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($session) }
        $null = Invoke-MsiMember $Installer UILevel @($level) SetProperty
    }
}

function Test-Msi($Database, [string]$Role, [string]$Version, [string]$Scratch) {
    $properties = @{}
    foreach ($row in Read-MsiTable $Database Property @('Property','Value')) { $properties[$row.Property] = $row.Value }
    $summary = Invoke-MsiMember $Database SummaryInformation @(0) GetProperty
    try { $template = Invoke-MsiMember $summary Property @(7) GetProperty }
    finally { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($summary) }
    Confirm-Check ($template -like 'x64;*' -and $properties.ALLUSERS -eq '1') "$Role x64 per-machine installation"
    Confirm-Check ($properties.ProductVersion -eq $Version) "$Role version matches both published programs"
    $upgrade = @(Read-MsiTable $Database Upgrade @('UpgradeCode','Attributes','VersionMin','VersionMax'))
    Confirm-Check ($upgrade.Where({ $_.UpgradeCode -eq $properties.UpgradeCode -and $_.VersionMax -eq $Version }).Count -ge 1) "$Role upgrade detection"
    Confirm-Check ($upgrade.Where({ $_.UpgradeCode -eq $properties.UpgradeCode -and $_.VersionMin -eq $Version -and ([int]$_.Attributes -band 2) }).Count -ge 1) "$Role newer-version detection"

    $name = "BijouShare.$Role"
    $services = @(Read-MsiTable $Database ServiceInstall @('Name','ServiceType','StartType','StartName','Password','Component_'))
    Confirm-Check ($services.Count -eq 1 -and $services[0].Name -eq $name -and [int]$services[0].StartType -eq 2 -and [int]$services[0].ServiceType -eq 16) "$Role automatic own-process service"
    $service = $services[0]
    if ($Role -eq 'Client') {
        Confirm-Check ($service.StartName -in @('','LocalSystem','NT AUTHORITY\SYSTEM')) 'Client runs under LocalSystem'
        Confirm-Check ([string]::IsNullOrEmpty($service.Password)) 'Client has no service password binding'
    } else {
        Confirm-Check ($service.StartName -ceq '[BIJOUSERVICEACCOUNT]' -and $service.Password -ceq '[BIJOUSERVICEPASSWORD]') 'Server service starts under the selected identity'
        Confirm-Check ($properties.BIJOUSERVICEACCOUNT -ceq 'NT AUTHORITY\LocalService' -and !$properties.ContainsKey('BIJOUSERVICEPASSWORD')) 'Unattended setup defaults to LocalService with no embedded password'
        $secure = $properties.SecureCustomProperties -split ';'
        Confirm-Check ('BIJOUSERVICEACCOUNT' -cin $secure -and 'BIJOUSERVICEPASSWORD' -cin $secure) 'Server credentials reach the elevated MSI transaction'
        Confirm-Check ('BIJOUCHANGELOGON' -cin $secure -and !$properties.ContainsKey('BIJOUCHANGELOGON')) 'Only an explicit logon change defers service startup'
        Confirm-Check ('BIJOUSERVICEPASSWORD' -cin ($properties.MsiHiddenProperties -split ';')) 'MSI logging hides the service password'
    }
    $control = @(Read-MsiTable $Database ServiceControl @('Name','Event','Component_','Wait'))
    $events = 0
    foreach ($entry in $control) {
        Confirm-Check ($entry.Name -eq $name -and $entry.Component_ -eq $service.Component_ -and $entry.Wait -ne '0') "$Role controls only its own service and waits for it"
        $events = $events -bor [int]$entry.Event
    }
    Confirm-Check ($events -eq 163) "$Role start, stop, and uninstall actions"
    $recovery = @(Read-MsiTable $Database Wix4ServiceConfig @('ServiceName','Component_','FirstFailureActionType','SecondFailureActionType','ThirdFailureActionType'))
    Confirm-Check ($recovery.Count -eq 1 -and $recovery[0].ServiceName -eq $name -and $recovery[0].Component_ -eq $service.Component_ -and
        $recovery[0].FirstFailureActionType -eq 'restart' -and $recovery[0].SecondFailureActionType -eq 'restart' -and $recovery[0].ThirdFailureActionType -eq 'restart') "$Role service recovery"
    $sequence = @{}
    $conditions = @{}
    foreach ($entry in Read-MsiTable $Database InstallExecuteSequence @('Action','Sequence','Condition')) {
        $sequence[$entry.Action] = [int]$entry.Sequence
        $conditions[$entry.Action] = $entry.Condition
    }
    Confirm-Check ($sequence.ContainsKey('RemoveExistingProducts') -and $sequence.StopServices -lt $sequence.RemoveFiles -and $sequence.InstallFiles -lt $sequence.InstallServices -and $sequence.InstallServices -lt $sequence.StartServices) "$Role service and upgrade sequencing"
    $registry = @(Read-MsiTable $Database Registry @('Root','Key','Name','Value'))
    $guards = @(Read-MsiTable $Database LaunchCondition @('Condition','Description'))
    $editionGuard = @($guards | Where-Object Condition -cmatch 'BIJOU_WINDOWS_BUILD')
    Confirm-Check ($editionGuard.Count -eq 1 -and $sequence.AppSearch -lt $sequence.LaunchConditions) "$Role detects Windows before checking the edition"
    $searches = @(Read-MsiTable $Database AppSearch @('Property','Signature_'))
    $locators = @(Read-MsiTable $Database RegLocator @('Signature_','Root','Key','Name','Type'))
    foreach ($property in 'BIJOU_WINDOWS_BUILD','BIJOU_WINDOWS_ARCH') {
        $entry = @($searches | Where-Object Property -ceq $property)
        $locator = @($locators | Where-Object Signature_ -eq $entry[0].Signature_)
        $valueName = if ($property -eq 'BIJOU_WINDOWS_BUILD') { 'CurrentBuildNumber' } else { 'PROCESSOR_ARCHITECTURE' }
        Confirm-Check ($entry.Count -eq 1 -and $locator.Count -eq 1 -and $locator[0].Root -eq 2 -and
            $locator[0].Type -eq 18 -and $locator[0].Name -eq $valueName) "$Role $property uses the native machine registry"
    }
    Test-WindowsGuard $installer (Join-Path $Scratch 'package.msi') $editionGuard[0].Condition
    Confirm-Check ($guards.Where({ $_.Condition -match 'Privileged' }).Count -gt 0) "$Role direct MSI elevation"
    Confirm-Check ($guards.Where({ $_.Condition -match 'NOT WIX_DOWNGRADE_DETECTED' }).Count -gt 0) "$Role blocks downgrades"
    Confirm-Check ($guards.Where({ $_.Condition -match 'NOT EXISTING_SERVICE' }).Count -gt 0) "$Role protects an existing service installed outside MSI"
    $shortcut = @(Read-MsiTable $Database Shortcut @('Name','Arguments','Component_'))
    Confirm-Check ($shortcut.Count -eq 1 -and $shortcut[0].Name.Split('|')[-1] -eq "BijouShare $Role") "$Role Start menu entry"
    $storageActions = @(Read-MsiTable $Database CustomAction @('Action','Type','Source','Target') | Where-Object Action -eq 'PrepareServiceStorage')
    if ($Role -eq 'Server') {
        # 2.11.1 and older packages delete the service if their ServiceHost component
        # loses its last reference. Keep the same component and register it first.
        $hostComponent = @(Read-MsiTable $Database Component @('Component','ComponentId') | Where-Object Component -eq $service.Component_)
        Confirm-Check ($properties.UpgradeCode -eq '{E40ACDB5-8674-4E21-9E79-69B1483CDF63}' -and
            $hostComponent.Count -eq 1 -and $hostComponent[0].ComponentId -eq '{50A798FF-8F3D-563C-AD3C-C04D870AC477}') 'Server retains the existing MSI service component'
        Confirm-Check ($sequence.ProcessComponents -lt $sequence.InstallExecute -and $sequence.StartServices -lt $sequence.InstallExecute -and
            $sequence.InstallExecute -lt $sequence.RemoveExistingProducts -and $sequence.RemoveExistingProducts -lt $sequence.InstallFinalize) 'Server registers its service component before removing the old product within the transaction'
        $search = @(Read-MsiTable $Database AppSearch @('Property','Signature_') | Where-Object Property -eq 'EXISTING_SERVICE')
        $locator = @(Read-MsiTable $Database RegLocator @('Signature_','Root','Key','Name','Type') | Where-Object Signature_ -eq $search[0].Signature_)
        Confirm-Check ($locator.Count -eq 1 -and $locator[0].Root -eq 2 -and $locator[0].Key -eq 'SYSTEM\CurrentControlSet\Services\BijouShare.Server' -and
            $locator[0].Name -eq 'ImagePath' -and $locator[0].Type -eq 18 -and $sequence.AppSearch -lt $sequence.InstallServices) 'Server detects its installed 64-bit service before registration'
        Test-ServerServiceActions $installer (Join-Path $Scratch 'package.msi') $conditions
        Confirm-Check ($registry.Where({ $_.Root -eq 2 -and $_.Key -eq 'Software\Microsoft\Windows\CurrentVersion\Run' -and $_.Name -eq 'BijouShare.Server.Tray' -and $_.Value -ceq '"[#ServerTrayExe]" --tray-only' }).Count -eq 1) 'Server tray at sign-in'
        Confirm-Check ($shortcut[0].Arguments -eq '--tray-only' -and $shortcut[0].Component_ -eq 'ServerTrayHost') 'Server Start menu opens the dedicated tray executable'
        Confirm-Check ($storageActions.Count -eq 1 -and [int]$storageActions[0].Type -eq 3090 -and $storageActions[0].Source -eq 'ServiceExe' -and
            $storageActions[0].Target -eq '--prepare-service-storage [BIJOUSETUPID]' -and $sequence.PrepareServiceStorage -gt $sequence.InstallFiles -and
            $sequence.PrepareServiceStorage -lt $sequence.StartServices -and $conditions.PrepareServiceStorage -match '\$ServiceHost\s*=\s*3') 'Server prepares private storage as SYSTEM before first service start'
        Confirm-Check ($guards.Where({ $_.Description -match 'Dokan' }).Count -eq 0) 'Server package runs independently of the Dokan driver'
    } else {
        Confirm-Check ($sequence.RemoveExistingProducts -lt $sequence.ProcessComponents) 'Client still removes its previous version before installing'
        $cleanup = @(Read-MsiTable $Database CustomAction @('Action','Type','Source','Target') | Where-Object Action -eq 'CleanupNetworkFilters')
        Confirm-Check ($cleanup.Count -eq 1 -and [int]$cleanup[0].Type -eq 3090 -and $cleanup[0].Source -eq 'ServiceExe' -and
            $cleanup[0].Target -eq '--cleanup-network-filters' -and $sequence.CleanupNetworkFilters -gt $sequence.StopServices -and
            $sequence.CleanupNetworkFilters -lt $sequence.RemoveFiles -and $conditions.CleanupNetworkFilters -match 'NOT UPGRADINGPRODUCTCODE') 'Client removes its network listener filters on uninstall after stopping the service'
        Confirm-Check ($storageActions.Count -eq 0 -and $shortcut[0].Arguments -eq '--open-management' -and $shortcut[0].Component_ -eq $service.Component_) 'Client Start menu opens the signed-in user console'
        Confirm-Check ($registry.Where({ $_.Root -eq 2 -and $_.Key -eq 'Software\Classes\wad' -and $_.Name -eq 'URL Protocol' }).Count -eq 1) 'Client wad URI protocol'
        Confirm-Check ($registry.Where({ $_.Key -eq 'Software\Classes\wad\shell\open\command' -and $_.Value -match '^".+" --open-uri "%1"$' }).Count -eq 1) 'Client quotes and isolates the URI argument'
        Confirm-Check ($guards.Where({ $_.Description -match 'Dokan' -and $_.Condition -match 'DOKAN_RUNTIME' -and $_.Condition -match 'DOKAN_DRIVER' -and $_.Condition -match 'REMOVE' }).Count -gt 0) 'MSI enforces Dokan for installation and permits removal'
    }
    $dirs = @{}
    foreach ($entry in Read-MsiTable $Database Directory @('Directory','Directory_Parent','DefaultDir')) { $dirs[$entry.Directory] = $entry }
    $components = @{}
    foreach ($entry in Read-MsiTable $Database Component @('Component','Directory_','KeyPath','Attributes')) { $components[$entry.Component] = $entry }
    $files = @(Read-MsiTable $Database File @('File','Component_','FileName','FileSize'))
    foreach ($media in Read-MsiTable $Database Media @('Cabinet')) { Expand-MsiCabinet $Database $media.Cabinet $Scratch }
    $published = Join-Path $PublishDirectory $Role
    # MSI parity with dotnet publish alone misses linked files omitted from both.
    $webRoot = Join-Path $published 'wwwroot'
    $index = Get-Content -Raw -LiteralPath (Join-Path $webRoot 'index.html')
    $assets = [regex]::Matches($index, '(?:src|href)="/([\w./-]+\.(?:js|css|svg))"')
    foreach ($asset in $assets) {
        $assetName = $asset.Groups[1].Value
        Confirm-Check ((Get-Item -LiteralPath (Join-Path $webRoot $assetName)).Length -gt 0) "$Role console asset $assetName"
    }
    Confirm-Check ((Get-Item -LiteralPath (Join-Path $webRoot 'console-icons.svg')).Length -gt 0) "$Role console icon sprite"
    foreach ($resource in 'BouncyCastle.Cryptography.dll','ThirdParty/BouncyCastle/LICENSE.md') {
        Confirm-Check ((Test-Path -LiteralPath (Join-Path $published $resource) -PathType Leaf) -eq ($WindowsEdition -eq 'win10')) "$Role $WindowsEdition cryptography dependency $resource"
    }
    if ($Role -eq 'Client') {
        $notices = Join-Path $published 'ThirdParty\Dokan'
        foreach ($leaf in 'Dokan-NOTICE.txt','DokanNet-MIT.txt','license.mit.txt','license.lgpl.txt','GPL-3.0.txt','dokany-2.3.1.1000.zip') {
            Confirm-Check ((Get-Item -LiteralPath (Join-Path $notices $leaf)).Length -gt 0) "Dokan source or notice $leaf"
        }
        Confirm-Check ($files.Where({ $_.FileName -match '\.(msi|sys)$' }).Count -eq 0) 'The automatic client update contains no driver installer or driver'
        Confirm-Check ($files.Where({ $_.FileName -match '(\.apk|AndroidUpdate\.sig)$' }).Count -eq 0) 'The Android update is only packaged on the server'
        $sender = [System.Reflection.PortableExecutable.PEReader]::new([IO.File]::OpenRead((Join-Path $published 'BijouShare.SendTo.exe')))
        try {
            Confirm-Check ($sender.PEHeaders.PEHeader.Subsystem -eq 'WindowsGui') 'Explorer Send To runs without a console window'
        } finally { $sender.Dispose() }
        Confirm-Check ((Get-FileHash -LiteralPath (Join-Path $published 'wintun.dll')).Hash -eq
            'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE' -and
            (Test-Path -LiteralPath (Join-Path $published 'Wintun-LICENSE.txt') -PathType Leaf)) 'Pinned AMD64 Wintun and license'
    }
    $expected = @{}
    foreach ($file in Get-ChildItem -LiteralPath $published -File -Recurse) {
        if ($file.Extension -ne '.pdb' -and $file.Name -ne 'Install-Service.ps1') {
            $expected[[IO.Path]::GetRelativePath($published, $file.FullName)] = $file
        }
    }
    foreach ($file in $files) {
        $component = $components[$file.Component_]
        $directory = Get-InstallDirectoryPath $dirs $component.Directory_
        $leaf = $file.FileName.Split('|')[-1]
        $relative = [IO.Path]::GetRelativePath("C:\BijouShare\$Role", "C:\$directory\$leaf")
        Confirm-Check ($expected.ContainsKey($relative)) "$Role installs published file $relative inside Program Files"
        $from = $expected[$relative]
        $packed = Join-Path $Scratch $file.File
        Confirm-Check ($from.Length -eq [long]$file.FileSize -and (Get-FileHash -LiteralPath $from.FullName).Hash -eq (Get-FileHash -LiteralPath $packed).Hash) "$Role payload bytes match $relative"
        if ($leaf -eq "$name.exe") {
            Confirm-Check ($component.Component -eq $service.Component_ -and $component.KeyPath -eq $file.File -and ([int]$component.Attributes -band 256)) "$Role service uses its own x64 apphost"
        }
        if ($Role -eq 'Server' -and $file.File -eq 'ServerTrayExe') {
            Confirm-Check ($relative -eq 'BijouShare.Server.Tray.exe' -and $component.Component -eq 'ServerTrayHost' -and $component.KeyPath -eq $file.File) 'The server tray has its own executable'
        }
        if ($relative -eq 'BijouShare.Server.Tray.runtimeconfig.json') {
            $trayRuntime = Get-Content -LiteralPath $packed -Raw | ConvertFrom-Json
            Confirm-Check ($trayRuntime.runtimeOptions.configProperties.'System.GC.Server' -eq $false) 'The tray uses workstation garbage collection'
        }
        if ($Role -eq 'Server' -and $relative -eq 'appsettings.json') {
            Confirm-Check (([int]$component.Attributes -band 144) -eq 144) 'Server settings survive uninstall and upgrades'
            $acl = @(Read-MsiTable $Database MsiLockPermissionsEx @('LockObject','Table','SDDLText') | Where-Object { $_.Table -eq 'File' -and $_.LockObject -eq $file.File })
            Confirm-Check ($acl.Count -eq 1 -and $acl[0].SDDLText -eq 'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;LS)') 'Server settings accessible only to SYSTEM, Administrators and LocalService'
        }
        $expected.Remove($relative)
    }
    Confirm-Check ($expected.Count -eq 0) "$Role includes all runtime and management files: $($expected.Keys -join ', ')"
    Write-Host "$Role MSI verified, including $($files.Count) installed files."
    $properties
}

# Inspect the UAC manifest and extract the embedded database. Never launch setup or
# schedule an MSI installation, registration, repair or removal on the test machine.
if (-not ('PackageInspection' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'Tests/PackageInspection.cs') }
$info = [Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $PublishDirectory 'Server/BijouShare.Server.dll'))
$version = $info.ProductVersion.Split('+')[0]
$clientInfo = [Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $PublishDirectory 'Client/BijouShare.Client.dll'))
Confirm-Check ($version -eq $clientInfo.ProductVersion.Split('+')[0]) 'Published component versions match'
$scratch = [IO.Directory]::CreateTempSubdirectory('BijouShare-package-qa-').FullName
$installer = New-Object -ComObject WindowsInstaller.Installer
$metadata = @{}
try {
    foreach ($role in @('Server','Client')) {
        $file = (Get-Item -LiteralPath (Join-Path $PackageDirectory "BijouShare.$role-$version-$WindowsEdition-x64-Setup.exe")).FullName
        $wrapper = [Diagnostics.FileVersionInfo]::GetVersionInfo($file)
        $wrapperVersion = [version]::new($wrapper.FileMajorPart, $wrapper.FileMinorPart, $wrapper.FileBuildPart)
        Confirm-Check ($wrapperVersion.ToString() -eq $version) "$role setup executable has the published file version"
        $manifest = [xml][PackageInspection]::ReadManifest($file)
        $level = $manifest.SelectSingleNode("//*[local-name()='requestedExecutionLevel']")
        Confirm-Check ($null -ne $level -and $level.level -eq 'requireAdministrator' -and $level.uiAccess -eq 'false') "$role requires elevation before executing user code"
        $assembly = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes($file))
        $machine = [Reflection.PortableExecutableKinds]0
        $architecture = [Reflection.ImageFileMachine]::I386
        $assembly.ManifestModule.GetPEKind([ref]$machine, [ref]$architecture)
        Confirm-Check ($architecture -eq [Reflection.ImageFileMachine]::AMD64) "$role bootstrapper is x64"
        [PackageInspection]::CheckWindowsEdition($assembly, $WindowsEdition)
        [PackageInspection]::CheckPostInstall($assembly, $role)
        [PackageInspection]::CheckStorageDiagnostics($assembly, $role)
        [PackageInspection]::CheckConsoleOwner($assembly, $role)
        [PackageInspection]::CheckUnattendedArguments($assembly)
        foreach ($switch in '/quiet','/passive') {
            $accountArgs = [object[]]::new(1)
            $accountArgs[0] = [string[]]@('/serviceaccount',$switch,'/?')
            Confirm-Check ($assembly.EntryPoint.Invoke($null, $accountArgs) -eq 1639) "$role rejects unattended credential prompts"
        }
        if ($role -eq 'Client') {
            [PackageInspection]::CheckDokanFlow($assembly)
            Write-Output 'Verified embedded Dokan x64 package, hash rejection, prerequisite detection, repair, restart and uninstall paths.'
        } else {
            [PackageInspection]::CheckServerConfirmation($assembly)
            Test-InitialServerSetup $assembly
            Test-ServerAccountDialog $assembly
            Confirm-Check ($null -eq $assembly.GetType('BijouShare.Installer.DokanPrerequisite') -and
                $assembly.GetManifestResourceNames() -notcontains 'BijouShare.Dokan.x64.msi') 'Server bootstrapper has no client driver prerequisite'
        }

        $work = [IO.Directory]::CreateDirectory((Join-Path $scratch $role)).FullName
        $path = Join-Path $work 'package.msi'
        $resource = $assembly.GetManifestResourceStream('BijouShare.Package.msi')
        Confirm-Check ($null -ne $resource) "$role wrapper embeds a Windows Installer package"
        try {
            $output = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
            try { $resource.CopyTo($output) } finally { $output.Dispose() }
        } finally { $resource.Dispose() }
        $db = Invoke-MsiMember $installer OpenDatabase @($path, 0)
        try { $metadata[$role] = Test-Msi $db $role $version $work }
        finally { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($db) }
    }
    Confirm-Check ($metadata.Client.UpgradeCode -ne $metadata.Server.UpgradeCode -and $metadata.Client.ProductCode -ne $metadata.Server.ProductCode) 'Each role has an independent Windows Installer upgrade family'
    $stem = if ($WindowsEdition -eq 'win10') { 'ClientUpdate.win10' } else { 'ClientUpdate' }
    $bundled = Join-Path $PublishDirectory "Server/$stem.msi"
    $clientKey = Join-Path $PublishDirectory 'Client/ClientUpdate.pub'
    $serverKey = Join-Path $PublishDirectory 'Server/ClientUpdate.pub'
    Confirm-Check ((Get-FileHash -LiteralPath $clientKey).Hash -eq (Get-FileHash -LiteralPath $serverKey).Hash) 'Both installations pin the release key'
    Confirm-Check ((Get-FileHash -LiteralPath $bundled).Hash -eq (Get-FileHash -LiteralPath (Join-Path $scratch 'Client/package.msi')).Hash) 'Server ships the exact client MSI'
    $verifier = [Security.Cryptography.MLDsa]::ImportMLDsaPublicKey([Security.Cryptography.MLDsaAlgorithm]::MLDsa65, [IO.File]::ReadAllBytes($clientKey))
    try {
        foreach ($target in 'ClientUpdate','ClientUpdate.win10','AndroidUpdate') {
            $bytes = [IO.File]::ReadAllBytes((Join-Path $PublishDirectory "Server/$target.sig"))
            if ($target -eq 'AndroidUpdate') {
                $size = 54
                $magic = 'BSAU0001'
                $path = Join-Path $PublishDirectory 'Server/AndroidUpdate.apk'
                $project = [xml](Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../BijouShare.Android/BijouShare.Android.csproj'))
                Confirm-Check ([Net.IPAddress]::NetworkToHostOrder([BitConverter]::ToInt32($bytes,50)) -eq
                    [int]$project.Project.PropertyGroup.ApplicationVersion) 'Signed Android version code'
            } else {
                $size = 50
                $magic = if ($target -eq 'ClientUpdate.win10') { 'BSCU0010' } else { 'BSCU0001' }
                $path = Join-Path $PublishDirectory "Server/$target.msi"
            }
            Confirm-Check ($bytes.Length -eq $size + 3309 -and [Text.Encoding]::ASCII.GetString($bytes, 0, 8) -ceq $magic) "$target release header"
            Confirm-Check ($verifier.VerifyData([byte[]]$bytes[0..($size-1)], [byte[]]$bytes[$size..($bytes.Length-1)], [byte[]]@())) "Valid $target release signature"
            $parts = foreach ($i in 8,10,12) { [int]$bytes[$i] * 256 + $bytes[$i+1] }
            Confirm-Check (($parts -join '.') -ceq $version) "Signed $target version matches the server"
            $package = [IO.File]::OpenRead($path)
            try {
                Confirm-Check ([Net.IPAddress]::NetworkToHostOrder([BitConverter]::ToInt32($bytes,14)) -eq $package.Length) "Signed $target package size"
                Confirm-Check ([Convert]::ToHexString([byte[]]$bytes[18..49]) -ceq [Convert]::ToHexString([Security.Cryptography.SHA3_256]::HashData($package))) "Signed $target package digest"
            } finally { $package.Dispose() }
        }
    } finally { $verifier.Dispose() }
    # Read the actual staged MSI through the same signature, file lock and read-only
    # database path used by the client. This never runs the installer.
    if ($WindowsEdition -eq 'win10') {
        $null = [Reflection.Assembly]::LoadFrom((Join-Path $PublishDirectory 'Client/BouncyCastle.Cryptography.dll'))
    }
    $app = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes((Join-Path $PublishDirectory 'Client/BijouShare.Client.dll')))
    $cacheType = $app.GetType('BijouShare.Client.ClientUpdateCache', $true)
    $flags = [Reflection.BindingFlags]'NonPublic, Public, Instance'
    $pending = [IO.Directory]::CreateDirectory((Join-Path $scratch 'PendingUpdate')).FullName
    Copy-Item -LiteralPath $bundled -Destination (Join-Path $pending 'ClientUpdate.msi')
    Copy-Item -LiteralPath (Join-Path $PublishDirectory "Server/$stem.sig") -Destination (Join-Path $pending 'ClientUpdate.sig')
    $cache = [Activator]::CreateInstance($cacheType, $flags, $null,
        @($pending, [IO.File]::ReadAllBytes($clientKey)), $null)
    $readChanges = $cacheType.GetMethod('ReadChangelog', $flags)
    $changes = $readChanges.Invoke($cache, @([Version]'0.0.0', [Version]$version))
    $expected = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'ClientChangelog.json') -Raw | ConvertFrom-Json
    Confirm-Check ($changes.Length -gt 0 -and $changes.Length -eq $expected.Length -and
        $changes[0].Version.ToString() -ceq $version) 'The signed client update includes the release history'
    for ($i = 0; $i -lt $changes.Length; $i++) {
        Confirm-Check ($changes[$i].Version.ToString() -ceq $expected[$i].version -and
            $changes[$i].Changes.Length -eq $expected[$i].changes.Length) 'Release version and entry count'
        for ($j = 0; $j -lt $changes[$i].Changes.Length; $j++) {
            Confirm-Check ($changes[$i].Changes[$j].Title -ceq $expected[$i].changes[$j].title -and
                $changes[$i].Changes[$j].Description -ceq $expected[$i].changes[$j].description) 'Release notes match the published text'
        }
    }
    Write-Output "Verified the embedded changelog for $($changes.Length) releases."
    # A valid release signed by the same key for the other OS must still fail.
    $other = if ($WindowsEdition -eq 'win10') { 'ClientUpdate' } else { 'ClientUpdate.win10' }
    foreach ($ext in 'msi','sig') {
        Copy-Item -LiteralPath (Join-Path $PublishDirectory "Server/$other.$ext") -Destination (Join-Path $pending "ClientUpdate.$ext") -Force
    }
    $rejected = $false
    try { $null = $cacheType.GetMethod('Pending', $flags).Invoke($cache, @([Version]'0.0.0')) }
    catch { if ($_.Exception.GetBaseException() -isnot [IO.InvalidDataException]) { throw }; $rejected = $true }
    Confirm-Check $rejected 'The installed client refuses a correctly signed update for the other edition'
    Write-Output "Verified both signed Windows updates and the Android update in the $WindowsEdition server installer."
    Write-Output "Verified $WindowsEdition client and server installers $version, OS guards, tray startup, completion messages, and unattended options."
} finally {
    $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)
    $parent = [IO.Path]::GetDirectoryName($scratch)
    if (([IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath([IO.Path]::GetTempPath())) -eq $parent) -and
        [IO.Path]::GetFileName($scratch).StartsWith('BijouShare-package-qa-', [StringComparison]::Ordinal)) {
        # The automation marshaler can retain a transient COM wrapper after closing a
        # read-only view. Cleanup must also preserve the original validation exception.
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
        for ($attempt = 0; $attempt -lt 3; $attempt++) {
            try { Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction Stop; break }
            catch {
                if ($attempt -eq 2) { Write-Warning "Could not remove temporary package inspection files at $scratch. $($_.Exception.Message)" }
                else { Start-Sleep -Milliseconds 250 }
            }
        }
    }
}
