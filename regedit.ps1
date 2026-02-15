Function ChangeReg {
  param ([string] $RegKey,
         [string] $Value,
         [string] $SvcName,
         [Int] $CheckValue,
         [Int] $SetData)
  Write-Host "Checking if $SvcName is enabled" -ForegroundColor Green
  if (!(Test-Path $RegKey)){
      Write-Host "Registry Key for service $SvcName does not exist, creating it now" -ForegroundColor Yellow
      New-Item -Path (Split-Path $RegKey) -Name (Split-Path $RegKey -Leaf) 
     }
 $ErrorActionPreference = 'Stop'
 try{
      Get-ItemProperty -Path $RegKey -Name $Value 
      if((Get-ItemProperty -Path $RegKey -Name $Value).$Value -eq $CheckValue) {
          Write-Host "$SvcName is enabled, disabling it now" -ForegroundColor Green
          Set-ItemProperty -Path $RegKey -Name $Value -Value $SetData -Force
         }
      if((Get-ItemProperty -Path $RegKey -Name $Value).$Value -eq $SetData){
             Write-Host "$SvcName is disabled" -ForegroundColor Green
         }
     } catch [System.Management.Automation.PSArgumentException] {
       Write-Host "Registry entry for service $SvcName doesn't exist, creating and setting to disable now" -ForegroundColor Yellow
       New-ItemProperty -Path $RegKey -Name $Value -Value $SetData -Force
      }
   }

# Map HKCR drive - not built-in to PowerShell like HKLM/HKCU
if (-not (Get-PSDrive -Name HKCR -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name HKCR -PSProvider Registry -Root HKEY_CLASSES_ROOT | Out-Null
}
  
 # Disabling Advertising ID
 $RegKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo"
 $Value = "Enabled"
 $SvcName = "Advertising ID"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Telemetry Disable
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection"
 $Value = "AllowTelemetry"
 $SvcName = "Telemetry"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Infection Information Disable
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\MRT"
 $Value = "DontReportInfectionInformation"
 $SvcName = "DontReportInfectionInformation"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Application Telemetry Disable
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppCompat"
 $Value = "DisableInventory"
 $SvcName = "DisableInventory"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Disable Program Compatibility
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppCompat"
 $Value = "DisablePCA"
 $SvcName = "DisablePCA"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Disable Steps Recorder
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppCompat"
 $Value = "DisableUAR"
 $SvcName = "DisableUAR"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Disable Customer Experience
 $RegKey = "HKLM:\SOFTWARE\Microsoft\SQMClient\Windows"
 $Value = "CEIPEnable"
 $SvcName = "CEIPEnable"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Disable Inventory Collection
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppCompat"
 $Value = "AITEnable"
 $SvcName = "AITEnable"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Remove OneDrive from Explorer namespace
 $RegKey = "HKCR:\CLSID\{018D5C66-4533-4307-9B53-224DE2ED1FE6}"
 $Value = "System.IsPinnedToNameSpaceTree"
 $SvcName = "OneDrive Explorer Pin"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Disable Tamper Protection
 $RegKey = "HKLM:\SOFTWARE\Microsoft\Windows Defender\Features"
 $Value = "TamperProtection"
 $SvcName = "TamperProtection"
 $CheckValue = 5
 $SetData = 4
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #SpyNet Reporting Disable
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet"
 $Value = "SpynetReporting"
 $SvcName = "SpyNetReporting"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Submit Samples Consent Disable
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet"
 $Value = "SubmitSamplesConsent"
 $SvcName = "SubmitSamplesConsent"
 $CheckValue = 1
 $SetData = 2
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Disable Malicious Software Reporting
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\MRT"
 $Value = "DontReportInfectionInformation"
 $SvcName = "DontReportInfectionInformation (MRT)"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Defender Enhanced Notifications
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Reporting"
 $Value = "DisableEnhancedNotifications"
 $SvcName = "DisableEnhancedNotifications"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Anti Spyware
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender"
 $Value = "DisableAntiSpyware"
 $SvcName = "DisableAntiSpyware"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #App Install Control (SmartScreen)
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\SmartScreen"
 $Value = "ConfigureAppInstallControlEnabled"
 $SvcName = "ConfigureAppInstallControlEnabled"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Cortana
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search"
 $Value = "AllowCortana"
 $SvcName = "AllowCortana"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Search Location
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search"
 $Value = "AllowSearchToUseLocation"
 $SvcName = "AllowSearchToUseLocation"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Web Search
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search"
 $Value = "DisableWebSearch"
 $SvcName = "DisableWebSearch"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Connected Search
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search"
 $Value = "ConnectedSearchUseWeb"
 $SvcName = "ConnectedSearchUseWeb"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Consumer Features / Windows Store suggestions
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent"
 $Value = "DisableWindowsConsumerFeatures"
 $SvcName = "DisableWindowsConsumerFeatures"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Silent App Install
 $RegKey = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
 $Value = "SilentInstalledAppsEnabled"
 $SvcName = "SilentInstalledAppsEnabled"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Auto Download (Store)
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore"
 $Value = "AutoDownload"
 $SvcName = "AutoDownload"
 $CheckValue = 4
 $SetData = 2
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Content Delivery - ContentDeliveryAllowed
 $RegKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
 $Value = "ContentDeliveryAllowed"
 $SvcName = "ContentDeliveryAllowed"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Content Delivery - OemPreinstalledAppsEnabled
 $RegKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
 $Value = "OemPreinstalledAppsEnabled"
 $SvcName = "OemPreinstalledAppsEnabled"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Content Delivery - PreInstalledAppsEnabled
 $RegKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
 $Value = "PreInstalledAppsEnabled"
 $SvcName = "PreInstalledAppsEnabled"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Content Delivery - PreInstalledAppsEverEnabled
 $RegKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
 $Value = "PreInstalledAppsEverEnabled"
 $SvcName = "PreInstalledAppsEverEnabled"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Content Delivery - RotatingLockScreenEnabled
 $RegKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
 $Value = "RotatingLockScreenEnabled"
 $SvcName = "RotatingLockScreenEnabled"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Content Delivery - RotatingLockScreenOverlayEnabled
 $RegKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
 $Value = "RotatingLockScreenOverlayEnabled"
 $SvcName = "RotatingLockScreenOverlayEnabled"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Content Delivery - SoftLandingEnabled
 $RegKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
 $Value = "SoftLandingEnabled"
 $SvcName = "SoftLandingEnabled"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Content Delivery - SubscribedContent-338389Enabled
 $RegKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
 $Value = "SubscribedContent-338389Enabled"
 $SvcName = "SubscribedContent-338389Enabled"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Content Delivery - SystemPaneSuggestionsEnabled
 $RegKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
 $Value = "SystemPaneSuggestionsEnabled"
 $SvcName = "SystemPaneSuggestionsEnabled"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Game Broadcasting - AppCaptureEnabled
 $RegKey = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR"
 $Value = "AppCaptureEnabled"
 $SvcName = "AppCaptureEnabled"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Game Broadcasting - GameDVR_Enabled
 $RegKey = "HKCU:\System\GameConfigStore"
 $Value = "GameDVR_Enabled"
 $SvcName = "GameDVR_Enabled"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Game Broadcasting - AllowgameDVR
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR"
 $Value = "AllowGameDVR"
 $SvcName = "AllowGameDVR"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Meltdown/Spectre Patch registry flag
 $RegKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\QualityCompat"
 $Value = "cadca5fe-87d3-4b96-b7fb-a231484277cc"
 $SvcName = "QualityCompat Meltdown Flag"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Explorer Ads - LaunchTo
 $RegKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
 $Value = "LaunchTo"
 $SvcName = "LaunchTo"
 $CheckValue = 1
 $SetData = 2
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Explorer Ads - ShowSyncProviderNotifications
 $RegKey = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
 $Value = "ShowSyncProviderNotifications"
 $SvcName = "ShowSyncProviderNotifications"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Explorer HubMode
 $RegKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"
 $Value = "HubMode"
 $SvcName = "HubMode"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #System Restore - DisableConfig (Policy)
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore"
 $Value = "DisableConfig"
 $SvcName = "DisableConfig (Policy)"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #System Restore - DisableSR (Policy)
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore"
 $Value = "DisableSR"
 $SvcName = "DisableSR (Policy)"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #System Restore - DisableConfig (NT)
 $RegKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore"
 $Value = "DisableConfig"
 $SvcName = "DisableConfig (NT)"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #System Restore - DisableSR (NT)
 $RegKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore"
 $Value = "DisableSR"
 $SvcName = "DisableSR (NT)"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Error Reporting (Policy)
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting"
 $Value = "Disabled"
 $SvcName = "Error Reporting (Policy)"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Error Reporting (Direct)
 $RegKey = "HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting"
 $Value = "Disabled"
 $SvcName = "Error Reporting (Direct)"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Account Sync - DisableSettingSync
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\SettingSync"
 $Value = "DisableSettingSync"
 $SvcName = "DisableSettingSync"
 $CheckValue = 1
 $SetData = 2
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Account Sync - DisableSettingSyncUserOverride
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\SettingSync"
 $Value = "DisableSettingSyncUserOverride"
 $SvcName = "DisableSettingSyncUserOverride"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Spotlight - DisableWindowsSpotlightFeatures
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent"
 $Value = "DisableWindowsSpotlightFeatures"
 $SvcName = "DisableWindowsSpotlightFeatures"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Spotlight - DisableThirdPartySuggestions
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent"
 $Value = "DisableThirdPartySuggestions"
 $SvcName = "DisableThirdPartySuggestions"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Spotlight - DisableTailoredExperiencesWithDiagnosticData
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent"
 $Value = "DisableTailoredExperiencesWithDiagnosticData"
 $SvcName = "DisableTailoredExperiencesWithDiagnosticData"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Spotlight - ConfigureWindowsSpotlight
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent"
 $Value = "ConfigureWindowsSpotlight"
 $SvcName = "ConfigureWindowsSpotlight"
 $CheckValue = 1
 $SetData = 2
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Spotlight - DisableWindowsSpotlightOnActionCenter
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent"
 $Value = "DisableWindowsSpotlightOnActionCenter"
 $SvcName = "DisableWindowsSpotlightOnActionCenter"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Spotlight - DisableWindowsSpotlightOnSettings
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent"
 $Value = "DisableWindowsSpotlightOnSettings"
 $SvcName = "DisableWindowsSpotlightOnSettings"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Spotlight - DisableWindowsSpotlightWindowsWelcomeExperience
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent"
 $Value = "DisableWindowsSpotlightWindowsWelcomeExperience"
 $SvcName = "DisableWindowsSpotlightWindowsWelcomeExperience"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Delivery Optimization
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization"
 $Value = "DODownloadMode"
 $SvcName = "DODownloadMode"
 $CheckValue = 3
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 #Smart Screen
 $RegKey = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppHost\EnableWebContentEvaluation"
 $Value = "Enabled"
 $SvcName = "Smart Screen"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 # ── Windows 11: Widgets telemetry ──────────────────────────────────────────
 Write-Host "Disabling Widgets (News and Interests)" -ForegroundColor Green
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Dsh"
 $Value = "AllowNewsAndInterests"
 $SvcName = "Widgets AllowNewsAndInterests"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 # ── Windows 11: Copilot (full disable) ────────────────────────────────────
 Write-Host "Disabling Copilot" -ForegroundColor Green
 # Policy key - machine-wide
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot"
 $Value = "TurnOffWindowsCopilot"
 $SvcName = "Copilot (HKLM Policy)"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData
 # Policy key - per user
 $RegKey = "HKCU:\Software\Policies\Microsoft\Windows\WindowsCopilot"
 $Value = "TurnOffWindowsCopilot"
 $SvcName = "Copilot (HKCU Policy)"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData
 # Taskbar button
 $RegKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
 $Value = "ShowCopilotButton"
 $SvcName = "Copilot Taskbar Button"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 # ── Windows 11: Recall / Windows AI / Generative AI ───────────────────────
 Write-Host "Disabling Windows Recall and AI data analysis" -ForegroundColor Green
 # Disable Recall snapshots (machine-wide policy)
 $RegKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI"
 $Value = "DisableAIDataAnalysis"
 $SvcName = "Recall DisableAIDataAnalysis (HKLM)"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData
 # Disable Recall snapshots (per user)
 $RegKey = "HKCU:\Software\Policies\Microsoft\Windows\WindowsAI"
 $Value = "DisableAIDataAnalysis"
 $SvcName = "Recall DisableAIDataAnalysis (HKCU)"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData
 # Turn off saving snapshots (user setting key)
 $RegKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\WindowsAI"
 $Value = "IsUserEligibleAndInSaveSnapshotsEnabledState"
 $SvcName = "Recall Snapshot Saving"
 $CheckValue = 1
 $SetData = 0
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData
 # Disable Cocreator / generative fill AI features
 $RegKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\WindowsAI"
 $Value = "DisableAIDataAnalysis"
 $SvcName = "WindowsAI DisableAIDataAnalysis (HKCU setting)"
 $CheckValue = 0
 $SetData = 1
 ChangeReg -RegKey $RegKey -Value $Value -SvcName $SvcName -CheckValue $CheckValue -SetData $SetData

 # ── Services ───────────────────────────────────────────────────────────────
 Write-Host "Disabling DiagTrack Service" -ForegroundColor Green
 Get-Service -Name DiagTrack -ErrorAction SilentlyContinue | Set-Service -StartupType Disabled
 Get-Service -Name DiagTrack -ErrorAction SilentlyContinue | Stop-Service -Force -ErrorAction SilentlyContinue

 # dmwappushservice was removed in Windows 11 - skip gracefully if not found
 $dmwap = Get-Service -Name dmwappushservice -ErrorAction SilentlyContinue
 if ($dmwap) {
     Write-Host "Disabling dmwappushservice" -ForegroundColor Green
     $dmwap | Set-Service -StartupType Disabled
     $dmwap | Stop-Service -Force -ErrorAction SilentlyContinue
 } else {
     Write-Host "dmwappushservice not present on this system (expected on Windows 11)" -ForegroundColor Yellow
 }

 Write-Host "DiagTrack Services handled" -ForegroundColor Green

 # ── Scheduled Tasks ────────────────────────────────────────────────────────
 Write-Host "Disabling telemetry scheduled tasks" -ForegroundColor Green
 $tasks = "SmartScreenSpecific","ProgramDataUpdater","Microsoft Compatibility Appraiser","AitAgent","Proxy","Consolidator",
          "KernelCeipTask","BthSQM","CreateObjectTask","Microsoft-Windows-DiskDiagnosticDataCollector","WinSAT",
          "GatherNetworkInfo","FamilySafetyMonitor","FamilySafetyRefresh","SQM data sender","OfficeTelemetryAgentFallBack",
          "OfficeTelemetryAgentLogOn"
 $ErrorActionPreference = 'Stop'
 $tasks | ForEach-Object {
    try {
       Get-ScheduledTask -TaskName $_ | Disable-ScheduledTask
    } catch [Microsoft.PowerShell.Cmdletization.Cim.CimJobException] {
       "task $($_.TargetObject) is not found"
    }
 }

 # ── OneDrive: Stop, disable startup, and uninstall ────────────────────────
 Write-Host "Disabling OneDrive" -ForegroundColor Green

 # Stop the process if running
 $oneDrive = Get-Process -Name OneDrive -ErrorAction SilentlyContinue
 if ($oneDrive) {
     Write-Host "Stopping OneDrive process" -ForegroundColor Green
     Stop-Process -Name OneDrive -Force
 }

 # Disable startup registry entry
 $RegKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
 $Value = "OneDrive"
 $SvcName = "OneDrive Startup"
 if (Get-ItemProperty -Path $RegKey -Name $Value -ErrorAction SilentlyContinue) {
     Write-Host "Removing OneDrive from startup" -ForegroundColor Green
     Remove-ItemProperty -Path $RegKey -Name $Value -Force
 } else {
     Write-Host "OneDrive startup entry not present" -ForegroundColor Yellow
 }

 # Uninstall OneDrive
 $oneDriveSetup = "$env:SystemRoot\SysWOW64\OneDriveSetup.exe"
 if (-not (Test-Path $oneDriveSetup)) {
     $oneDriveSetup = "$env:SystemRoot\System32\OneDriveSetup.exe"
 }
 if (Test-Path $oneDriveSetup) {
     Write-Host "Uninstalling OneDrive" -ForegroundColor Green
     Start-Process $oneDriveSetup "/uninstall" -Wait
     Write-Host "OneDrive uninstalled" -ForegroundColor Green
 } else {
     Write-Host "OneDrive setup binary not found - may already be uninstalled" -ForegroundColor Yellow
 }

 Write-Host "All done." -ForegroundColor Green