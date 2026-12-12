# Last modified: 2026-12-09T16:42:27.481089+00:00

FROM demisto/powershell:7.5.0.13862703

RUN pwsh -c "Set-PSRepository -Name PSGallery -InstallationPolicy Trusted -ErrorAction Stop"
RUN pwsh -c "Install-Module -ErrorAction Stop -Scope AllUsers Advanced-Threat-Analytics"
