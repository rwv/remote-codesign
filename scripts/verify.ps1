$ErrorActionPreference = 'Stop'
$tool = (Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" |
  Sort-Object FullName -Descending | Select-Object -First 1).FullName
if (!$tool) { throw 'Missing SignTool' }
foreach ($platform in 'linux-amd64', 'linux-arm64', 'darwin-amd64', 'darwin-arm64') {
  $dir = "proof/proof-$platform"
  $file = Get-Item -LiteralPath "$dir/test.cer"
  $test = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($file.FullName)
  if ($test.Subject -ne 'CN=Ephemeral test p384' -or $test.Issuer -ne $test.Subject -or
      $test.NotAfter -gt (Get-Date).AddHours(3) -or (Test-Path "Cert:\LocalMachine\Root\$($test.Thumbprint)")) {
    throw 'Unexpected test certificate'
  }
  try {
    $null = Import-Certificate -FilePath $file.FullName -CertStoreLocation Cert:\LocalMachine\Root
    foreach ($name in 'hello.exe', 'nested/fixture.dll', 'test.msi', 'sample.cab') {
      $item = Get-Item -LiteralPath "$dir/$name"
      & $tool verify /pa /all /tw $item.FullName
      if ($LASTEXITCODE) { throw "SignTool could not verify $name" }
      $s = Get-AuthenticodeSignature -LiteralPath $item.FullName
      if ($s.Status -ne 'Valid' -or !$s.TimeStamperCertificate -or
          $s.SignerCertificate.Thumbprint -ne $test.Thumbprint) { throw "Invalid signer or timestamp on $name" }
      Write-Host "Verified $platform $name"
    }
  } finally {
    Remove-Item -LiteralPath "Cert:\LocalMachine\Root\$($test.Thumbprint)" -ErrorAction Stop
  }
}
