$ErrorActionPreference='Stop'
$null=New-Item -ItemType Directory 'payload/nested'
'public class Fixture { public static void Main(){} }' | Set-Content -Encoding ascii Fixture.cs
$csc = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
& $csc /nologo /target:exe /out:payload/hello.exe Fixture.cs
if ($LASTEXITCODE) {throw 'EXE compilation'}
& $csc /nologo /target:library /out:payload/nested/fixture.dll Fixture.cs
if ($LASTEXITCODE) {throw 'DLL compilation'}
$tools = Join-Path $env:WIX 'bin'
& "$tools\candle.exe" -nologo scripts/test.wxs
if ($LASTEXITCODE) {throw 'Wix compile'}
& "$tools\light.exe" -nologo -sval -spdb -out payload/test.msi test.wixobj
if ($LASTEXITCODE) {throw 'Wix link'}
makecab README.md payload/sample.cab
if ($LASTEXITCODE) {throw 'CAB packaging'}
