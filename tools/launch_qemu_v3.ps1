param(
    [string]$Qemu = 'C:\Program Files\qemu\qemu-system-i386.exe',
    [string]$Initrd,
    [switch]$HostClock
)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
if (-not $Initrd) {
    $Initrd = Join-Path $Root 'boot\local\core-persistent-v2.gz'
}
$Kernel = Join-Path $Root 'boot\vmlinuz'
foreach ($p in @($Qemu, $Kernel, $Initrd)) {
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
        throw "Required file not found: $p"
    }
}
if (Get-NetTCPConnection -LocalPort 2222 -State Listen -ErrorAction SilentlyContinue) {
    throw 'Port 2222 is occupied. Stop the previous guest before launching.'
}

# Synthetic legacy hardware profile for controlled compatibility tests.
# This is NOT bare metal, a cycle-accurate P6 model or an i815/RV350 emulator.
# No secrets or local images are committed; the existing initramfs is reused.
$QemuArgs = @(
    '-name', 'Legacy Workstation',
    '-machine', 'pc',
    '-accel', 'tcg,thread=single',
    '-cpu', 'pentium3,family=6,model=11,stepping=1,hypervisor=off',
    '-smp', '1',
    '-m', '512',
    '-nodefaults',
    '-vga', 'none',
    '-device', 'ati-vga,model=rv100,vgamem_mb=128',
    '-smbios', 'type=1,manufacturer=Gigabyte Technology Co. Ltd.,product=GA-6OXET-C',
    '-smbios', 'type=2,manufacturer=Gigabyte Technology Co. Ltd.,product=GA-6OXET-C',
    '-smbios', 'type=3,manufacturer=Gigabyte Technology Co. Ltd.',
    '-smbios', 'type=4,manufacturer=Intel,version=Pentium III',
    '-nic', 'user,model=rtl8139,mac=02:37:00:00:00:01,hostfwd=tcp:127.0.0.1:2222-:22',
    '-kernel', $Kernel,
    '-initrd', $Initrd,
    '-append', 'quiet nozswap noswap norestore',
    '-monitor', 'stdio',
    '-no-reboot'
)
# Virtual instruction clock: 4 virtual ns/instruction, not a 1.2 GHz P6 model.
# TSC calibration is guest-dependent. Expect a different reading from host TSC.
if (-not $HostClock) {
    $QemuArgs += @('-icount', 'shift=2,sleep=on', '-rtc', 'clock=vm')
}
& $Qemu @QemuArgs
if ($LASTEXITCODE -ne 0) { throw "QEMU exited with code $LASTEXITCODE" }
