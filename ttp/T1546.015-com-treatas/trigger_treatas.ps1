$t = [type]::GetTypeFromCLSID([guid]'B5F8350B-0548-48B1-A6EE-88BD00B4A5E2')
if ($null -eq $t) { 'NO_TYPE'; exit 2 }
try {
    $o = [Activator]::CreateInstance($t)
    'S_OK ' + $o.GetType().FullName
} catch {
    'HRESULT ' + $_.Exception.HResult.ToString('X8') + ' ' + $_.Exception.Message
}
