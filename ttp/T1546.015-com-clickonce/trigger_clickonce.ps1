$t = [type]::GetTypeFromCLSID([guid]'20FD4E26-8E0F-4F73-A0E0-F27B8C57BE6F')
if ($null -eq $t) { 'NO_TYPE'; exit 2 }
try {
    $o = [Activator]::CreateInstance($t)
    'S_OK ' + $o.GetType().FullName
} catch {
    'HRESULT ' + $_.Exception.HResult.ToString('X8') + ' ' + $_.Exception.Message
}
