$base = "http://127.0.0.1:8080/networks"
function key { $b = New-Object byte[] 32; (New-Object Random).NextBytes($b); [Convert]::ToBase64String($b) }
function send($url, $body) { Invoke-RestMethod -Method Post -Uri $url -ContentType "application/json" -Body ($body | ConvertTo-Json) }
function expect($code, $body) {
  try { send "$base/$($n.network_id)/join" $body | Out-Null; "got 200, expected $code" }
  catch { "got $($_.Exception.Response.StatusCode.value__), expected $code" }
}
$n = send $base @{name="LAN"; password="secret123"; max=2; device="A"; public_key=(key)}
"Created network $($n.network_id)"
expect 401 @{password="wrongpass"; device="B"; public_key=(key)}
expect 200 @{password="secret123"; device="B"; public_key=(key)}
expect 409 @{password="secret123"; device="C"; public_key=(key)}
