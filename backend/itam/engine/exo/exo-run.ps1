# Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
# Exchange Online runner for the platform (engine/exo.js). A FIXED list of operations - never a free-form command. Everything
# comes on stdin as one JSON object (the certificate password included, so it never appears on a command line or in a log):
#   { org, app_id, cert_path, cert_password, op, params }
# Sign-in: app-only with a certificate (Connect-ExchangeOnline -AppId -CertificateFilePath -Organization). The app needs the
# Exchange.ManageAsApp permission and an Exchange role that allows Get-EXOMailbox / Set-Mailbox / Add-MailboxPermission /
# Set-MailboxAutoReplyConfiguration / Get-InboxRule / Disable-InboxRule / Get-AcceptedDomain (e.g. a custom role group with
# "Mail Recipients"), nothing more. Forwarding: inbox rules are DISABLED, never deleted (they stay as evidence).
# READ-ONLY inventory operations (engine/exo-inventory.js, the Microsoft 365 & AD Audit): inv-mailboxes, inv-permissions and
# inv-tenant use Get-* cmdlets ONLY (Get-EXOMailbox, Get-EXORecipient, Get-EXOMailboxPermission, Get-EXORecipientPermission,
# Get-RemoteDomain, Get-HostedOutboundSpamFilterPolicy); a read-only role ("View-Only Recipients" + "View-Only Configuration") is
# enough for them. Bounded: at most params.max mailboxes, permissions read until params.seconds have passed ("N of M read").
# EMAIL SIGNATURES (engine/email-signatures.js; every write after four-eyes approval): sig-get-rules / sig-get-mailboxes READ;
# sig-set-rule creates or updates ONE transport rule whose name starts with ZYB-SIG- (New-TransportRule / Set-TransportRule with
# ApplyHtmlDisclaimer*), sig-remove-rule removes ONE rule and only a ZYB-SIG- one, sig-set-mailboxes sets the Outlook on the web signature
# (Set-MailboxMessageConfiguration -SignatureHTML -AutoAddSignature -AutoAddSignatureOnReply) of at most 50 mailboxes, each read back.
# Roles: "Transport Rules" for the rules, "Mail Recipients" for Set-MailboxMessageConfiguration.
# Output: one JSON line on stdout {ok:true, data} | {ok:false, error}. Requires PowerShell 7 and ExchangeOnlineManagement >= 3.
$ErrorActionPreference = 'Stop'
function Out-Result($obj) { [Console]::Out.WriteLine(($obj | ConvertTo-Json -Depth 6 -Compress)) }
$addr = '^[A-Za-z0-9._%+''-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$'
try {
  $in = [Console]::In.ReadToEnd() | ConvertFrom-Json
  $ops = @('test', 'get-mailbox', 'convert-shared', 'add-fullaccess', 'set-autoreply', 'get-forwarding', 'clear-forwarding', 'disable-inbox-rule', 'inv-mailboxes', 'inv-permissions', 'inv-tenant', 'sig-get-rules', 'sig-set-rule', 'sig-remove-rule', 'sig-get-mailboxes', 'sig-set-mailboxes')
  $invOps = @('inv-mailboxes', 'inv-permissions', 'inv-tenant')
  $sigOps = @('sig-get-rules', 'sig-set-rule', 'sig-remove-rule', 'sig-get-mailboxes', 'sig-set-mailboxes')
  if ($ops -notcontains $in.op) { throw "operation not allowed: $($in.op)" }
  if ($in.org -notmatch '^[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$') { throw 'org must be the tenant domain (contoso.onmicrosoft.com)' }
  if ($in.app_id -notmatch '^[0-9a-fA-F-]{36}$') { throw 'app_id must be a GUID' }
  if (-not (Test-Path -LiteralPath $in.cert_path -PathType Leaf)) { throw 'the certificate file is not on the server' }
  $p = $in.params
  if ($in.op -ne 'test' -and $invOps -notcontains $in.op -and $sigOps -notcontains $in.op) { if ("$($p.identity)" -notmatch $addr) { throw 'identity must be a mailbox address' } }
  if ($in.op -eq 'inv-mailboxes') { if (-not ($p.max -is [long] -or $p.max -is [int]) -or $p.max -lt 1 -or $p.max -gt 50000) { throw 'max must be a whole number 1-50000' } }
  if ($in.op -eq 'inv-permissions') {
    if (-not ($p.seconds -is [long] -or $p.seconds -is [int]) -or $p.seconds -lt 30 -or $p.seconds -gt 1800) { throw 'seconds must be a whole number 30-1800' }
    $ids = @($p.identities); if ($ids.Count -gt 20000) { throw 'at most 20000 identities' }
    foreach ($i in $ids) { if ("$i" -notmatch $addr) { throw 'identities must be mailbox addresses' } }
  }
  # ---- SIG-VALIDATE-BEGIN email signatures: checked again here (engine/exo.js checks first)
  $sigRule = '^ZYB-SIG-[A-Za-z0-9-]{1,60}$'
  $sigAttr = '^(Department|Company|Office|Title|CustomAttribute([1-9]|1[0-5]))$'
  $sigWord = '^[\p{L}\p{N} &._()/''-]{1,64}$'
  function Test-SigHtml($h, $max) {
    $t = "$h"; if ($t.Length -lt 1 -or $t.Length -gt $max) { throw "html must be 1-$max characters" }
    if ($t -match '(?i)<\s*(script|iframe|object|embed|form|style|svg|meta|link|base)\b' -or $t -match '(?i)<[^>]*\son[a-z]+\s*=' -or $t -match '(?i)<[^>]*=\s*["'']?\s*(javascript|vbscript|data)\s*:') { throw 'html is not in the safe subset' }
  }
  function Test-SigScope($sc) {
    if ($null -eq $sc) { return }
    if ("$($sc.type)" -eq 'group') { if ("$($sc.group)" -notmatch $addr) { throw 'scope group must be a group address' } }
    elseif ("$($sc.type)" -eq 'attribute') { if ("$($sc.attribute)" -notmatch $sigAttr) { throw 'scope attribute not allowed' }; $w = @($sc.words); if ($w.Count -lt 1 -or $w.Count -gt 10) { throw 'scope words: 1-10' }; foreach ($x in $w) { if ("$x" -notmatch $sigWord) { throw 'scope word not allowed' } } }
    elseif ("$($sc.type)" -ne 'all') { throw 'scope type must be all, group or attribute' }
  }
  if ($in.op -eq 'sig-set-rule' -or $in.op -eq 'sig-remove-rule') { if ("$($p.name)" -notmatch $sigRule) { throw 'the rule name must start with ZYB-SIG- (the platform touches only its own rules)' } }
  if ($in.op -eq 'sig-set-rule') {
    Test-SigHtml $p.html 5120; Test-SigScope $p.scope
    $ex = @($p.except); if ($ex.Count -gt 40) { throw 'at most 40 exceptions' }; foreach ($e in $ex) { if ("$($e.type)" -eq 'all') { throw 'an exception cannot be everyone' }; Test-SigScope $e }
    if ("$($p.comments)".Length -gt 200) { throw 'comments: at most 200 characters' }
  }
  if ($in.op -eq 'sig-get-mailboxes') { $ids = @($p.identities); if ($ids.Count -lt 1 -or $ids.Count -gt 200) { throw 'identities: 1-200' }; foreach ($i in $ids) { if ("$i" -notmatch $addr) { throw 'identities must be mailbox addresses' } } }
  if ($in.op -eq 'sig-set-mailboxes') {
    $items = @($p.items); if ($items.Count -lt 1 -or $items.Count -gt 50) { throw 'items: 1-50' }
    foreach ($it in $items) { if ("$($it.identity)" -notmatch $addr) { throw 'identity must be a mailbox address' }; Test-SigHtml $it.html 16000 }
    if (-not ($p.pause_ms -is [long] -or $p.pause_ms -is [int]) -or $p.pause_ms -lt 0 -or $p.pause_ms -gt 5000) { throw 'pause_ms must be 0-5000' }
  }
  # ---- SIG-VALIDATE-END
  Import-Module ExchangeOnlineManagement -MinimumVersion 3.0.0 -ErrorAction Stop
  $sec = ConvertTo-SecureString -String "$($in.cert_password)" -AsPlainText -Force
  $in.cert_password = $null
  Connect-ExchangeOnline -AppId $in.app_id -CertificateFilePath $in.cert_path -CertificatePassword $sec -Organization $in.org -ShowBanner:$false -ErrorAction Stop | Out-Null
  try {
    switch ($in.op) {
      'test' { $o = Get-OrganizationConfig | Select-Object -First 1; Out-Result @{ ok = $true; data = @{ organization = "$($o.Name)" } } }
      'get-mailbox' {
        $m = Get-EXOMailbox -Identity $p.identity -Properties RecipientTypeDetails, LitigationHoldEnabled, ArchiveStatus, ForwardingSmtpAddress -ErrorAction SilentlyContinue
        if (-not $m) {
          $r = Get-EXORecipient -Identity $p.identity -ErrorAction SilentlyContinue
          Out-Result @{ ok = $true; data = @{ found = $false; recipient_type = $(if ($r) { "$($r.RecipientTypeDetails)" } else { $null }) } }
        } else {
          Out-Result @{ ok = $true; data = @{ found = $true; type = "$($m.RecipientTypeDetails)"; litigation_hold = [bool]$m.LitigationHoldEnabled; archive = "$($m.ArchiveStatus)"; forwarding = "$($m.ForwardingSmtpAddress)" } }
        }
      }
      'convert-shared' { Set-Mailbox -Identity $p.identity -Type Shared -ErrorAction Stop; $m = Get-EXOMailbox -Identity $p.identity -Properties RecipientTypeDetails; Out-Result @{ ok = $true; data = @{ type = "$($m.RecipientTypeDetails)" } } }
      'add-fullaccess' {
        if ("$($p.user)" -notmatch $addr) { throw 'user must be a mailbox address' }
        Add-MailboxPermission -Identity $p.identity -User $p.user -AccessRights FullAccess -InheritanceType All -AutoMapping $true -Confirm:$false -ErrorAction Stop | Out-Null
        $has = Get-EXOMailboxPermission -Identity $p.identity | Where-Object { $_.User -eq $p.user -and $_.AccessRights -contains 'FullAccess' }
        Out-Result @{ ok = $true; data = @{ granted = [bool]$has } }
      }
      'get-forwarding' {
        $m = Get-EXOMailbox -Identity $p.identity -Properties ForwardingSmtpAddress, ForwardingAddress, DeliverToMailboxAndForward -ErrorAction SilentlyContinue
        if (-not $m) {
          $r = Get-EXORecipient -Identity $p.identity -ErrorAction SilentlyContinue
          Out-Result @{ ok = $true; data = @{ found = $false; recipient_type = $(if ($r) { "$($r.RecipientTypeDetails)" } else { $null }) } }
        } else {
          $fa = ''
          if ($m.ForwardingAddress) { $fr = Get-EXORecipient -Identity "$($m.ForwardingAddress)" -ErrorAction SilentlyContinue; $fa = $(if ($fr) { "$($fr.PrimarySmtpAddress)" } else { "$($m.ForwardingAddress)" }) }
          $rules = @(Get-InboxRule -Mailbox $p.identity -ErrorAction Stop | Where-Object { $_.ForwardTo -or $_.RedirectTo -or $_.ForwardAsAttachmentTo } | Select-Object -First 50 | ForEach-Object {
            @{ id = "$($_.RuleIdentity)"; name = "$($_.Name)"; enabled = [bool]$_.Enabled; targets = @(@($_.ForwardTo) + @($_.RedirectTo) + @($_.ForwardAsAttachmentTo) | Where-Object { $_ } | ForEach-Object { "$_" }) } })
          $dom = @(Get-AcceptedDomain | ForEach-Object { "$($_.DomainName)" })
          Out-Result @{ ok = $true; data = @{ found = $true; smtp = ("$($m.ForwardingSmtpAddress)" -replace '^smtp:', ''); address = $fa; keep_copy = [bool]$m.DeliverToMailboxAndForward; rules = $rules; accepted_domains = $dom } }
        }
      }
      'clear-forwarding' {
        Set-Mailbox -Identity $p.identity -ForwardingSmtpAddress $null -ForwardingAddress $null -DeliverToMailboxAndForward $false -ErrorAction Stop
        $m = Get-EXOMailbox -Identity $p.identity -Properties ForwardingSmtpAddress, ForwardingAddress
        Out-Result @{ ok = $true; data = @{ smtp = "$($m.ForwardingSmtpAddress)"; address = "$($m.ForwardingAddress)" } }
      }
      'disable-inbox-rule' {
        if ("$($p.rule)" -notmatch '^\d{1,20}$') { throw 'rule must be the inbox rule id (digits)' }
        Disable-InboxRule -Mailbox $p.identity -Identity "$($p.rule)" -Confirm:$false -ErrorAction Stop
        $r = Get-InboxRule -Mailbox $p.identity -Identity "$($p.rule)" -ErrorAction Stop
        Out-Result @{ ok = $true; data = @{ enabled = [bool]$r.Enabled } }
      }
      'inv-mailboxes' {
        # current state of every mailbox (READ-ONLY); AccountDisabled is asked for where the module offers it
        $props = @('RecipientTypeDetails', 'ForwardingSmtpAddress', 'ForwardingAddress', 'DeliverToMailboxAndForward', 'GrantSendOnBehalfTo', 'HiddenFromAddressListsEnabled', 'AuditEnabled', 'WhenCreated', 'ArchiveStatus', 'AccountDisabled')
        $noAccountDisabled = $false
        try { $all = @(Get-EXOMailbox -ResultSize $p.max -Properties $props -ErrorAction Stop) }
        catch { $noAccountDisabled = $true; $all = @(Get-EXOMailbox -ResultSize $p.max -Properties ($props | Where-Object { $_ -ne 'AccountDisabled' }) -ErrorAction Stop) }
        $cache = @{}
        function Resolve-Rcpt($id) {
          $k = "$id"; if (-not $k) { return $null }
          if ($cache.ContainsKey($k)) { return $cache[$k] }
          $r = $null
          if ($cache.Count -lt 2000) { $x = Get-EXORecipient -Identity $k -ErrorAction SilentlyContinue; if ($x) { $r = @{ address = "$($x.PrimarySmtpAddress)"; type = "$($x.RecipientTypeDetails)" } } else { $r = @{ address = ''; type = 'not-found' } } }
          $cache[$k] = $r; return $r
        }
        $rows = @($all | ForEach-Object {
          $fa = $null; if ($_.ForwardingAddress) { $fa = Resolve-Rcpt $_.ForwardingAddress; if ($fa) { $fa.raw = "$($_.ForwardingAddress)" } }
          $sob = @(@($_.GrantSendOnBehalfTo) | Where-Object { $_ } | Select-Object -First 50 | ForEach-Object { $r = Resolve-Rcpt $_; @{ raw = "$_"; address = $(if ($r) { $r.address } else { '' }); type = $(if ($r) { $r.type } else { 'unresolved' }) } })
          @{ upn = "$($_.UserPrincipalName)"; address = "$($_.PrimarySmtpAddress)"; name = "$($_.DisplayName)"; type = "$($_.RecipientTypeDetails)"
             fwd_smtp = ("$($_.ForwardingSmtpAddress)" -replace '^smtp:', ''); fwd = $fa; keep_copy = [bool]$_.DeliverToMailboxAndForward; send_on_behalf = $sob
             hidden = [bool]$_.HiddenFromAddressListsEnabled; audit = [bool]$_.AuditEnabled; created = $(if ($_.WhenCreated) { ([datetime]$_.WhenCreated).ToUniversalTime().ToString('o') } else { $null })
             archive = "$($_.ArchiveStatus)"; disabled = $(if ($noAccountDisabled -or $null -eq $_.AccountDisabled) { $null } else { [bool]$_.AccountDisabled }) } })
        Out-Result @{ ok = $true; data = @{ mailboxes = $rows; count = $rows.Count; capped = ($rows.Count -ge $p.max); account_disabled_read = (-not $noAccountDisabled) } }
      }
      'inv-permissions' {
        # FullAccess (not inherited; NT AUTHORITY and bare SIDs left out) and SendAs per mailbox, until the deadline (READ-ONLY)
        $deadline = (Get-Date).AddSeconds($p.seconds); $items = @(); $read = 0; $errs = 0
        foreach ($id in $ids) {
          if ((Get-Date) -gt $deadline) { break }
          try {
            Get-EXOMailboxPermission -Identity "$id" -ErrorAction Stop | Where-Object { -not $_.IsInherited -and -not $_.Deny -and ("$($_.AccessRights)" -match 'FullAccess') -and "$($_.User)" -notmatch '^(NT AUTHORITY\\|S-1-5-)' } | ForEach-Object { $items += @{ mailbox = "$id"; user = "$($_.User)"; right = 'FullAccess' } }
            Get-EXORecipientPermission -Identity "$id" -AccessRights SendAs -ErrorAction Stop | Where-Object { -not $_.IsInherited -and "$($_.AccessControlType)" -ne 'Deny' -and "$($_.Trustee)" -notmatch '^(NT AUTHORITY\\|S-1-5-)' } | ForEach-Object { $items += @{ mailbox = "$id"; user = "$($_.Trustee)"; right = 'SendAs' } }
            $read++
          } catch { $errs++ }
        }
        Out-Result @{ ok = $true; data = @{ items = $items; read = $read; total = $ids.Count; failed = $errs } }
      }
      'inv-tenant' {
        # is forwarding outside the tenant allowed at all? (READ-ONLY; each part is optional for the role)
        $rd = $null; $sp = $null
        try { $rd = @(Get-RemoteDomain -ErrorAction Stop | ForEach-Object { @{ domain = "$($_.DomainName)"; auto_forward = [bool]$_.AutoForwardEnabled } }) } catch { $rd = $null }
        try { $sp = @(Get-HostedOutboundSpamFilterPolicy -ErrorAction Stop | ForEach-Object { @{ name = "$($_.Name)"; mode = "$($_.AutoForwardingMode)"; default = [bool]$_.IsDefault } }) } catch { $sp = $null }
        Out-Result @{ ok = $true; data = @{ remote_domains = $rd; outbound_policies = $sp } }
      }
      # ---- SIG-BEGIN email signatures (engine/email-signatures.js). Only ZYB-SIG- transport rules are written or removed.
      'sig-get-rules' {
        # READ: the platform's rules in full; every other rule by name, state and whether it copies / redirects mail (a SOC signal)
        $all = @(Get-TransportRule -ResultSize Unlimited -ErrorAction Stop)
        $ours = @($all | Where-Object { "$($_.Name)" -like 'ZYB-SIG-*' } | ForEach-Object {
          @{ name = "$($_.Name)"; state = "$($_.State)"; mode = "$($_.Mode)"; priority = [int]$_.Priority; html = "$($_.ApplyHtmlDisclaimerText)"; location = "$($_.ApplyHtmlDisclaimerLocation)"; fallback = "$($_.ApplyHtmlDisclaimerFallbackAction)"
             from_member_of = @(@($_.FromMemberOf) | ForEach-Object { "$_" }); sender_words = @(@($_.SenderADAttributeContainsWords) | ForEach-Object { "$_" }); changed = $(if ($_.WhenChanged) { ([datetime]$_.WhenChanged).ToUniversalTime().ToString('o') } else { $null }) } })
        $others = @($all | Where-Object { "$($_.Name)" -notlike 'ZYB-SIG-*' } | Select-Object -First 500 | ForEach-Object {
          @{ name = "$($_.Name)"; state = "$($_.State)"; changed = $(if ($_.WhenChanged) { ([datetime]$_.WhenChanged).ToUniversalTime().ToString('o') } else { $null }); redirects = [bool]($_.RedirectMessageTo -or $_.BlindCopyTo -or $_.AddToRecipients -or $_.CopyTo -or $_.AddManagerAsRecipientType) } })
        Out-Result @{ ok = $true; data = @{ rules = $ours; others = $others; total = $all.Count } }
      }
      'sig-set-rule' {
        $a = @{ ApplyHtmlDisclaimerLocation = 'Append'; ApplyHtmlDisclaimerText = "$($p.html)"; ApplyHtmlDisclaimerFallbackAction = 'Wrap'; Mode = 'Enforce'; FromScope = 'InOrganization'; Comments = "$($p.comments)" }
        $a.FromMemberOf = $null; $a.SenderADAttributeContainsWords = $null
        if ("$($p.scope.type)" -eq 'group') { $a.FromMemberOf = @("$($p.scope.group)") }
        if ("$($p.scope.type)" -eq 'attribute') { $a.SenderADAttributeContainsWords = @("$($p.scope.attribute):" + (@($p.scope.words) -join ',')) }
        $eg = @(@($p.except) | Where-Object { "$($_.type)" -eq 'group' } | ForEach-Object { "$($_.group)" })
        $ea = @(@($p.except) | Where-Object { "$($_.type)" -eq 'attribute' } | ForEach-Object { "$($_.attribute):" + (@($_.words) -join ',') })
        $a.ExceptIfFromMemberOf = $(if ($eg.Count) { $eg } else { $null }); $a.ExceptIfSenderADAttributeContainsWords = $(if ($ea.Count) { $ea } else { $null })
        $a.ExceptIfSubjectContainsWords = $(if ($p.except_replies -eq $true) { @('RE:', 'FW:', 'FWD:') } else { $null })
        $had = Get-TransportRule -Identity "$($p.name)" -ErrorAction SilentlyContinue
        if ($had) { Set-TransportRule -Identity "$($p.name)" @a -ErrorAction Stop }
        else { foreach ($k in @($a.Keys)) { if ($null -eq $a[$k]) { $a.Remove($k) } }; New-TransportRule -Name "$($p.name)" @a -ErrorAction Stop | Out-Null }
        $r = Get-TransportRule -Identity "$($p.name)" -ErrorAction Stop
        Out-Result @{ ok = $true; data = @{ created = (-not $had); name = "$($r.Name)"; state = "$($r.State)"; mode = "$($r.Mode)"; html = "$($r.ApplyHtmlDisclaimerText)"; location = "$($r.ApplyHtmlDisclaimerLocation)"; fallback = "$($r.ApplyHtmlDisclaimerFallbackAction)" } }
      }
      'sig-remove-rule' {
        # only the platform's own rule: the name was checked against ^ZYB-SIG- above and is checked again on what Exchange returns
        $r = Get-TransportRule -Identity "$($p.name)" -ErrorAction SilentlyContinue
        if (-not $r) { Out-Result @{ ok = $true; data = @{ removed = $false; gone = $true } } }
        else {
          if ("$($r.Name)" -notmatch $sigRule) { throw 'refused: not a ZYB-SIG- rule' }
          Remove-TransportRule -Identity "$($r.Name)" -Confirm:$false -ErrorAction Stop
          $left = Get-TransportRule -Identity "$($p.name)" -ErrorAction SilentlyContinue
          Out-Result @{ ok = $true; data = @{ removed = $true; gone = (-not $left) } }
        }
      }
      'sig-get-mailboxes' {
        $rows = @(foreach ($i in $ids) { try { $c = Get-MailboxMessageConfiguration -Identity "$i" -ErrorAction Stop; @{ identity = "$i"; ok = $true; html = "$($c.SignatureHtml)"; auto_add = [bool]$c.AutoAddSignature; auto_reply = [bool]$c.AutoAddSignatureOnReply } } catch { @{ identity = "$i"; ok = $false; error = ("$($_.Exception.Message)" -replace '\s+', ' ').Substring(0, [Math]::Min(200, ("$($_.Exception.Message)" -replace '\s+', ' ').Length)) } } })
        Out-Result @{ ok = $true; data = @{ items = $rows } }
      }
      'sig-set-mailboxes' {
        $t0 = Get-Date; $n = 0
        $rows = @(foreach ($it in $items) {
          if ($n -gt 0 -and $p.pause_ms -gt 0) { Start-Sleep -Milliseconds $p.pause_ms }; $n++
          try {
            Set-MailboxMessageConfiguration -Identity "$($it.identity)" -SignatureHTML "$($it.html)" -AutoAddSignature $true -AutoAddSignatureOnReply $true -ErrorAction Stop
            $c = Get-MailboxMessageConfiguration -Identity "$($it.identity)" -ErrorAction Stop
            @{ identity = "$($it.identity)"; ok = $true; html = "$($c.SignatureHtml)"; auto_add = [bool]$c.AutoAddSignature; auto_reply = [bool]$c.AutoAddSignatureOnReply }
          } catch { @{ identity = "$($it.identity)"; ok = $false; error = ("$($_.Exception.Message)" -replace '\s+', ' ').Substring(0, [Math]::Min(200, ("$($_.Exception.Message)" -replace '\s+', ' ').Length)) } }
        })
        Out-Result @{ ok = $true; data = @{ items = $rows; seconds = [int]((Get-Date) - $t0).TotalSeconds } }
      }
      # ---- SIG-END
      'set-autoreply' {
        $msg = "$($p.message)"; if ($msg.Length -lt 5 -or $msg.Length -gt 2000) { throw 'message must be 5-2000 characters' }
        Set-MailboxAutoReplyConfiguration -Identity $p.identity -AutoReplyState Enabled -InternalMessage $msg -ExternalMessage $msg -ExternalAudience All -ErrorAction Stop
        Out-Result @{ ok = $true; data = @{ autoreply = 'enabled' } }
      }
    }
  } finally { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null }
} catch { Out-Result @{ ok = $false; error = ("$($_.Exception.Message)" -replace '\s+', ' ').Substring(0, [Math]::Min(300, ("$($_.Exception.Message)" -replace '\s+', ' ').Length)) } }
