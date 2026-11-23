<?php
// Posture's pfSense fix planning (src/posture/remediation/pfsense_fix.py): what each target of the
// fixes is now, read-only, by the host's own PHP from /cf/conf/config.xml. The requests arrive in
// $argv[1] as base64 JSON; each is answered in order:
//   rule {n}   the n-th filter rule: its SHA-256 (of its XML), tracker, whether disabled
//   webgui     the protocol, whether a certificate is configured
//   ssh        whether SSH is on, key-only, and how many administrators hold a key
//   snmp       whether SNMP is on, its community is public
// Nothing is written; no secret leaves the host.
$wanted = json_decode(base64_decode($argv[1] ?? ''), true);
$config = @simplexml_load_file('/cf/conf/config.xml');
if (!is_array($wanted) || $config === false) {
    echo json_encode(['v' => 1, 'error' => $config === false ? 'unreadable' : 'no requests']), "\n";
    exit;
}
$rules = [];
foreach ($config->filter->rule as $rule) {
    $rules[] = $rule;
}
$answers = [];
foreach ($wanted as $request) {
    $kind = is_array($request) ? ($request['t'] ?? '') : '';
    if ($kind === 'rule') {
        $n = (int)($request['n'] ?? 0);
        if ($n < 1 || $n > count($rules)) {
            $answers[] = ['ok' => true, 'exists' => false];
            continue;
        }
        $rule = $rules[$n - 1];
        $answers[] = ['ok' => true, 'exists' => true, 'sha256' => hash('sha256', $rule->asXML()),
                      'tracker' => substr((string)$rule->tracker, 0, 32), 'disabled' => isset($rule->disabled)];
    } elseif ($kind === 'webgui') {
        $answers[] = ['ok' => true, 'protocol' => substr((string)$config->system->webgui->protocol, 0, 8),
                      'cert' => trim((string)$config->system->webgui->{'ssl-certref'}) !== '',
                      'port' => substr(trim((string)$config->system->webgui->port), 0, 8),
                      'antilockout' => !isset($config->system->webgui->noantilockout)];
    } elseif ($kind === 'ssh') {
        // administrators as the pfSense check reads them: uid 0, page-all, or a member of a group
        // granting page-all (`all`: every user); those holding a key and allowed to log in
        $admins = [];
        $everyone = false;
        foreach ($config->system->group as $group) {
            $privileges = [];
            foreach ($group->priv as $priv) {
                $privileges[] = (string)$priv;
            }
            if (in_array('page-all', $privileges, true)) {
                $everyone = $everyone || (string)$group->name === 'all';
                foreach ($group->member as $member) {
                    $admins[(string)$member] = true;
                }
            }
        }
        $keys = 0;
        foreach ($config->system->user as $user) {
            $privileges = [];
            foreach ($user->priv as $priv) {
                $privileges[] = (string)$priv;
            }
            $admin = $everyone || (string)$user->uid === '0' || isset($admins[(string)$user->uid])
                || in_array('page-all', $privileges, true);
            if ($admin && trim((string)$user->authorizedkeys) !== '' && !isset($user->disabled)) {
                $keys++;
            }
        }
        $answers[] = ['ok' => true, 'enabled' => (string)$config->system->ssh->enable === 'enabled',
                      'keyonly' => substr((string)$config->system->ssh->sshdkeyonly, 0, 16), 'keys' => $keys];
    } elseif ($kind === 'snmp') {
        $answers[] = ['ok' => true, 'enabled' => isset($config->snmpd->enable),
                      'public' => (string)$config->snmpd->rocommunity === 'public'];
    } else {
        $answers[] = ['ok' => false, 'why' => 'unknown request'];
    }
}
echo json_encode(['v' => 1, 'a' => $answers]), "\n";
