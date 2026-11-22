<?php
// pfSense configuration facts for posture (src/posture/scanners/pfsense.py), run by the host's own
// PHP (collect_pfsense_config.yml): read-only. The configuration holds password hashes, keys and
// shared secrets: none of them leaves the host. Only facts are printed, as one JSON line: the
// release, the web interface's protocol and anti-lockout, SSH and its logins, SNMP, which accounts
// still accept pfSense's documented factory password (checked here, with the host's own crypt), and
// the WAN rules and port forwards that pass traffic. Reads /cf/conf/config.xml with SimpleXML
// (never pfSense's own config library, which writes a cache) and /etc/version.
const FACTORY_PASSWORD = 'pfsense';  // the default pfSense documents for its admin account
const MAX_ITEMS = 2000;

function text($node): string {
    return $node === null ? '' : substr(trim((string)$node), 0, 256);
}

function factory(SimpleXMLElement $user): bool {
    foreach (['bcrypt-hash', 'sha512-hash', 'password'] as $field) {
        $hash = text($user->{$field});
        if ($hash !== '' && hash_equals($hash, crypt(FACTORY_PASSWORD, $hash))) {
            return true;
        }
    }
    return false;
}

function endpoint($node): array {
    if ($node === null) {
        return ['any' => false, 'network' => '', 'address' => '', 'port' => '', 'not' => false];
    }
    return ['any' => isset($node->any), 'network' => text($node->network), 'address' => text($node->address),
            'port' => text($node->port), 'not' => isset($node->not)];
}

if (!function_exists('simplexml_load_file')) {
    echo json_encode(['v' => 1, 'error' => 'no simplexml']), "\n";
    exit(0);
}
$path = '/cf/conf/config.xml';
if (!is_readable($path)) {
    echo json_encode(['v' => 1, 'error' => 'unreadable']), "\n";
    exit(0);
}
libxml_use_internal_errors(true);
$config = simplexml_load_file($path, 'SimpleXMLElement', LIBXML_NONET);
if ($config === false) {
    echo json_encode(['v' => 1, 'error' => 'unparsable']), "\n";
    exit(0);
}
$system = $config->system;
$users = [];
foreach ($system->user as $user) {
    if (count($users) >= MAX_ITEMS) {
        break;
    }
    $privileges = [];
    foreach ($user->priv as $priv) {
        $privileges[] = text($priv);
    }
    $users[] = ['name' => text($user->name), 'uid' => text($user->uid), 'disabled' => isset($user->disabled),
                'groups' => text($user->groupname), 'shell' => in_array('user-shell-access', $privileges, true),
                'factory' => factory($user)];
}
$rules = [];
foreach ($config->filter->rule as $rule) {
    if (count($rules) >= MAX_ITEMS) {
        break;
    }
    $rules[] = ['interface' => text($rule->interface), 'type' => text($rule->type), 'disabled' => isset($rule->disabled),
                'floating' => isset($rule->floating), 'protocol' => text($rule->protocol),
                'ipprotocol' => text($rule->ipprotocol), 'source' => endpoint($rule->source),
                'destination' => endpoint($rule->destination), 'descr' => text($rule->descr)];
}
$forwards = [];
foreach ($config->nat->rule as $rule) {
    if (count($forwards) >= MAX_ITEMS) {
        break;
    }
    $forwards[] = ['interface' => text($rule->interface), 'disabled' => isset($rule->disabled),
                   'protocol' => text($rule->protocol), 'source' => endpoint($rule->source),
                   'destination' => endpoint($rule->destination), 'target' => text($rule->target),
                   'local_port' => text($rule->{'local-port'}), 'descr' => text($rule->descr)];
}
$version = is_readable('/etc/version') ? substr(trim((string)file_get_contents('/etc/version')), 0, 64) : '';
echo json_encode([
    'v' => 1,
    'version' => $version,
    'webgui' => ['protocol' => text($system->webgui->protocol), 'port' => text($system->webgui->port),
                 'antilockout' => !isset($system->webgui->noantilockout)],
    'ssh' => ['enabled' => text($system->ssh->enable) === 'enabled', 'keyonly' => text($system->ssh->sshdkeyonly),
              'port' => text($system->ssh->port)],
    'snmp' => ['enabled' => isset($config->snmpd->enable), 'public' => text($config->snmpd->rocommunity) === 'public'],
    'wan' => ['blockpriv' => isset($config->interfaces->wan->blockpriv),
              'blockbogons' => isset($config->interfaces->wan->blockbogons)],
    'users' => $users,
    'rules' => $rules,
    'forwards' => $forwards,
], JSON_UNESCAPED_SLASHES), "\n";
