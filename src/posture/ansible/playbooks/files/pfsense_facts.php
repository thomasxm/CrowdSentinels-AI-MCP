<?php
// pfSense configuration facts for posture (src/posture/scanners/pfsense.py), run by the host's own
// PHP (collect_pfsense_config.yml): read-only. The configuration holds password hashes, keys and
// shared secrets: none of them leaves the host. Only facts are printed, as one JSON line: the
// release, the web interface's protocol and anti-lockout, SSH and its logins, SNMP, which accounts
// still accept pfSense's documented factory password (checked here, with the host's own crypt), and
// the WAN rules and port forwards that pass traffic. Reads /cf/conf/config.xml with SimpleXML
// (never pfSense's own config library, which writes a cache) and /etc/version.
const FACTORY_PASSWORD = 'pfsense';  // pragma: allowlist secret (the default pfSense documents for admin)
const MAX_ITEMS = 2000;
const MAX_BCRYPT_COST = 12;  // pfSense writes cost 10; a costlier hash is not tried (said)
const MAX_SHA_ROUNDS = 20000;  // sha512-crypt's default is 5000
const MAX_CRYPT_SECONDS = 60;  // all the factory-password checks together: past it, the rest is not tried (said)
const MAX_ALIAS = 4096;  // characters of one alias's entries
const MAX_ALIASES_TEXT = 524288;  // characters of all port aliases together: past it, the rest is cut (said)
$started = microtime(true);

function text($node, int $limit = 256): string {
    return $node === null ? '' : substr(trim((string)$node), 0, $limit);
}

// the formats pfSense writes, at the costs it writes them: bcrypt, sha-crypt (its rounds read as
// crypt reads them, leading zeros too), md5-crypt and DES. Any other is not tried (said)
function cheap(string $hash): bool {
    if (preg_match('/^\$2[aby]\$([0-9]{2})\$[.\/0-9A-Za-z]{53}$/', $hash, $m)) {
        return (int)$m[1] <= MAX_BCRYPT_COST;
    }
    if (preg_match('/^\$[56]\$(?:rounds=0*([0-9]{1,5})\$|(?!rounds=))[^$]{0,16}\$[.\/0-9A-Za-z]{43,86}$/', $hash, $m)) {
        return !isset($m[1]) || $m[1] === '' || (int)$m[1] <= MAX_SHA_ROUNDS;
    }
    return preg_match('/^\$1\$[^$]{0,8}\$[.\/0-9A-Za-z]{22}$/', $hash) === 1
        || preg_match('/^[.\/0-9A-Za-z]{13}$/', $hash) === 1;
}

// 'yes' when an account accepts the factory password, 'no', or 'unchecked' (a costly hash)
function factory(SimpleXMLElement $user): string {
    global $started;
    $answer = 'no';
    foreach (['bcrypt-hash', 'sha512-hash', 'password'] as $field) {
        $hash = text($user->{$field});
        if ($hash === '') {
            continue;
        }
        if (!cheap($hash) || microtime(true) - $started > MAX_CRYPT_SECONDS) {
            $answer = 'unchecked';
        } elseif (hash_equals($hash, crypt(FACTORY_PASSWORD, $hash))) {
            return 'yes';
        }
    }
    $md5 = text($user->{'md5-hash'});  // pfSense before 2.3: md5() of the password (auth.inc)
    if ($md5 !== '' && hash_equals($md5, md5(FACTORY_PASSWORD))) {
        return 'yes';
    }
    return $answer;
}

// auth.inc is_account_expired (its `if ($expirydate)`: '' and '0' never expire)
function expired(SimpleXMLElement $user): bool {
    $expires = text($user->expires, 32);
    return $expires !== '' && $expires !== '0'
        && strtotime('-1 day') > strtotime(date('m/d/Y', (int)strtotime($expires)));
}

// [the uids whose groups grant page-all, whether the `all` group does (every user's, auth.inc)]
function admin_uids(SimpleXMLElement $system): array {
    $uids = [];
    $everyone = false;
    $groups = 0;
    foreach ($system->group as $group) {
        if (++$groups > MAX_ITEMS) {
            break;
        }
        $privileges = [];
        foreach ($group->priv as $priv) {
            $privileges[] = text($priv, 64);
        }
        if (!in_array('page-all', $privileges, true)) {
            continue;
        }
        $everyone = $everyone || text($group->name, 64) === 'all';
        $members = 0;
        foreach ($group->member as $member) {
            if (++$members > MAX_ITEMS) {
                break;
            }
            $uids[text($member, 16)] = true;
        }
    }
    return [$uids, $everyone];
}

// one port as util.inc is_port reads it: a number, or a service name in the host's own database
function service(string $word): string {
    if ($word === '' || ctype_digit($word)) {
        return $word;
    }
    $number = getservbyname($word, 'tcp') ?: getservbyname($word, 'udp');
    return $number === false ? '' : (string)$number;
}

// a rule's port as filter.inc reads it (is_port_or_range after - becomes :): a port or a range of
// two, with service names as numbers; an alias name kept; anything else as written (pfSense then
// skips the rule)
function port(string $port, array $aliases): string {
    if ($port === '' || isset($aliases[$port])) {
        return $port;
    }
    $parts = explode(':', str_replace('-', ':', $port));
    if (count($parts) > 2) {
        return $port;
    }
    $numbers = array_map('service', $parts);
    return in_array('', $numbers, true) ? $port : implode('-', $numbers);
}

function endpoint($node, array $aliases): array {
    if ($node === null) {
        return ['any' => false, 'network' => '', 'address' => '', 'port' => '', 'not' => false];
    }
    return ['any' => isset($node->any), 'network' => text($node->network, 64), 'address' => text($node->address, 64),
            'port' => port(text($node->port, 32), $aliases), 'not' => isset($node->not)];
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
[$admins, $everyone] = admin_uids($system);
$cut = [];
$aliases = [];  // port aliases (a type with "port" in it, as is_portalias): name => [type, entries]
$names = [];
foreach ($config->aliases->alias as $alias) {
    if (count($names) >= MAX_ITEMS) {
        break;
    }
    $names[text($alias->name, 64)] = true;
}
$text = 0;
foreach ($config->aliases->alias as $alias) {
    $name = text($alias->name, 64);
    if (count($aliases) >= MAX_ITEMS || $name === '' || !preg_match('/port/i', text($alias->type, 32))) {
        continue;
    }
    $entries = text($alias->address, MAX_ALIAS + 1);
    $text += strlen($entries);
    if (strlen($entries) > MAX_ALIAS || $text > MAX_ALIASES_TEXT) {
        $cut['aliases'] = 'aliases';  // once, whatever the count
        continue;
    }
    $words = [];  // a service name as its port (PHP 7.3 and on: pfSense 2.4.5 ships 7.3)
    foreach (preg_split('/\s+/', $entries, -1, PREG_SPLIT_NO_EMPTY) as $word) {
        $words[] = (isset($names[$word]) || strpos($word, ':') !== false) ? $word : (service($word) ?: $word);
    }
    $aliases[$name] = ['type' => text($alias->type, 32), 'entries' => implode(' ', $words)];
}
$users = [];
$started = microtime(true);  // the crypt budget counts from the accounts, whatever came before
foreach ($system->user as $user) {
    if (count($users) >= MAX_ITEMS) {
        $cut[] = 'users';
        break;
    }
    $privileges = [];
    foreach ($user->priv as $priv) {
        $privileges[] = text($priv, 64);
    }
    $uid = text($user->uid, 16);
    $factory = factory($user);
    $users[] = ['name' => text($user->name, 64), 'uid' => $uid, 'disabled' => isset($user->disabled),
                'groups' => text($user->groupname, 128), 'shell' => in_array('user-shell-access', $privileges, true),
                'admin' => $everyone || isset($admins[$uid]) || in_array('page-all', $privileges, true),
                'expired' => expired($user), 'factory' => $factory === 'yes', 'unchecked' => $factory === 'unchecked'];
}
$rules = [];
foreach ($config->filter->rule as $rule) {
    if (count($rules) >= MAX_ITEMS) {
        $cut[] = 'rules';
        break;
    }
    $rules[] = ['interface' => text($rule->interface, 128), 'type' => text($rule->type, 16),
                'disabled' => isset($rule->disabled), 'floating' => isset($rule->floating),
                'floating_value' => text($rule->floating, 8), 'direction' => text($rule->direction, 8),
                'protocol' => text($rule->protocol, 16), 'ipprotocol' => text($rule->ipprotocol, 8),
                'source' => endpoint($rule->source, $aliases), 'destination' => endpoint($rule->destination, $aliases),
                'descr' => text($rule->descr, 64)];
}
$forwards = [];
foreach ($config->nat->rule as $rule) {
    if (count($forwards) >= MAX_ITEMS) {
        $cut[] = 'forwards';
        break;
    }
    $forwards[] = ['interface' => text($rule->interface, 128), 'disabled' => isset($rule->disabled),
                   'protocol' => text($rule->protocol, 16), 'source' => endpoint($rule->source, $aliases),
                   'destination' => endpoint($rule->destination, $aliases), 'target' => text($rule->target, 64),
                   'local_port' => text($rule->{'local-port'}, 32), 'descr' => text($rule->descr, 64)];
}
$interfaces = $config->interfaces;
$version = is_readable('/etc/version') ? substr(trim((string)file_get_contents('/etc/version')), 0, 64) : '';
$answer = json_encode([
    'v' => 1,
    'version' => $version,
    'interfaces' => isset($config->interfaces) ? $interfaces->children()->count() : 0,
    'cut' => array_values($cut),
    'webgui' => ['protocol' => text($system->webgui->protocol), 'port' => text($system->webgui->port),
                 'antilockout' => !isset($system->webgui->noantilockout),
                 'redirect' => !isset($system->webgui->disablehttpredirect)],
    'aliases' => $aliases,
    'ssh' => ['enabled' => text($system->ssh->enable) === 'enabled', 'keyonly' => text($system->ssh->sshdkeyonly),
              'port' => text($system->ssh->port)],
    'snmp' => ['enabled' => isset($config->snmpd->enable), 'public' => text($config->snmpd->rocommunity) === 'public'],
    'wan' => ['blockpriv' => isset($config->interfaces->wan->blockpriv),
              'blockbogons' => isset($config->interfaces->wan->blockbogons)],
    'users' => $users,
    'rules' => $rules,
    'forwards' => $forwards,
], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
   | (defined('JSON_INVALID_UTF8_SUBSTITUTE') ? JSON_INVALID_UTF8_SUBSTITUTE : 0));  // a cut may split a character
echo $answer === false ? json_encode(['v' => 1, 'error' => 'unencodable']) : $answer, "\n";
