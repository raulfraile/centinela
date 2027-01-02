<?php

namespace Centinela\Examples\Php;

function guards(string $base): void
{
    $name = $_GET['name'];
    if (preg_match('/^[a-z0-9_]+$/', $name)) {
        include 'pages/'.$name.'.php';
    }
    if (preg_match('/[a-z]+/', $name)) {
        include 'pages/'.$name.'.php'; // error: include
    }
    if (preg_match('/^.+$/', $name)) {
        include 'pages/'.$name.'.php'; // error: include
    }
    if (preg_match('/^a|b$/', $name)) {
        include 'pages/'.$name.'.php'; // error: include
    }
    if (1 !== preg_match('/^(?:a|b)$/', $name)) {
        return;
    }
    include 'pages/'.$name.'.php';
}

final class Pages
{
    private const ALLOWED = ['a' => 1, 'b' => 2];

    public function show(): void
    {
        $page = $_GET['page'];
        if (!isset(self::ALLOWED[$page])) {
            throw new \Exception();
        }
        include $page;
    }

    public function show2(): void
    {
        $page = \array_key_exists($_GET['page'], self::ALLOWED) ? $_GET['page'] : 'a';
        include $page;
    }
}

function files(): void
{
    file_get_contents('/data/'.$_GET['file']); // error: path
    file_get_contents('/data/'.basename($_GET['file']));
    $path = realpath('/data/'.$_GET['file']);
    if (0 !== strpos($path, '/data/')) {
        return;
    }
    readfile($path);
    move_uploaded_file($_FILES['x']['tmp_name'], '/data/'.$_FILES['x']['name']); // error: path
}

function realpathIsNeeded(): void
{
    $path = '/data/'.$_GET['file'];
    if (0 === strpos($path, '/data/')) {
        readfile($path); // error: path
    }
}

function archive(\ZipArchive $zip): void
{
    for ($i = 0; $i < $zip->numFiles; ++$i) {
        $name = $zip->getNameIndex($i);
        file_put_contents('/data/'.$name, 'x'); // error: archive
        if (false !== strpos($name, '..')) {
            continue;
        }
        file_put_contents('/data/'.$name, 'x');
    }
}

function formats(\PDO $db): void
{
    $db->query(sprintf('SELECT %d', $_GET['id']));
    $db->query(sprintf('SELECT %d, %s', $_GET['id'], 'x'));
    $db->query(sprintf('SELECT %s', $_GET['id'])); // error: sql
    $db->query(sprintf('SELECT %2$d, %1$s', $_GET['id'], $_GET['x'])); // error: sql
}

function headers(): void
{
    header('Location: /users/'.$_GET['id']);
    header('Location: '.$_GET['url']); // error: redirect
    header('X-Name: '.$_GET['url']);
}

function json(): void
{
    header('Content-Type: application/json');
    echo $_GET['x'];
}

function server(): void
{
    echo $_SERVER['SERVER_NAME'];
    echo $_SERVER['DOCUMENT_ROOT'];
    echo $_SERVER['REQUEST_URI']; // error: html
}

function others(): void
{
    unserialize($_COOKIE['x']); // error: unserialize
    $function = $_GET['f'];
    $function(); // error: callable
    eval($_GET['x']); // error: eval
    `ls {$_GET['x']}`; // error: shell
    print $_GET['x']; // error: html
    call_user_func($_GET['f']); // error: callable
    parse_str($_SERVER['QUERY_STRING'], $query);
    echo $query['x']; // error: html
    exit($_GET['x']); // error: html
}

function structures(string $kind): void
{
    switch ($kind) {
        case 'a':
            $x = $_GET['x'];
            break;
        default:
            $x = 'x';
    }
    echo $x; // error: html
    while (true) {
        $y = $_GET['y'];
        if ($y) {
            break;
        }
    }
    echo $y; // error: html
    do {
        $z = $_GET['z'];
    } while (!ctype_alnum($z));
    echo $z;
    try {
        $w = $_GET['w'];
        throw new \Exception();
    } catch (\Exception $e) {
        echo $w; // error: html
        $w = '';
    } finally {
        echo 'x';
    }
    echo $w;
}

function sign(string $x): string
{
    return hash_hmac('sha256', $x, 'key');
}

function timing(string $given, string $x): bool
{
    $expected = 'sha256='.hash_hmac('sha256', $x, 'key');
    if ($given === $expected) { // error: timing
        return true;
    }
    if (hash_equals($expected, $given) || $given === $x) {
        return true;
    }

    return sign($x) == $given; // error: timing
}

function escaped(\mysqli $db): void
{
    $id = $db->real_escape_string($_GET['id']);
    $db->query("SELECT * FROM t WHERE id = '$id'");
    $db->query("SELECT * FROM t WHERE id LIKE '%$id%' AND x = 1");
    $db->query('SELECT * FROM t WHERE id = "'.$id.'"');
    $db->query("SELECT * FROM t WHERE id = $id"); // error: sql
    $db->query("SELECT * FROM t WHERE a = 'x' AND id = ".$id); // error: sql
    $id = mysqli_real_escape_string($db, $_GET['id']);
    $db->query("SELECT * FROM t WHERE id = '$id'");
    $db->query("SELECT * FROM t WHERE id = $id"); // error: sql
}

function extensions(): void
{
    $extension = $_GET['extension'];
    if (in_array(strtolower($extension), ['jpg', 'png'], true)) {
        unlink('/data/x.'.$extension);
    }
    if (strtolower($extension) == 'jpg' || strtolower($extension) == 'png') {
        unlink('/data/x.'.$extension);
    }
    if ($extension == 'jpg' || $_GET['force']) {
        unlink('/data/x.'.$extension); // error: path
    }
    if (!(strtolower($extension) === 'jpg') && $_GET['force']) {
        unlink('/data/x.'.$extension); // error: path
    }
}

function find(string $name): string
{
    $path = '/data/'.$name;
    if ($name !== basename($name) || !is_file($path)) {
        throw new \Exception();
    }

    return $path;
}

function findWithout(string $name): string
{
    $path = '/data/'.$name;
    if ($name !== trim($name) || !is_file($path)) {
        throw new \Exception();
    }

    return $path;
}

function part(): void
{
    $part = substr($_GET['x'], 0, 3);
    if ($part === 'abc') {
        unlink('/data/'.$part);
        unlink('/data/'.$_GET['x']); // error: path
    }
}

function resolve(string $root, string $path, array $known): ?string
{
    $real = realpath($root.'/'.$path);
    $base = realpath($root);

    return 0 === strpos($real, $base.'/') ? $real : null;
}

function known(string $path, array $known): ?string
{
    return in_array($path, $known, true) ? $path : null;
}

function usesFind(): void
{
    unlink(find($_GET['x']));
    unlink(findWithout($_GET['x'])); // error: path
    unlink(resolve('/data', $_GET['x'], []));
    unlink(known($_GET['x'], ['a']));
    unlink(known($_GET['x'], $_GET['list']));
}

function comparesWithNull(string $x): bool
{
    return null === sign($x) || '' === sign($x);
}

function mails(string $to): void
{
    mail($to, $_GET['subject'], $_GET['text'], [], '-f'.$_GET['from']); // error: shell
    mail($to, $_GET['subject'], $_GET['text'], [], '-fme@example.com');
    exec(escapeshellcmd('ls '.$_GET['options'])); // error: shell
}

function filters(string $filter): void
{
    $x = $_GET['x'];
    echo filter_var($x, FILTER_VALIDATE_INT);
    echo filter_var($x, FILTER_VALIDATE_IP);
    get_headers('http://'.filter_var($x, FILTER_VALIDATE_IP)); // error: url
    echo filter_var($x, FILTER_SANITIZE_SPECIAL_CHARS);
    exec(filter_var($x, FILTER_SANITIZE_SPECIAL_CHARS)); // error: shell
    echo filter_var($x, FILTER_VALIDATE_EMAIL); // error: html
    echo filter_var($x); // error: html
    echo filter_input(INPUT_GET, 'x', FILTER_VALIDATE_IP);
    echo filter_input(INPUT_GET, 'x'); // error: html
}

function groups(): void
{
    if (preg_match('#^/icons/([a-z0-9.-]+)/(\d+)/(.*)$#', $_GET['x'], $match)) {
        unlink('/data/'.$match[1]);
        get_headers('https://'.$match[1]); // error: url
        echo $match[2];
        echo $match[3]; // error: html
        echo $match[0]; // error: html
    }
    preg_match('/(?<name>\w+)(?:x)=(?P<value>[^;]+)([^)]+)/', $_GET['x'], $match);
    echo $match['name'];
    echo $match[1];
    echo $match['value']; // error: html
    echo $match[2]; // error: html
    echo $match[3]; // error: html
    preg_match($_GET['pattern'], $_GET['x'], $match);
    echo $match[1]; // error: html
}

function environment(string $name): string
{
    return $_SERVER[$name] ?? $_ENV[$name] ?? '';
}

function serverPart(array $server): void
{
    echo $server['DOCUMENT_ROOT'];
    echo $server['HTTP_HOST']; // error: html
    foreach ($server as $value) {
        echo $value; // error: html
    }
}

function usesServer(): void
{
    unlink(environment('DATA').'/x');
    serverPart($_SERVER);
}

function token(string $key): string
{
    return base64_encode('{"version": 1}').'.'.hash_hmac('sha256', 'text', $key);
}

function claims(string $token, int $version): bool
{
    $data = json_decode(base64_decode(explode('.', $token)[0]), true);

    return $data['version'] === $version;
}

function usesClaims(): bool
{
    return claims(token('a'), 1);
}

function copies(): void
{
    unserialize(serialize($_GET['x']));
    unserialize($_GET['x']); // error: unserialize
}

function classes(): void
{
    $name = $_GET['name'];
    if (preg_match('/^[[:print:]]+$/', $name)) {
        include 'pages/'.$name.'.php'; // error: include
    }
    if (preg_match('/^[[:^digit:]]+$/', $name)) {
        include 'pages/'.$name.'.php'; // error: include
    }
    if (preg_match('/^\N+$/', $name)) {
        include 'pages/'.$name.'.php'; // error: include
    }
    if (preg_match('/^\X+$/', $name)) {
        include 'pages/'.$name.'.php'; // error: include
    }
    if (preg_match('/^\H+$/', $name)) {
        include 'pages/'.$name.'.php'; // error: include
    }
    if (preg_match('/^\PL+$/', $name)) {
        include 'pages/'.$name.'.php'; // error: include
    }
    if (preg_match('/^\p{Any}+$/u', $name)) {
        include 'pages/'.$name.'.php'; // error: include
    }
    if (preg_match('/^[\p{L}\p{P}]+$/u', $name)) {
        include 'pages/'.$name.'.php'; // error: include
    }
    if (preg_match('/^\pS+$/u', $name)) {
        include 'pages/'.$name.'.php'; // error: include
    }
    if (preg_match('/^\p{Common}+$/u', $name)) {
        include 'pages/'.$name.'.php'; // error: include
    }
    if (preg_match('/^[[:alnum:]_]+$/', $name)) {
        include 'pages/'.$name.'.php';
    }
    if (preg_match('/^\p{L}+$/u', $name)) {
        include 'pages/'.$name.'.php';
    }
}

function chosenType(): void
{
    header('Content-Type: '.$_GET['type']);
    echo $_GET['x']; // error: html
}

function chosenSubtype(): void
{
    header('Content-Type: image/'.$_GET['extension']);
    echo $_GET['x']; // error: html
}

function chosenCharset(): void
{
    header('Content-Type: text/plain; charset='.$_GET['charset']); // "x, text/html" is another type
    echo $_GET['x']; // error: html
}

function configuredType(string $type): void
{
    header('Content-Type: '.$type);
    echo $_GET['x'];
}

function escapedQuotes(\PDO $db): void
{
    $id = addslashes($_GET['id']);
    $db->query("SELECT * FROM t WHERE a = 'it\'s' AND b = $id"); // error: sql
    $db->query("SELECT * FROM t WHERE a = 'it\'s' AND b = ".$id); // error: sql
    $db->query("SELECT * FROM t WHERE a = 'it\'s $id'");
    $db->query("SELECT * FROM t WHERE a LIKE '%\%' ESCAPE '\' AND b = $id"); // error: sql
}
