<?php

namespace Centinela\Examples\Flow;

function direct(\PDO $db): void
{
    $id = $_GET['id'];
    $db->query("SELECT * FROM t WHERE id = $id"); // error: sql
    $id = 'fixed';
    $db->query("SELECT * FROM t WHERE id = $id");
}

function overwrittenInOneBranch(\PDO $db, bool $x): void
{
    $id = $_GET['id'];
    if ($x) {
        $id = '1';
        $db->query('SELECT '.$id);
    }
    $db->query('SELECT '.$id); // error: sql
}

function overwrittenInBoth(\PDO $db, bool $x): void
{
    $id = $_GET['id'];
    if ($x) {
        $id = '1';
    } else {
        $id = $db->quote($id);
    }
    $db->query('SELECT '.$id);
}

function leaves(\PDO $db): void
{
    $id = $_GET['id'];
    if (!in_array($id, ['a', 'b'], true)) {
        return;
    }
    $db->query('SELECT '.$id);
}

function numbers(\PDO $db): void
{
    $db->query('SELECT '.(int) $_GET['id']);
    $db->query('SELECT '.($_GET['a'] + 1));
    $id = $_GET['id'];
    if (is_numeric($id)) {
        $db->query('SELECT '.$id);
    }
}

function loop(\PDO $db): void
{
    $sql = '';
    $part = '';
    for ($i = 0; $i < 3; ++$i) {
        $sql .= $part;
        $part = $_GET['x'];
    }
    $db->query($sql); // error: sql
}

function nested(\PDO $db): void
{
    foreach ($_GET['ids'] as $id) {
        if ($id === '') {
            continue;
        }
        try {
            $db->query('SELECT '.$id); // error: sql
        } catch (\Exception $e) {
            echo $id; // error: html
        }
    }
}

function wrongSanitizer(): void
{
    exec(htmlspecialchars($_GET['x'])); // error: shell
    exec('ls '.escapeshellarg($_GET['x']));
}
