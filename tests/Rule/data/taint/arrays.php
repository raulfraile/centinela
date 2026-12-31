<?php

namespace Centinela\Examples\Arrays;

function elements(): void
{
    $row = ['a' => $_GET['a'], 'b' => 'fixed'];
    echo $row['a']; // error: html
    echo $row['b'];
    $row['a'] = 'clean';
    echo $row['a'];
    $list = [];
    $list[] = $_GET['x'];
    echo implode(',', $list); // error: html
    [$first, $second] = ['x', $_GET['y']];
    echo $first;
    echo $second; // error: html
    $deep['a']['b'] = $_GET['x'];
    echo $deep['a']['c'];
    echo $deep['a']['b']; // error: html
    $_GET['z'] = (int) $_GET['z'];
    echo $_GET['z'];
}

function filters(\PDO $db, array $filters): void
{
    $db->query('SELECT '.implode(' AND ', array_keys($filters)));
    foreach ($filters as $name => $value) {
        $db->query($name);
    }
}

function filters2(\PDO $db, array $filters): void
{
    $db->query('SELECT '.implode(' AND ', array_keys($filters))); // error: sql
    foreach ($filters as $name => $value) {
        $db->query($name); // error: sql
        $db->query($value); // error: sql
    }
}

function usesFilters(\PDO $db): void
{
    filters($db, ['a = :a' => ['a' => $_GET['a']]]);
    filters2($db, $_GET['filters']);
    $filters = [];
    $filters[$_POST['name']] = 'x';
    $db->query(implode(' ', array_keys($filters))); // error: sql
}

/**
 * @param list<string> $words
 */
function listKeys(\PDO $db, array $words): void
{
    foreach ($words as $i => $word) {
        $db->query('SELECT :w'.$i);
        $db->query($word); // error: sql
    }
}

function usesListKeys(\PDO $db): void
{
    listKeys($db, explode(' ', $_GET['q']));
}
