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
