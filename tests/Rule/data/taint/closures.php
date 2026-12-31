<?php

namespace Centinela\Examples\Closures;

function closures(): void
{
    $x = $_GET['x'];
    $show = function (string $y) use ($x): void {
        echo $y; // error: html
        echo $x; // error: html
    };
    $show($_GET['y']);
    $safe = function (string $x): void {
        echo $x;
    };
    $safe('fixed');
    echo implode('', array_map(fn ($v) => htmlspecialchars($v), $_GET['list']));
    echo implode('', array_map(fn ($v) => trim($v), $_GET['list'])); // error: html
}
