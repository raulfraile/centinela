<?php

namespace Centinela\Examples\Calls;

function identity(string $x): string
{
    return $x;
}

function show(string $x): void
{
    echo $x; // error: html
}

function show2(string $x): void
{
    echo $x;
}

function callers(): void
{
    $dirty = identity($_GET['x']);
    $clean = identity('constant');
    echo $clean;
    echo $dirty; // error: html
    show($_GET['x']);
    show2('fixed');
    show2(htmlspecialchars($_GET['x']));
}

function options(array $options): void
{
    echo $options['a'];
    echo $options['b']; // error: html
}

function callsOptions(): void
{
    options(['a' => 'x', 'b' => $_GET['x']]);
}

function pair(): array
{
    return ['safe' => 1, 'raw' => $_POST['raw']];
}

function usesPair(): void
{
    $pair = pair();
    echo $pair['safe'];
    echo $pair['raw']; // error: html
    ['safe' => $safe, 'raw' => $raw] = pair();
    echo $safe;
    echo $raw; // error: html
}

function fill(?string &$out): void
{
    $out = $_GET['x'];
}

function usesFill(): void
{
    $value = '';
    fill($value);
    echo $value; // error: html
}

function recursive(string $x, int $n): string
{
    return $n > 0 ? recursive($x.'a', $n - 1) : $x;
}

function usesRecursive(): void
{
    echo recursive($_GET['x'], 3); // error: html
    echo recursive('a', 3);
}
