<?php

namespace Centinela\Examples\Pipes;

function quote(string $x): string
{
    return "'".$x."'";
}

function pipes(\PDO $db): void
{
    $x = $_GET['x'];
    $db->query($x |> trim(...)); // error: sql
    $db->query($x |> trim(...) |> strtolower(...)); // error: sql
    $db->query($x |> quote(...)); // error: sql
    $db->query($x |> (fn(string $y): string => 'SELECT '.$y)); // error: sql
    $db->query($x |> strlen(...));
    $db->query($x |> intval(...));
    $x |> $db->query(...); // error: sql
    echo $x |> htmlspecialchars(...);
    echo $x |> trim(...) |> htmlspecialchars(...);
    $x |> shell_exec(...); // error: shell
    'ls' |> shell_exec(...);
    'ls' |> $x; // error: callable

    $function = shell_exec(...);
    echo 'a' |> trim(...);
}
