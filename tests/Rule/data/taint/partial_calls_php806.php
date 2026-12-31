<?php

namespace Centinela\Examples\Partial;

function select(string $table, string $where): string
{
    return "SELECT * FROM $table WHERE $where";
}

function calls(\PDO $db): void
{
    $x = $_GET['x'];
    $db->query($x |> select('user', ?)); // error: sql
    $db->query('a = 1' |> select('user', ?));
    $db->query($x |> select(where: ?, table: 'user')); // error: sql
    $db->query($x |> select('user', ...)); // error: sql
    $function = select(?, $x);
}
