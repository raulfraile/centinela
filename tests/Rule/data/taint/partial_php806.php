<?php

function partial(mysqli $connection): void
{
    $x = $_GET['x'];
    echo $x |> str_replace('a', 'b', ?); // error: html
    echo 'text' |> str_replace('a', $x, ?); // error: html
    echo 'text' |> str_replace('a', 'b', ?);
    echo $x |> htmlspecialchars(?, ENT_QUOTES);
    echo $x |> substr(?, 0, 5) |> htmlspecialchars(...);
    $x |> mysqli_query($connection, ?); // error: sql
    $x |> mysqli_query($connection, ...); // error: sql
    echo implode(',', $_GET['list'] |> array_map(static fn($y) => $y, ?)); // error: html
    echo implode(',', $_GET['list'] |> array_map(static fn($y) => (int) $y, ?));

    $function = str_replace($x, ?, ?);
    if (preg_match('/^a+$/', ?) && in_array(?, ['a'], true)) {
        echo $x; // error: html
    }
    unserialize(?);
    setcookie('a', ?);
    openssl_encrypt(?, 'aes-256-gcm', ?);
}
