<?php

namespace Centinela\Examples\Cookie;

use Symfony\Component\HttpFoundation\Cookie;

function cookies(string $value, array $options): void
{
    setcookie('a', $value); // error: cookie
    setcookie('a', $value, 0, '/', '', true, true); // error: cookie
    setcookie('a', $value, ['secure' => true, 'httponly' => true]); // error: cookie
    setcookie('a', $value, ['secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
    setcookie('a', $value, ['secure' => true, 'httponly' => true, 'samesite' => '']); // error: cookie
    setcookie('a', $value, ['secure' => true, 'httponly' => true, 'samesite' => null]); // error: cookie
    setcookie('a', $value, $options);
    setcookie('a', '', 1);
    Cookie::create('a', $value);
    new Cookie('a', $value, 0, '/', null, false); // error: cookie
    Cookie::create('a')->withHttpOnly(false); // error: cookie
    Cookie::create('a')->withSecure();
}
