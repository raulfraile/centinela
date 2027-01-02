<?php

namespace Centinela\Examples\Cipher;

function ciphers(string $text, string $key, string $method, bool $old): void
{
    $iv = random_bytes(16);
    openssl_encrypt($text, 'aes-256-ecb', $key); // error: weakCipher
    openssl_encrypt($text, 'DES-CBC', $key, 0, $iv); // error: weakCipher
    openssl_decrypt($text, 'rc4', $key); // error: weakCipher
    openssl_encrypt($text, 'aes-256-cbc', $key, 0, $iv);
    openssl_encrypt($text, $method, $key, 0, $iv);
    openssl_encrypt($text, 'aes-256-cbc', $key); // error: staticIv
    openssl_encrypt($text, 'aes-256-cbc', $key, 0, '1234567890123456'); // error: staticIv
    openssl_encrypt($text, 'aes-256-cbc', $key, 0, str_repeat("\0", 16)); // error: staticIv
    openssl_decrypt($text, 'aes-256-cbc', $key, 0, substr($text, 0, 16));
    openssl_encrypt($text, $old ? 'aes-256-ecb' : 'aes-256-cbc', $key, 0, '1234567890123456'); // error: weakCipher, staticIv
    sodium_crypto_secretbox($text, '123456789012345678901234', $key); // error: staticIv
    sodium_crypto_secretbox($text, random_bytes(24), $key);
}
