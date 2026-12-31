<?php

namespace Centinela\Examples\WeakRandom;

final class Account
{
    /** @var string */
    private $token = '';
    /** @var int */
    private $otp = 0;
    /** @var string */
    public $color = '';

    public function reset(): void
    {
        $this->token = md5(uniqid()); // error: weakRandom
        $this->otp = rand(100000, 999999); // error: weakRandom
        $this->color = dechex(rand(0, 255));
        $this->token = bin2hex(random_bytes(16));
        $this->otp = random_int(100000, 999999);
        $this->token = md5(uniqid((string) random_int(0, 1000000), true));
        $this->token = sha1(microtime().$this->color); // error: weakRandom
        $this->token = (string) time();
        $this->token = sha1(time().random_bytes(8));
    }

    public function setToken(string $token): void
    {
        $this->token = $token; // error: weakRandom
    }

    public function setColor(string $color): void
    {
        $this->color = $color;
    }
}

function password(): string
{
    $letters = 'abcdef';
    $text = '';
    for ($i = 0; $i < 8; ++$i) {
        $text .= $letters[mt_rand(0, 5)];
    }

    return $text; // error: weakRandom
}

function code(): string
{
    return sprintf('%06d', mt_rand(0, 999999));
}

function goodPassword(): string
{
    $text = '';
    for ($i = 0; $i < 8; ++$i) {
        $text .= 'abcdef'[random_int(0, 5)];
    }

    return $text;
}

function save(Account $account, \PDOStatement $statement): void
{
    $account->setToken(code()); // error: weakRandom
    $account->setColor(code());
    $statement->execute(['reset_token' => uniqid('', true), 'id' => uniqid()]); // error: weakRandom
    $row = [];
    $row['salt'] = substr(str_shuffle('abcdef'), 0, 4); // error: weakRandom
    setcookie('token', uniqid(), ['secure' => true, 'httponly' => true, 'samesite' => 'Lax']); // error: weakRandom
    setcookie('visit', uniqid(), ['secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
    hash_hmac('sha256', 'data', md5((string) time())); // error: weakRandom
}
