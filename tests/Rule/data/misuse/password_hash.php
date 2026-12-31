<?php

namespace Centinela\Examples\PasswordHash;

final class User
{
    public string $password = '';
    public string $email = '';

    public function hash(string $plainPassword, string $salt, array $data): void
    {
        md5($plainPassword); // error: passwordHash
        sha1($salt.$this->password); // error: passwordHash
        hash('sha256', $data['password']); // error: passwordHash
        hash('sha256', "$salt$plainPassword"); // error: passwordHash
        md5($this->email);
        hash('sha256', $salt);
        password_hash($plainPassword, PASSWORD_DEFAULT);
    }

    public function __serialize(): array
    {
        return ['password' => hash('crc32c', $this->password)];
    }
}
