<?php

namespace Centinela\Examples\Leaks81;

use Psr\Log\LoggerInterface;

final class Connection
{
    public function __construct(#[\SensitiveParameter] private string $key, /** @centinela-private */ private string $account, private LoggerInterface $logger) {}

    public function open(#[\SensitiveParameter] string $code, string $user): void
    {
        $this->logger->info($user);
        $this->logger->info($code); // error: leak.log
        $this->logger->info($this->key); // error: leak.log
        $this->logger->info($this->account); // error: leak.log
    }
}

function connect(#[\SensitiveParameter] string $dsn): void
{
    throw new \RuntimeException("Cannot connect to $dsn"); // error: leak.exception
}

final class Session
{
    public function __construct(public string $id, private string $token) {} // error: weakRandom
}

function start(): Session
{
    return new Session(uniqid(), uniqid());
}
