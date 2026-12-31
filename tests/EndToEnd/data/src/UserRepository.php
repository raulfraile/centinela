<?php

namespace Centinela\Examples\App;

interface UserRepository
{
    public function find(string $id): void;

    public function safeFind(string $id): void;

    public function lastSearch(): string;
}
