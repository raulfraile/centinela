<?php

namespace Centinela\Examples\App;

final class PdoUserRepository implements UserRepository
{
    use Searches;

    private \PDO $connection;

    public function __construct(\PDO $connection)
    {
        $this->connection = $connection;
    }

    public function find(string $id): void
    {
        $this->remember($id);
        $this->connection->query("SELECT * FROM user WHERE id = $id");
    }

    public function safeFind(string $id): void
    {
        $this->connection->prepare('SELECT * FROM user WHERE id = ?')->execute([$id]);
    }
}
