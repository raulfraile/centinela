<?php

namespace Centinela\Examples\Messages;

use Symfony\Component\HttpFoundation\Request;

/** A command goes through a bus that is not analysed, and its properties still tell what it carries */
final class FindUser
{
    private string $name;
    private string $order;

    public function __construct(string $name, string $order)
    {
        $this->name = $name;
        $this->order = $order;
    }

    public function name(): string
    {
        return $this->name;
    }

    public function order(): string
    {
        return $this->order;
    }
}

final class FindUserHandler
{
    private \PDO $db;

    public function __construct(\PDO $db)
    {
        $this->db = $db;
    }

    public function __invoke(FindUser $query): void
    {
        $this->db->query('SELECT * FROM users ORDER BY '.$query->order()); // error: sql
        $this->db->prepare('SELECT * FROM users WHERE name = ?')->execute([$query->name()]);
    }
}

function controller(Request $request, object $bus): void
{
    $bus->dispatch(new FindUser((string) $request->query->get('name'), (string) $request->query->get('order')));
}
