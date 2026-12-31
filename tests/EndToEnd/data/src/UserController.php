<?php

namespace Centinela\Examples\App;

final class UserController
{
    private UserRepository $users;

    public function __construct(UserRepository $users)
    {
        $this->users = $users;
    }

    public function show(): void
    {
        $this->users->find($_GET['id']);
        $this->users->find('1');
        echo $this->users->lastSearch();
    }

    public function safe(): void
    {
        $this->users->safeFind($_GET['id']);
    }
}
