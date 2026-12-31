<?php

namespace Centinela\Examples\App;

trait Searches
{
    private string $last = '';

    public function lastSearch(): string
    {
        return $this->last;
    }

    private function remember(string $search): void
    {
        $this->last = $search;
    }
}
