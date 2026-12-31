<?php

declare(strict_types=1);

namespace Centinela\Taint;

use PhpParser\Node\Expr;

/**
 * A route of Laravel, that gives parts of the URL to its action.
 */
final class RouteFact
{
    /** @var array<string, int> kinds that fit in each placeholder */
    public array $placeholders;
    /** @var list<array{string, string, array<int, string>}> methods that it runs: name in lower case, label, and parameters by position */
    public array $methods = [];
    /** @var Expr\Closure|Expr\ArrowFunction|null */
    public ?Expr $closure = null;
    /** @var array<int, string> parameters of the closure */
    public array $parameters = [];

    /**
     * @param array<string, int> $placeholders
     */
    public function __construct(array $placeholders)
    {
        $this->placeholders = $placeholders;
    }

    /**
     * Laravel fills the parameters by order, and their names only match by convention.
     */
    public function kinds(string $parameter): int
    {
        if (isset($this->placeholders[$parameter])) {
            return $this->placeholders[$parameter];
        }

        // Without a requirement, Laravel does not accept "/"
        return 1 === count($this->placeholders) ? (int) reset($this->placeholders) : Kind::INPUT & ~Kind::PATH;
    }
}
