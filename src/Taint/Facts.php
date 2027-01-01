<?php

declare(strict_types=1);

namespace Centinela\Taint;

use PhpParser\Node\Expr;

/**
 * What PHPStan knows about the expressions of a file, by their position.
 */
final class Facts
{
    /** @var array<string, CallFact> */
    private array $calls = [];
    /** @var array<string, string> declaring class and name of the properties */
    private array $properties = [];
    /** @var array<string, int> kinds of the properties that are a source */
    private array $sources = [];
    /** @var array<string, int> expressions whose type cannot carry anything dangerous: 1 for a number, 2 for a fixed value */
    private array $safe = [];
    /** @var array<string, true> arrays whose keys cannot carry anything dangerous */
    private array $safeKeys = [];
    /** @var array<string, true> arguments that are always an array */
    private array $arrays = [];
    /** @var array<string, string> */
    private array $constants = [];
    /** @var array<string, RouteFact> */
    private array $routes = [];
    /** @var array<string, array<string, int>> kinds that fit in the placeholders of the routes with requirements */
    private array $requirements = [];

    public function addCall(Expr $node, CallFact $call): void
    {
        $this->calls[self::key($node)] = $call;
    }

    public function call(Expr $node): ?CallFact
    {
        return $this->calls[self::key($node)] ?? null;
    }

    public function addRoute(Expr $node, RouteFact $route): void
    {
        $this->routes[self::key($node)] = $route;
    }

    public function addRequirement(Expr $route, string $placeholder, int $kinds): void
    {
        $this->requirements[self::key($route)][$placeholder] = $kinds;
    }

    public function route(Expr $node): ?RouteFact
    {
        $route = $this->routes[self::key($node)] ?? null;
        if (null !== $route) {
            $route->placeholders = array_replace($route->placeholders, $this->requirements[self::key($node)] ?? []);
        }

        return $route;
    }

    public function addProperty(Expr $node, string $property, int $source): void
    {
        $key = self::key($node);
        $this->properties[$key] = $property;
        $this->sources[$key] = $source;
    }

    public function property(Expr $node): ?string
    {
        return $this->properties[self::key($node)] ?? null;
    }

    public function propertySource(Expr $node): int
    {
        return $this->sources[self::key($node)] ?? 0;
    }

    public function setSafe(Expr $node, int $safe): void
    {
        $this->safe[self::key($node)] = $safe;
    }

    public function isSafe(Expr $node): bool
    {
        return 0 !== ($this->safe[self::key($node)] ?? 0);
    }

    /**
     * Whether the value is a boolean, null or a text written in the code, that cannot be secret nor random either.
     */
    public function isFixed(Expr $node): bool
    {
        return 2 === ($this->safe[self::key($node)] ?? 0);
    }

    public function setSafeKeys(Expr $node): void
    {
        $this->safeKeys[self::key($node)] = true;
    }

    public function hasSafeKeys(Expr $node): bool
    {
        return isset($this->safeKeys[self::key($node)]);
    }

    public function setArray(Expr $node): void
    {
        $this->arrays[self::key($node)] = true;
    }

    public function isArray(Expr $node): bool
    {
        return isset($this->arrays[self::key($node)]);
    }

    public function setConstant(Expr $node, string $value): void
    {
        $this->constants[self::key($node)] = $value;
    }

    public function constant(Expr $node): ?string
    {
        return $this->constants[self::key($node)] ?? null;
    }

    private static function key(Expr $node): string
    {
        // PHPStan may see "$a?->b()" also as "$a->b()"
        $type = $node->getType();
        if ($node instanceof Expr\NullsafeMethodCall || $node instanceof Expr\NullsafePropertyFetch) {
            $type = str_replace('Nullsafe', '', $type);
        }

        return $type.$node->getStartFilePos().'-'.$node->getEndFilePos();
    }
}
