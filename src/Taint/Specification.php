<?php

declare(strict_types=1);

namespace Centinela\Taint;

use InvalidArgumentException;

/**
 * Sources, sinks, sanitizers and other known functions, from the configuration.
 */
final class Specification
{
    /** @var array<string, int> */
    private array $variables = [];
    /** @var array<string, int> */
    private array $properties = [];
    /** @var array<string, CallSpecification> */
    private array $calls = [];
    /** @var array<array-key, true> names of the methods, to discard most of the calls quickly */
    private array $methods = [];

    /**
     * @param array<string, string|list<string>>                          $sources
     * @param array<string, array<array-key, string|list<string>>>        $sinks
     * @param array<string, string|list<string>>                          $sanitizers
     * @param array<string, list<array-key>>                              $passes
     * @param array<string, array<int, list<array-key>>>                  $writes
     * @param list<string>                                                $reads
     * @param array<string, array<int, string|list<string>>>       $validators
     * @param array<string, array<int, string|list<string>>>       $checks
     * @param list<string> $textOnly
     * @param list<string> $names
     * @param list<string> $hashes
     */
    public function __construct(array $sources, array $sinks, array $sanitizers, array $passes, array $writes, array $reads, array $validators, array $checks, array $textOnly = [], array $names = [], array $hashes = [])
    {
        foreach ($sources as $name => $kinds) {
            $kinds = 'input' === $kinds ? Kind::INPUT : Kind::fromNames($kinds);
            if ('$' === $name[0]) {
                $this->variables[substr($name, 1)] = $kinds;
            } elseif (false !== strpos($name, '::$')) {
                $this->properties[strtolower($name)] = $kinds;
            } else {
                $this->call($name)->source = $kinds;
            }
        }
        foreach ($sinks as $name => $arguments) {
            foreach ($arguments as $position => $kinds) {
                $kinds = self::kinds($kinds);
                // What goes in the address of a request is also seen
                $this->call($name)->sinks[$position] = 0 !== ($kinds & Kind::URL) ? $kinds | Kind::ADDRESS : $kinds;
            }
        }
        foreach ($sanitizers as $name => $kinds) {
            $this->call($name)->sanitizes = self::kinds($kinds);
        }
        foreach ($passes as $name => $positions) {
            $this->call($name)->passes = $positions;
        }
        foreach ($writes as $name => $arguments) {
            $this->call($name)->writes = $arguments;
        }
        foreach ($checks as $name => $arguments) {
            foreach ($arguments as $position => $kinds) {
                $this->call($name)->checks[$position] = self::kinds($kinds);
            }
        }
        foreach ($validators as $name => $arguments) {
            foreach ($arguments as $position => $kinds) {
                $this->call($name)->validates[$position] = self::kinds($kinds);
            }
        }
        foreach ($reads as $name) {
            $this->call($name)->reads = true;
        }
        foreach ($textOnly as $name) {
            $this->call($name)->textOnly = true;
        }
        foreach ($names as $name) {
            $this->call($name)->names = true;
        }
        foreach ($hashes as $name) {
            $this->call($name)->hashes = true;
        }
    }

    public function variable(string $name): int
    {
        return $this->variables[$name] ?? 0;
    }

    /**
     * @param list<string> $classes the class and its ancestors
     */
    public function property(array $classes, string $name): int
    {
        foreach ($classes as $class) {
            $kinds = $this->properties[strtolower($class).'::$'.strtolower($name)] ?? 0;
            if (0 !== $kinds) {
                return $kinds;
            }
        }

        return 0;
    }

    /**
     * Kinds of the properties that a class only has through __get(), declared as "Class::$*".
     *
     * @param list<string> $classes the class and its ancestors
     */
    public function magicProperty(array $classes): int
    {
        return $this->property($classes, '*');
    }

    public function function(string $name): ?CallSpecification
    {
        return $this->calls[strtolower($name)] ?? null;
    }

    public function hasMethod(string $name): bool
    {
        return isset($this->methods[strtolower($name)]);
    }

    /**
     * @param list<string> $classes the class and its ancestors
     */
    public function method(array $classes, string $name): ?CallSpecification
    {
        $name = strtolower($name);
        foreach ($classes as $class) {
            $call = $this->calls[strtolower($class).'::'.$name] ?? null;
            if (null !== $call) {
                return $call;
            }
        }

        return null;
    }

    /**
     * What is dangerous in a path is also dangerous in the names of archive entries.
     *
     * @param string|list<string> $names
     */
    private static function kinds($names): int
    {
        $kinds = Kind::fromNames($names);

        return 0 !== ($kinds & Kind::PATH) ? $kinds | Kind::ARCHIVE : $kinds;
    }

    private function call(string $name): CallSpecification
    {
        if ('()' !== substr($name, -2)) {
            throw new InvalidArgumentException(sprintf('"%s" is not valid: write "$variable", "Class::$property", "function()" or "Class::method()".', $name));
        }

        $key = strtolower(ltrim(substr($name, 0, -2), '\\'));
        $position = strpos($key, '::');
        if (false !== $position) {
            $this->methods[(string) substr($key, $position + 2)] = true;
        }

        return $this->calls[$key] ?? $this->calls[$key] = new CallSpecification();
    }
}
