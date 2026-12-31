<?php

declare(strict_types=1);

namespace Centinela\Taint;

/**
 * What is known about a function or method that is not analysed, such as those of PHP.
 *
 * The positions of the arguments start at 0. "this" is the object, and "*" any argument.
 */
final class CallSpecification
{
    /** Kinds that the result carries, as it is user input */
    public int $source = 0;
    /** @var array<array-key, int> kinds that are dangerous in each argument */
    public array $sinks = [];
    /** Kinds that the function removes from its first argument, or null if it is not a sanitizer */
    public ?int $sanitizes = null;
    /** @var list<array-key> arguments that end in the result */
    public array $passes = [];
    /** @var array<int, list<array-key>> arguments by reference, and the ones that they take their value from */
    public array $writes = [];
    /** @var array<int, int> kinds that each argument no longer carries after the call, as it throws an exception if it is not valid */
    public array $validates = [];
    /** @var array<int, int> kinds that each argument does not carry if the call returns true */
    public array $checks = [];
    /** The result is the element of the object whose key is the first argument */
    public bool $reads = false;
    /** The first argument is the name of the value, as in getenv() */
    public bool $names = false;
    /** The result is a hash: the time that goes in cannot be seen, but it can be guessed */
    public bool $hashes = false;
    /** An array is harmless as an argument, such as one that becomes JSON */
    public bool $textOnly = false;
}
