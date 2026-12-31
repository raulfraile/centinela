<?php

declare(strict_types=1);

namespace Centinela\Taint;

/**
 * What PHPStan knows about a call.
 */
final class CallFact
{
    /** Name to show in the errors */
    public string $label;
    public ?CallSpecification $specification = null;
    /** @var list<string> functions and methods that may be called, in lower case */
    public array $callees = [];
    /** @var array<int, int> position of the parameter of each argument */
    public array $positions = [];
    /** Position of the parameter that takes all the remaining arguments */
    public ?int $variadic = null;
    /** @var array<int, true> parameters by reference */
    public array $references = [];
    /** Kinds that the result carries, as its annotations say */
    public int $source = 0;
    /** The call ends the program or always throws */
    public bool $never = false;
    /** The project has Laravel, so a function may be one of its helpers */
    public bool $hasLaravel = false;

    public function __construct(string $label)
    {
        $this->label = $label;
    }
}
