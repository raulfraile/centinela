<?php

declare(strict_types=1);

namespace Centinela\Taint;

/**
 * User input that reaches a dangerous place.
 *
 * @phpstan-import-type Step from Origin
 */
final class Finding
{
    public string $file;
    public int $line;
    public int $kind;
    /** Name of the function that receives the value */
    public string $sink;
    /** Description of the input */
    public string $source;
    /** @var list<Step> */
    public array $steps;

    /**
     * @param list<Step> $steps
     */
    public function __construct(string $file, int $line, int $kind, string $sink, string $source, array $steps)
    {
        $this->file = $file;
        $this->line = $line;
        $this->kind = $kind;
        $this->sink = $sink;
        $this->source = $source;
        $this->steps = $steps;
    }

    /**
     * @return array{string, int, int, string}
     */
    public function place(): array
    {
        return [$this->file, $this->line, $this->kind, $this->sink];
    }
}
